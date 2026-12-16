"""F4: the outer `total_wall` timeout or an interrupt ends the whole nested process topology (the offload group,
the verifier shell that `local_offload.run_command` starts in a new session, the container helper and its Docker
client in another) and waits for it, before the containers are reaped and the work tree is deleted."""
import contextlib
import io
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import helpers
import task_common as tc
import task_runner as runner

LOCAL_OFFLOAD = os.path.join(helpers.TASKS_DIR, "local_offload.py")
DRIVER = '''\
import importlib.util, sys
spec = importlib.util.spec_from_file_location("local_offload_under_test", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.run_command(sys.argv[2], sys.argv[3], 60)
'''


def state_of(pid):
    """The kernel's one-letter state of a process, or None when it is gone."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[1].split()[0].decode()
    except (FileNotFoundError, ProcessLookupError):
        return None


def running(pid):
    return state_of(pid) not in (None, "Z", "X")


def read_pid(path):
    try:
        with open(path) as fh:
            return int(fh.read().strip() or 0)
    except (FileNotFoundError, ValueError):
        return 0


class Topology(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="eltr-topo-")
        self.addCleanup(self.sweep)
        self.driver = os.path.join(self.dir, "driver.py")
        with open(self.driver, "w") as fh:
            fh.write(DRIVER)
        self.spawned = []

    def sweep(self):
        for pid in self.spawned + [read_pid(os.path.join(self.dir, n)) for n in os.listdir(self.dir) if n.endswith(".pid")]:
            if pid and running(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        subprocess.run(["rm", "-rf", self.dir])

    def path(self, name):
        return os.path.join(self.dir, name)

    def driver_argv(self, command):
        return [sys.executable, "-B", self.driver, LOCAL_OFFLOAD, command, self.dir]

    def group(self, command, timeout, **kw):
        return runner.run_group(self.driver_argv(command), env=runner.clean_env(), cwd=self.dir, timeout=timeout, **kw)

    def nested_run(self, make_command, timeouts=(0.4, 0.8, 1.6)):
        """Run `make_command(late_delay)` through the real `run_command` under `run_group` with an outer timeout.
        A slow machine may not have reached `run_command` when the first, 0.4 s, timeout fires, so the timeout is
        stretched until the verifier shell had started; a run in which it never started proves nothing."""
        for n, timeout in enumerate(timeouts):
            for name in os.listdir(self.dir):
                if name.endswith((".pid", ".marker")):
                    os.unlink(self.path(name))
            late = round(timeout * 2.5, 2)
            result = self.group(make_command(late, n), timeout)
            if read_pid(self.path("verifier.pid")):
                return result, late
        self.fail("the verifier shell never started inside the outer timeout")

    def reviews_scenario(self):
        """The review's own reproduction: the real `run_command` under `run_group`, a verifier that would write a
        marker after a delay, an outer timeout shorter than that delay."""
        def command(late, n):
            return f"echo $$ > {self.path('verifier.pid')}; sleep {late}; echo late > {self.path('late.marker')}"

        (code, timed_out), late = self.nested_run(command)
        self.assertEqual((code, timed_out), (None, True))
        pid = read_pid(self.path("verifier.pid"))
        self.assertFalse(running(pid), "the verifier session was still alive when run_group returned")
        time.sleep(late + 0.5)
        self.assertFalse(os.path.exists(self.path("late.marker")), "the detached verifier ran on after the outer timeout")

    def test_the_outer_timeout_ends_the_verifier_session_that_run_command_starts_before_it_writes_its_marker(self):
        self.reviews_scenario()

    def test_a_process_that_leaves_its_session_and_group_behind_is_found_by_the_scope_not_the_group(self):
        def command(late, n):
            inner = f"echo $$ > {self.path('daemon.pid')}; sleep {late}; echo late > {self.path('daemon.marker')}"
            return f"echo $$ > {self.path('verifier.pid')}; setsid sh -c '{inner}' </dev/null >/dev/null 2>&1 & sleep 30"

        (code, timed_out), late = self.nested_run(command)
        self.assertTrue(timed_out)
        deadline = time.monotonic() + 3
        while not read_pid(self.path("daemon.pid")) and time.monotonic() < deadline:
            time.sleep(0.02)
        daemon = read_pid(self.path("daemon.pid"))
        if daemon:  # it may be killed before it wrote its pid; either way it must be gone
            self.assertFalse(running(daemon))
        time.sleep(late + 0.5)
        self.assertFalse(os.path.exists(self.path("daemon.marker")))

    def test_a_daemon_left_by_a_run_that_finished_on_its_own_is_ended_too(self):
        script = os.path.join(self.dir, "leaver.py")
        with open(script, "w") as fh:
            fh.write(f"import subprocess\nsubprocess.Popen(['sh', '-c', 'echo $$ > {self.path('left.pid')}; sleep 60'], start_new_session=True)\n"
                     "import time; time.sleep(0.5)\n")
        code, timed_out = runner.run_group([sys.executable, "-B", script], env=runner.clean_env(), cwd=self.dir, timeout=30)
        self.assertEqual((code, timed_out), (0, False))
        pid = read_pid(self.path("left.pid"))
        self.assertTrue(pid, "the leftover never started")
        self.assertFalse(running(pid))

    def test_an_interrupt_ends_the_topology_before_it_propagates(self):
        def command(late, n):
            return f"echo $$ > {self.path('verifier.pid')}; sleep {late}; echo late > {self.path('late.marker')}"

        timer = threading.Timer(1.0, lambda: os.kill(os.getpid(), signal.SIGINT))
        timer.start()
        self.addCleanup(timer.cancel)
        with self.assertRaises(KeyboardInterrupt):
            self.group(command(3.0, 0), timeout=30)
        pid = read_pid(self.path("verifier.pid"))
        self.assertTrue(pid, "the verifier shell never started inside one second")
        self.assertFalse(running(pid), "an interrupt left the verifier session alive")
        time.sleep(3.5)
        self.assertFalse(os.path.exists(self.path("late.marker")))

    def test_a_member_that_ignores_sigterm_is_killed_after_the_grace(self):
        def command(late, n):
            return f"trap '' TERM; echo $$ > {self.path('verifier.pid')}; sleep {late}; echo late > {self.path('late.marker')}"

        with mock.patch.object(runner, "TERM_GRACE_S", 0.3):
            (code, timed_out), late = self.nested_run(command)
        self.assertTrue(timed_out)
        self.assertFalse(running(read_pid(self.path("verifier.pid"))))
        time.sleep(late + 0.5)
        self.assertFalse(os.path.exists(self.path("late.marker")))

    def test_only_the_scope_of_the_call_is_ended(self):
        bystander = subprocess.Popen(["sleep", "60"], start_new_session=True)
        self.spawned.append(bystander.pid)
        env = dict(runner.clean_env(), **{runner.SCOPE_ENV: "someone-elses-token"})
        other = subprocess.Popen(["sleep", "60"], env=env, start_new_session=True)
        self.spawned.append(other.pid)
        self.reviews_scenario()
        self.assertTrue(running(bystander.pid), "an unrelated process was ended")
        self.assertTrue(running(other.pid), "a process of another task scope was ended")
        for proc in (bystander, other):
            proc.kill()
            proc.wait()

    def test_the_scope_is_a_fresh_random_token_for_every_call_and_nothing_secret(self):
        seen = []
        real = subprocess.Popen

        def spy(argv, **kw):
            seen.append(kw["env"][runner.SCOPE_ENV])
            return real(argv, **kw)

        with mock.patch.object(runner.subprocess, "Popen", spy):
            for _ in range(2):
                runner.run_group([sys.executable, "-c", "pass"], env=runner.clean_env(), cwd=self.dir, timeout=30)
        self.assertEqual(len(set(seen)), 2)
        self.assertTrue(all(len(t) >= 16 and t.isalnum() for t in seen), seen)

    def test_a_scrubbed_detached_child_that_ignores_sigterm_is_still_killed_after_parent_exits(self):
        """Sol F4 Probe 1: parent spawns a new-session child with env={} ignoring SIGTERM; parent dies on SIGTERM."""
        child = (
            "import os,signal,sys,time;"
            "signal.signal(signal.SIGTERM,signal.SIG_IGN);"
            "open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(30)"
        )
        parent = (
            "import subprocess,sys,time;"
            "subprocess.Popen([sys.executable,'-B','-c',sys.argv[1],sys.argv[2]],"
            "env={},start_new_session=True);time.sleep(30)"
        )
        pid_file = self.path("scrubbed_p1.pid")
        with mock.patch.object(runner, "TERM_GRACE_S", 0.3):
            result = runner.run_group(
                [sys.executable, "-B", "-c", parent, child, pid_file],
                env=runner.clean_env(), cwd=self.dir, timeout=1.0,
            )
        self.assertEqual(result, (None, True))
        pid = read_pid(pid_file)
        self.assertTrue(pid, "the scrubbed child never started")
        self.assertFalse(running(pid), "scrubbed detached child survived reparenting past SIGKILL")

    def test_a_scrubbed_detached_child_under_real_run_command_is_killed_on_outer_timeout(self):
        """Sol F4 Probe 2: real vendored local_offload.run_command() spawning a scrubbed new-session child."""
        child = (
            "import os,signal,sys,time;"
            "signal.signal(signal.SIGTERM,signal.SIG_IGN);"
            "open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(30)"
        )
        launcher = os.path.join(self.dir, "spawn_scrubbed.py")
        with open(launcher, "w") as fh:
            fh.write(
                "import subprocess,sys,time\n"
                "subprocess.Popen([sys.executable,'-B','-c',sys.argv[1],sys.argv[2]],env={},start_new_session=True)\n"
                "time.sleep(30)\n"
            )
        pid_file = self.path("scrubbed_p2.pid")

        def command(late, n):
            return (
                f"echo $$ > {self.path('verifier.pid')}; "
                f"{sys.executable} -B {launcher} {child!r} {pid_file}"
            )

        with mock.patch.object(runner, "TERM_GRACE_S", 0.3):
            (code, timed_out), _late = self.nested_run(command, timeouts=(1.0, 1.5, 2.0))
        self.assertEqual((code, timed_out), (None, True))
        pid = read_pid(pid_file)
        self.assertTrue(pid, "the scrubbed child under run_command never started")
        self.assertFalse(running(pid), "scrubbed child under run_command survived outer timeout")

    def test_a_scrubbed_detached_orphan_left_by_a_normally_exiting_parent_is_killed(self):
        """Sol F4 Probe 3: parent spawns env={} detached child, waits for pidfile, then exits 0 before cleanup."""
        child = (
            "import os,sys,time;"
            "open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(30)"
        )
        parent = (
            "import os,subprocess,sys,time;"
            "subprocess.Popen([sys.executable,'-B','-c',sys.argv[1],sys.argv[2]],env={},start_new_session=True);"
            "end=time.monotonic()+5\n"
            "while not os.path.exists(sys.argv[2]) and time.monotonic()<end: time.sleep(0.02)\n"
        )
        pid_file = self.path("scrubbed_p3.pid")
        with mock.patch.object(runner, "TERM_GRACE_S", 0.3):
            result = runner.run_group(
                [sys.executable, "-B", "-c", parent, child, pid_file],
                env=runner.clean_env(), cwd=self.dir, timeout=10,
            )
        self.assertEqual(result, (0, False))
        pid = read_pid(pid_file)
        self.assertTrue(pid, "the scrubbed orphan never started")
        self.assertFalse(running(pid), "scrubbed detached orphan survived normal parent exit")

    def test_a_shutdown_deadline_with_surviving_known_members_raises_cleanup_error(self):
        """A shutdown deadline with live tracked members must fail loudly rather than imply clean termination."""
        with mock.patch.object(runner, "TERM_GRACE_S", 0.0), \
                mock.patch.object(runner, "KILL_DEADLINE_S", 0.05), \
                mock.patch.object(runner, "_signal_members", lambda *_a, **_kw: None):
            with self.assertRaises(runner.ScopeCleanupError):
                runner.run_group(
                    [sys.executable, "-B", "-c", "import time; time.sleep(1.5)"],
                    env=runner.clean_env(), cwd=self.dir, timeout=0.2,
                )

    def _paused_wrapper(self, marker_path, delay_s):
        anchor = "try:\n    p = subprocess.Popen"
        self.assertEqual(runner._SUBREAPER_CODE.count(anchor), 1)
        pause = (
            f"import time as _t; open({marker_path!r}, 'w').write('in_window'); "
            f"_t.sleep({delay_s!r})\n"
        )
        return runner._SUBREAPER_CODE.replace(anchor, pause + anchor)

    def test_timeout_during_wrapper_launch_window_does_not_leak_command(self):
        """F4 launch race: outer timeout firing after wrapper cancel-check and before Popen must not leak child."""
        marker = self.path("timeout_window.marker")
        pid_file = self.path("timeout_race.pid")
        late_file = self.path("timeout_race.late")
        paused = self._paused_wrapper(marker, 0.8)
        child = (
            "import os,sys,time;"
            "open(sys.argv[1],'w').write(str(os.getpid()));"
            "time.sleep(1.5);"
            "open(sys.argv[2],'w').write('late')"
        )
        with mock.patch.object(runner, "_SUBREAPER_CODE", paused), \
                mock.patch.object(runner, "TERM_GRACE_S", 0.3):
            result = runner.run_group(
                [sys.executable, "-B", "-c", child, pid_file, late_file],
                env=runner.clean_env(), cwd=self.dir, timeout=0.25,
            )
        self.assertEqual(result, (None, True))
        self.assertTrue(os.path.exists(marker), "wrapper did not enter the post-check launch window")
        pid = read_pid(pid_file)
        if pid:
            self.assertFalse(running(pid), "child launched after timeout was still alive when run_group returned")
        time.sleep(0.5)
        self.assertFalse(os.path.exists(late_file), "leaked child wrote late marker")

    def test_sigint_during_wrapper_launch_window_does_not_leak_command_and_spares_bystander(self):
        """F4 launch race: SIGINT arriving after wrapper cancel-check and before Popen must not leak child."""
        bystander = subprocess.Popen(["sleep", "60"], start_new_session=True)
        self.spawned.append(bystander.pid)
        marker = self.path("sigint_window.marker")
        pid_file = self.path("sigint_race.pid")
        paused = self._paused_wrapper(marker, 0.8)
        child = "import os,sys,time;open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(30)"

        def send_sigint():
            deadline = time.monotonic() + 5.0
            while not os.path.exists(marker) and time.monotonic() < deadline:
                time.sleep(0.01)
            if os.path.exists(marker):
                os.kill(os.getpid(), signal.SIGINT)

        interrupter = threading.Thread(target=send_sigint, daemon=True)
        interrupter.start()
        try:
            with mock.patch.object(runner, "_SUBREAPER_CODE", paused), \
                    mock.patch.object(runner, "TERM_GRACE_S", 0.3):
                with self.assertRaises(KeyboardInterrupt):
                    runner.run_group(
                        [sys.executable, "-B", "-c", child, pid_file],
                        env=runner.clean_env(), cwd=self.dir, timeout=30,
                    )
        finally:
            interrupter.join(timeout=2.0)
        self.assertTrue(os.path.exists(marker), "wrapper did not enter the post-check launch window")
        pid = read_pid(pid_file)
        if pid:
            self.assertFalse(running(pid), "child launched after SIGINT was still alive after KeyboardInterrupt")
        self.assertTrue(running(bystander.pid), "an unrelated bystander was ended")
        bystander.kill()
        bystander.wait()

    def test_unsettled_wrapper_past_shutdown_deadline_is_killed_and_raises_cleanup_error(self):
        """If the wrapper stalls before settling launch past KILL_DEADLINE_S, kill it and raise ScopeCleanupError."""
        marker = self.path("stall_window.marker")
        pid_file = self.path("stall_race.pid")
        paused = self._paused_wrapper(marker, 5.0)
        child = "import os,sys,time;open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(30)"
        with mock.patch.object(runner, "_SUBREAPER_CODE", paused), \
                mock.patch.object(runner, "TERM_GRACE_S", 0.05), \
                mock.patch.object(runner, "KILL_DEADLINE_S", 0.25):
            with self.assertRaises(runner.ScopeCleanupError):
                runner.run_group(
                    [sys.executable, "-B", "-c", child, pid_file],
                    env=runner.clean_env(), cwd=self.dir, timeout=0.15,
                )
        self.assertTrue(os.path.exists(marker), "wrapper did not enter the stall window")
        time.sleep(0.2)
        self.assertEqual(read_pid(pid_file), 0, "stalled wrapper still launched command after being killed")

    def test_timeout_between_popen_and_started_still_kills_scrubbed_detached_orphan(self):
        """Even if timeout fires after Popen spawned a child and before the wrapper emits STARTED, the subreaper
        stays alive until cleanup discovers and kills both the child and any scrubbed detached orphan."""
        anchor = "os.write(1, b'STARTED\\n')"
        self.assertEqual(runner._SUBREAPER_CODE.count(anchor), 1)
        marker = self.path("post_popen.marker")
        paused = runner._SUBREAPER_CODE.replace(
            anchor,
            f"import time as _t; open({marker!r}, 'w').write('after_popen'); _t.sleep(0.6)\n" + anchor,
        )
        orphan = (
            "import os,signal,sys,time;"
            "signal.signal(signal.SIGTERM,signal.SIG_IGN);"
            "open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(30)"
        )
        parent = (
            "import os,subprocess,sys,time;"
            "subprocess.Popen([sys.executable,'-B','-c',sys.argv[1],sys.argv[2]],env={},start_new_session=True);"
            "end=time.monotonic()+5\n"
            "while not os.path.exists(sys.argv[2]) and time.monotonic()<end: time.sleep(0.02)\n"
        )
        pid_file = self.path("post_popen_orphan.pid")
        with mock.patch.object(runner, "_SUBREAPER_CODE", paused), \
                mock.patch.object(runner, "TERM_GRACE_S", 0.25):
            result = runner.run_group(
                [sys.executable, "-B", "-c", parent, orphan, pid_file],
                env=runner.clean_env(), cwd=self.dir, timeout=0.2,
            )
        self.assertEqual(result, (None, True))
        self.assertTrue(os.path.exists(marker), "wrapper did not enter post-Popen window")
        pid = read_pid(pid_file)
        self.assertTrue(pid, "scrubbed orphan never started")
        self.assertFalse(running(pid), "scrubbed orphan survived timeout in post-Popen window")

    def test_child_inherits_default_sigterm_disposition(self):
        """The wrapper must not make launched commands inherit SIG_IGN for SIGTERM."""
        t0 = time.monotonic()
        with mock.patch.object(runner, "TERM_GRACE_S", 5.0):
            result = runner.run_group(
                [sys.executable, "-B", "-c", "import time; time.sleep(30)"],
                env=runner.clean_env(), cwd=self.dir, timeout=0.25,
            )
        elapsed = time.monotonic() - t0
        self.assertEqual(result, (None, True))
        self.assertLess(elapsed, 2.5, f"child waited {elapsed:.2f}s as if SIGTERM were ignored")


class Ordering(helpers.BenchCase):
    """The full runner: the nested topology is gone before the container reap and before the work tree goes."""

    def test_a_total_wall_overrun_ends_a_detached_session_before_the_reap_and_before_the_tree_is_deleted(self):
        b = self.bench(loop_wall=1, total_wall=2)
        b.offload_behavior(mode="hang", spawn_detached=True)
        b.put_request()
        events = []
        real_reap, real_rmtree = runner.reap_containers, runner._rmtree

        def pid():
            try:
                with open(os.path.join(b.bin, "detached.pid")) as fh:
                    return int(fh.read())
            except (OSError, ValueError):
                return 0

        def reap(cfg, task_id):
            events.append(("reap", running(pid())))
            return real_reap(cfg, task_id)

        def rmtree(path):
            events.append(("rmtree", running(pid())))
            return real_rmtree(path)

        with mock.patch.object(runner, "reap_containers", reap), mock.patch.object(runner, "_rmtree", rmtree), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner.run_one(b.config), 2)
        self.addCleanup(lambda: pid() and running(pid()) and os.kill(pid(), signal.SIGKILL))
        self.assertTrue(pid(), "the offload stand-in never started its detached child")
        self.assertIn(("rmtree", False), events)
        self.assertIn(("reap", False), events)
        self.assertEqual([alive for _, alive in events], [False] * len(events), events)
        self.assertLess(events.index(("rmtree", False)), events.index(("reap", False)))
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["stop_reason"], r["patch_recheck"]), ("unavailable", "internal_error", "skipped"))
        self.assertTrue(any("total_wall" in line for line in r["verifier_output_excerpt"]))
        self.assertFalse(running(pid()))


if __name__ == "__main__":
    unittest.main()
