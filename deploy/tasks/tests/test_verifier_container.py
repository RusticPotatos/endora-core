"""B5: the only `--verifier` target. A fixed helper that takes a profile and a task id, never a shell string."""
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import unittest

import helpers
import task_common as tc
import verifier_container as vc

SCRIPT = os.path.join(helpers.TASKS_DIR, "verifier_container.py")
CONFINE = os.path.normpath(os.path.join(helpers.TASKS_DIR, "..", "..", "domains", "foundation-git", "src", "confine.rs"))


class World:
    def __init__(self, test, **kw):
        self.b = helpers.Bench(test, **kw)
        self.scratch = os.path.join(self.b.state, "work", helpers.TASK_ID)
        for target in ("tree", "base", "recheck"):
            os.makedirs(os.path.join(self.scratch, target))
            with open(os.path.join(self.scratch, target, "roster.py"), "w") as fh:
                fh.write("a = 1\n")
        self.raw = os.path.join(self.b.state, "raw")
        os.makedirs(self.raw)
        self.capture = os.path.join(self.raw, helpers.TASK_ID + ".verifier.txt")

    def argv(self, target="tree", **over):
        a = {"--config": self.b.config, "--profile": "sandbox-roster/py-unittest", "--task-id": helpers.TASK_ID,
             "--scratch": self.scratch, "--target": target, "--capture": self.capture}
        a.update(over)
        out = [sys.executable, "-B", SCRIPT]
        for k, v in a.items():
            if v is not None:
                out += [k, v]
        return out

    def run(self, target="tree", env=None, timeout=60, **over):
        return subprocess.run(self.argv(target, **over), capture_output=True, env=env or dict(os.environ), timeout=timeout)

    def runs(self):
        return [e["argv"] for e in self.b.docker_log() if e["argv"][:1] == ["run"]]


class ArgvTable(unittest.TestCase):
    def build(self, **over):
        cfg = tc.parse_profiles(f"""\
state /srv/endora/tasks
receipts /srv/endora/feeds/task-receipts
repo sandbox-roster /srv/endora/repos/sandbox-roster main
verifier py-unittest image={helpers.IMAGE} wall=60 cmd=python3 -m unittest discover -s . -p 'test_*.py'
profile sandbox-roster py-unittest
""")
        kw = dict(verifier=cfg.verifiers["py-unittest"], task_id=helpers.TASK_ID, seq=3, mount="/srv/endora/tasks/work/x/tree",
                  uid=1234, gid=5678)
        kw.update(over)
        return vc.build_docker_argv(**kw)

    def test_every_flag_of_the_cores_confine_argv_builder_is_present_in_order(self):
        with open(CONFINE) as fh:
            text = fh.read()
        end = text.index("a.push(env_names.join")
        start = text.rindex("let mut a: Vec<String> = [", 0, end)
        region = text[start:end]
        # the inner script and shell words are checked on their own below
        region = region[: region.index('"sh",')]
        literals = re.findall(r'"((?:[^"\\]|\\.)*)"', region)
        self.assertIn("--pull", literals)
        self.assertGreater(len(literals), 25)
        # `--env-file` is the one deliberate difference: the runner passes three literal `-e` values instead
        want = [l for l in literals if l not in ("{}:{}", "{d}:{d}:rw", "", "--env-file")]
        argv = self.build()
        pos = 0
        for lit in want:
            self.assertIn(lit, argv[pos:], f"{lit!r} is missing or out of order")
            pos = argv.index(lit, pos) + 1

    def test_the_documented_flags_and_values(self):
        a = self.build()
        pairs = {"--pull": "never", "--network": "none", "--cap-drop": "ALL", "--security-opt": "no-new-privileges",
                 "--pids-limit": "128", "--memory": "512m", "--memory-swap": "512m", "--cpus": "1", "--user": "1234:5678",
                 "--tmpfs": "/tmp:rw,noexec,nosuid,size=64m", "--name": f"eltr-{helpers.TASK_ID}-3", "-w": "/work"}
        for flag, value in pairs.items():
            self.assertEqual(a[a.index(flag) + 1], value, flag)
        for flag in ("--rm", "--read-only", "--init"):
            self.assertIn(flag, a)
        self.assertEqual(a[0], "run")

    def test_the_tree_is_mounted_read_only_and_nothing_else_is_mounted(self):
        a = self.build()
        mounts = [a[i + 1] for i, x in enumerate(a) if x in ("-v", "--volume", "--mount")]
        self.assertEqual(mounts, ["/srv/endora/tasks/work/x/tree:/work:ro"])
        self.assertFalse(any(x.startswith("--volumes-from") or x == "--privileged" for x in a))
        self.assertNotIn("--env-file", a)
        self.assertFalse(any(":rw" in x for x in a if x != "/tmp:rw,noexec,nosuid,size=64m" and "tmp" not in x))

    def test_the_environment_is_empty_but_three_literals(self):
        a = self.build()
        envs = [a[i + 1] for i, x in enumerate(a) if x in ("-e", "--env")]
        self.assertEqual(sorted(envs), ["HOME=/tmp", "PYTHONDONTWRITEBYTECODE=1", "TMPDIR=/tmp"])

    def test_the_image_is_pinned_and_the_command_runs_under_an_inner_timeout(self):
        a = self.build()
        i = a.index(helpers.IMAGE)
        self.assertEqual(a[i + 1:i + 3], ["sh", "-c"])
        script = a[i + 3]
        self.assertIn("exec timeout -s KILL \"$s\" \"$@\"", script)
        self.assertEqual(a[i + 4], "sh")
        self.assertEqual(a[i + 5], "TMPDIR HOME PYTHONDONTWRITEBYTECODE PATH")
        self.assertEqual(a[i + 6], "61")
        self.assertEqual(a[i + 7:], ["python3", "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"])
        self.assertEqual(sum(1 for x in a if "@sha256:" in x), 1)

    def test_a_task_id_cannot_reach_the_argv_as_anything_but_the_container_name(self):
        a = self.build(task_id="a.b_c-d")
        self.assertEqual(sum(1 for x in a if "a.b_c-d" in x), 1)
        with self.assertRaises(ValueError):
            self.build(task_id="x; rm -rf /")
        with self.assertRaises(ValueError):
            self.build(mount="/srv/with space/tree")

    def test_the_command_words_are_passed_as_separate_arguments_never_a_string(self):
        a = self.build()
        self.assertNotIn("python3 -m unittest discover -s . -p 'test_*.py'", a)


class Sequence(unittest.TestCase):
    def test_names_are_unique_even_under_concurrency(self):
        import tempfile, shutil
        d = tempfile.mkdtemp(prefix="eltr-seq-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        got, lock = [], threading.Lock()

        def work():
            for _ in range(15):
                n = vc.next_seq(d)
                with lock:
                    got.append(n)

        threads = [threading.Thread(target=work) for _ in range(4)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(sorted(got), list(range(1, 61)))


class Running(helpers.BenchCase):
    def test_a_passing_run_mirrors_exit_zero_prints_the_output_and_uses_the_fixed_argv(self):
        w = World(self)
        res = w.run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(b"OK", res.stdout)
        self.assertEqual(len(w.runs()), 1)
        run = w.runs()[0]
        self.assertEqual(run[run.index("-v") + 1], os.path.join(w.scratch, "tree") + ":/work:ro")
        self.assertEqual(run[run.index("--name") + 1], f"eltr-{helpers.TASK_ID}-1")

    def test_a_failing_run_mirrors_the_exit_code(self):
        w = World(self)
        w.b.docker_behavior(rule="always_fail")
        res = w.run()
        self.assertEqual(res.returncode, 1)
        self.assertIn(b"FAILED (failures=1)", res.stdout)

    def test_each_invocation_gets_a_new_sequence_number(self):
        w = World(self)
        w.run()
        w.run()
        w.run("recheck")
        names = [r[r.index("--name") + 1] for r in w.runs()]
        self.assertEqual(names, [f"eltr-{helpers.TASK_ID}-{n}" for n in (1, 2, 3)])

    def test_the_docker_client_gets_a_scrubbed_environment(self):
        w = World(self)
        env = dict(os.environ, SECRET_TEST_VALUE="x" * 8, AWS_SECRET_ACCESS_KEY="y" * 8, SSH_AUTH_SOCK="/tmp/agent")
        res = w.run(env=env)
        self.assertEqual(res.returncode, 0)
        keys = w.b.docker_log()[0]["env"]
        for banned in ("SECRET_TEST_VALUE", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK"):
            self.assertNotIn(banned, keys)

    def test_the_runners_scope_token_reaches_the_docker_client_so_it_can_be_found_if_the_helper_dies_first(self):
        w = World(self)
        res = w.run(env=dict(os.environ, ENDORA_TASK_SCOPE="0123456789abcdef"))
        self.assertEqual(res.returncode, 0)
        self.assertIn("ENDORA_TASK_SCOPE", w.b.docker_log()[0]["env"])

    def test_stdout_is_capped_at_64_kib_on_two_mib_of_spam(self):
        w = World(self)
        w.b.docker_behavior(rule="spam", spam_mib=2)
        res = w.run()
        self.assertEqual(res.returncode, 0)
        self.assertLessEqual(len(res.stdout), 64 * 1024)
        self.assertGreater(len(res.stdout), 60 * 1024)
        self.assertIn(b"bytes cut", res.stdout)

    def test_the_cap_keeps_small_output_whole_and_exactly_64_kib_untouched(self):
        w = World(self)
        for size in (100, 64 * 1024):
            data = (b"y" * 63 + b"\n") * (size // 64)
            self.assertEqual(vc.cap_output(data), data)

    def test_cap_output_keeps_a_head_and_a_tail_within_the_cap(self):
        data = b"H" * 40000 + b"M" * 100000 + b"T" * 40000
        capped = vc.cap_output(data)
        self.assertLessEqual(len(capped), 64 * 1024)
        self.assertTrue(capped.startswith(b"H" * 1000))
        self.assertTrue(capped.endswith(b"T" * 1000))
        self.assertNotIn(b"M", capped.replace(b"bytes cut", b""))

    def test_16_kib_of_raw_output_is_kept_outside_the_tree(self):
        w = World(self)
        w.b.docker_behavior(rule="spam", spam_mib=2, spam_exit=1)
        res = w.run()
        self.assertEqual(res.returncode, 1)
        self.assertTrue(os.path.isfile(w.capture))
        size = os.path.getsize(w.capture)
        self.assertEqual(size, 16 * 1024)
        self.assertEqual(oct(os.stat(w.capture).st_mode & 0o777), "0o600")
        self.assertFalse(w.capture.startswith(os.path.join(w.scratch, "tree")))
        for target in ("tree", "base", "recheck"):
            self.assertEqual(os.listdir(os.path.join(w.scratch, target)), ["roster.py"])

    def test_the_capture_holds_the_tail_of_a_small_output_whole(self):
        w = World(self)
        w.b.docker_behavior(rule="always_fail")
        w.run()
        with open(w.capture, "rb") as fh:
            text = fh.read().decode()
        self.assertIn("AssertionError: 3 != 4", text)
        self.assertTrue(text.rstrip().endswith("FAILED (failures=1)"))

    def test_a_capture_path_inside_the_mounted_tree_is_refused_before_any_docker_call(self):
        w = World(self)
        res = w.run(**{"--capture": os.path.join(w.scratch, "tree", "capture.txt")})
        self.assertEqual(res.returncode, 2)
        self.assertEqual(w.b.docker_log(), [])

    def test_a_host_timeout_removes_the_container(self):
        w = World(self, wall=1)
        w.b.docker_behavior(rule="sleep", sleep_s=30)
        t0 = time.monotonic()
        res = w.run(**{"--host-grace": "0"})
        self.assertLess(time.monotonic() - t0, 15)
        self.assertEqual(res.returncode, 124)
        rms = [e["argv"] for e in w.b.docker_log() if e["argv"][:1] == ["rm"]]
        self.assertEqual(rms, [["rm", "-f", f"eltr-{helpers.TASK_ID}-1"]])
        self.assertIn(b"timeout", res.stdout.lower())

    def test_sigterm_and_sigint_remove_the_container_too(self):
        for sig, code in ((signal.SIGTERM, 143), (signal.SIGINT, 130)):
            with self.subTest(sig.name):
                w = World(self, wall=60)
                w.b.docker_behavior(rule="sleep", sleep_s=60)
                proc = subprocess.Popen(w.argv(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                for _ in range(100):
                    if w.runs():
                        break
                    time.sleep(0.1)
                self.assertTrue(w.runs(), "the fake docker never started")
                time.sleep(0.3)
                proc.send_signal(sig)
                proc.communicate(timeout=20)
                self.assertEqual(proc.returncode, code)
                rms = [e["argv"] for e in w.b.docker_log() if e["argv"][:1] == ["rm"]]
                self.assertEqual(rms, [["rm", "-f", f"eltr-{helpers.TASK_ID}-1"]])

    def test_a_normal_exit_does_not_need_a_removal(self):
        w = World(self)
        w.run()
        self.assertEqual([e for e in w.b.docker_log() if e["argv"][:1] == ["rm"]], [])

    def test_bad_arguments_exit_2_and_never_call_docker(self):
        w = World(self)
        cases = {
            "unknown profile": {"--profile": "nowhere/py-unittest"}, "profile with a shell word": {"--profile": "a;b/c"},
            "task id with a slash": {"--task-id": "a/b"}, "scratch of another task": {"--scratch": os.path.join(w.b.state, "work", "other")},
            "unknown target": {"--target": "../tree"}, "missing scratch": {"--scratch": os.path.join(w.b.state, "work", "none")},
        }
        for name, over in cases.items():
            with self.subTest(name):
                res = w.run(**over)
                self.assertEqual(res.returncode, 2, res.stderr)
        self.assertEqual(w.b.docker_log(), [])

    def test_a_tree_with_a_symlink_or_a_git_directory_is_refused_before_docker(self):
        w = World(self)
        os.symlink("/etc/hostname", os.path.join(w.scratch, "tree", "lnk"))
        self.assertEqual(w.run().returncode, 2)
        os.remove(os.path.join(w.scratch, "tree", "lnk"))
        os.makedirs(os.path.join(w.scratch, "tree", ".git"))
        self.assertEqual(w.run().returncode, 2)
        self.assertEqual(w.b.docker_log(), [])

    def test_a_missing_docker_binary_is_exit_127(self):
        w = World(self)
        w.b.write_config(text=w.b.config_text().replace(w.b.docker, os.path.join(w.b.root, "no-such-docker")))
        res = w.run()
        self.assertEqual(res.returncode, 127)

    def test_an_unexpected_fault_in_the_helper_is_exit_125_not_a_plain_failure_code(self):
        # F3: Python's own exit for an uncaught exception is 1, which the runner cannot tell from a failing test
        import contextlib
        import io
        from unittest import mock
        w = World(self)
        err = io.StringIO()
        with mock.patch.object(vc, "next_seq", side_effect=RuntimeError("boom")), contextlib.redirect_stderr(err):
            code = vc.entry(w.argv()[3:])
        self.assertEqual(code, 125)
        self.assertEqual(vc.HELPER_FAILED, 125)
        self.assertIn("internal error (RuntimeError)", err.getvalue())
        self.assertNotIn("boom", err.getvalue())
        self.assertEqual(w.runs(), [])

    def test_the_tree_is_never_written(self):
        w = World(self)
        mount = os.path.join(w.scratch, "tree")
        before = w.b.tree_snapshot(mount)
        w.run()
        self.assertEqual(w.b.tree_snapshot(mount), before)


if __name__ == "__main__":
    unittest.main()
