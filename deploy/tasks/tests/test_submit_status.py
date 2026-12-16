"""endora-task-submit and endora-task-status: the spool writer and the read-only lister/verifier."""
import contextlib
import errno
import io
import json
import os
import threading
import time
import unittest
from unittest import mock

import helpers
import task_common as tc
import task_runner as runner
import task_status
import task_submit

GOOD_EDIT = {"roster.py": "def pages(n, size):\n    return -(-n // size)\n"}


def run(module, argv, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("sys.stdin", io.StringIO(stdin_text)):
        code = module.main(argv)
    return code, out.getvalue(), err.getvalue()


class Submit(helpers.BenchCase):
    def submit(self, b, *extra, prompt="Fix the page count."):
        return run(task_submit, ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt", prompt, *extra])

    def test_a_good_task_is_written_once_with_the_closed_keys_and_prints_its_id(self):
        b = self.bench()
        code, out, err = self.submit(b)
        self.assertEqual(code, 0, err)
        task_id = out.strip()
        self.assertTrue(tc.is_task_id(task_id, core_form=True), task_id)
        path = os.path.join(b.spool("pending"), task_id + ".json")
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o640")
        self.assertLessEqual(os.path.getsize(path), 8192)
        with open(path, encoding="utf-8") as fh:
            body = json.load(fh)
        self.assertEqual(sorted(body), ["profile", "prompt", "schema", "submitted_at", "task_id", "via"])
        self.assertEqual((body["profile"], body["via"], body["prompt"]), ("sandbox-roster/py-unittest", "cli", "Fix the page count."))
        tc.validate_request(body, tc.load_profiles(b.config))
        self.assertEqual(os.listdir(b.spool("pending")), [task_id + ".json"])

    def test_the_spool_directories_are_private(self):
        b = self.bench()
        self.submit(b)
        for sub in tc.SPOOL_DIRS:
            self.assertEqual(oct(os.stat(b.spool(sub)).st_mode & 0o777), "0o750", sub)

    def test_it_never_touches_docker_the_repo_or_the_receipts(self):
        b = self.bench()
        snap = b.tree_snapshot(b.repo), b.tree_snapshot(b.receipts)
        self.assertEqual(self.submit(b)[0], 0)
        self.assertEqual(b.docker_log(), [])
        self.assertEqual((b.tree_snapshot(b.repo), b.tree_snapshot(b.receipts)), snap)

    def test_the_file_and_its_directory_are_fsynced(self):
        b = self.bench()
        with mock.patch("os.fsync", wraps=os.fsync) as fs:
            self.assertEqual(self.submit(b)[0], 0)
        self.assertGreaterEqual(fs.call_count, 2)

    def test_refusals_exit_2_write_nothing_and_never_echo_the_prompt(self):
        b = self.bench()
        secret = "hunter" + "2" * 9
        cases = {
            "unknown profile": ["--config", b.config, "--profile", "nowhere/py-unittest", "--prompt", secret],
            "profile without a slash": ["--config", b.config, "--profile", "sandbox-roster", "--prompt", secret],
            "4001 characters": ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt", secret + "a" * 4000],
            "a NUL": ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt", secret + "\0"],
            "an escape": ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt", secret + "\x1b[0m"],
            "an empty prompt": ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt", "  "],
            "a task id that is not Core's form": ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt", secret, "--task-id", "task-1"],
            "over 8 KiB once encoded": ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt", "\u20ac" * 4000],
            "a missing config": ["--config", os.path.join(b.root, "nope.conf"), "--profile", "sandbox-roster/py-unittest", "--prompt", secret],
        }
        for name, argv in cases.items():
            with self.subTest(name):
                code, out, err = run(task_submit, argv)
                self.assertEqual(code, 2, (out, err))
                self.assertNotIn(secret, out + err)
        self.assertFalse(os.path.exists(b.spool("pending")) and os.listdir(b.spool("pending")))

    def test_the_prompt_can_come_from_a_file_or_standard_input(self):
        b = self.bench()
        pf = os.path.join(b.root, "prompt.txt")
        with open(pf, "w") as fh:
            fh.write("From a file.")
        code, out, _ = run(task_submit, ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt-file", pf])
        self.assertEqual(code, 0)
        code2, out2, _ = run(task_submit, ["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt-file", "-"], "From stdin.")
        self.assertEqual(code2, 0)
        texts = []
        for tid in (out.strip(), out2.strip()):
            with open(os.path.join(b.spool("pending"), tid + ".json")) as fh:
                texts.append(json.load(fh)["prompt"])
        self.assertEqual(texts, ["From a file.", "From stdin."])

    def test_a_duplicate_task_id_is_refused_in_every_spool_directory(self):
        b = self.bench()
        for sub in tc.SPOOL_DIRS:
            with self.subTest(sub):
                b2 = self.bench()
                b2.put_request(sub=sub)
                code, _, err = self.submit(b2, "--task-id", helpers.TASK_ID)
                self.assertEqual(code, 2)
                self.assertIn("already", err)

    def test_the_ninth_pending_request_is_refused_and_the_eighth_is_not(self):
        b = self.bench()
        for i in range(7):
            b.put_request(b.request(task_id=f"t-20261214T1530{i:02d}Z-a1b2c{i}"))
        self.assertEqual(self.submit(b)[0], 0)
        code, _, err = self.submit(b)
        self.assertEqual(code, 2)
        self.assertIn("8", err)
        self.assertEqual(len(os.listdir(b.spool("pending"))), 8)

    def test_requests_in_other_directories_do_not_count_as_pending(self):
        b = self.bench()
        for i in range(10):
            b.put_request(b.request(task_id=f"t-20261214T1530{i:02d}Z-a1b2c{i}"), sub="done")
        self.assertEqual(self.submit(b)[0], 0)


def quiet_runner(b):
    return runner.run_one(b.config)  # it prints only on a configuration error


class Router(io.TextIOBase):
    """A stand-in for stdout or stderr that keeps each thread's text apart: `redirect_stdout` is process-wide,
    so it cannot be used by submitters that run side by side."""

    def __init__(self):
        self.bufs = {}

    def write(self, text):
        self.bufs.setdefault(threading.get_ident(), io.StringIO()).write(text)
        return len(text)

    def take(self):
        buf = self.bufs.pop(threading.get_ident(), None)
        return buf.getvalue() if buf else ""


class ThreadSafeSubmit:
    def setUp(self):
        super().setUp()
        self.out, self.err = Router(), Router()
        for name, stand_in in (("stdout", self.out), ("stderr", self.err)):
            patcher = mock.patch(f"sys.{name}", stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)

    def submit(self, b, *extra, task_id=None):
        extra = list(extra) + (["--task-id", task_id] if task_id else [])
        code = task_submit.main(["--config", b.config, "--profile", "sandbox-roster/py-unittest", "--prompt", "Fix the page count.", *extra])
        return code, self.out.take(), self.err.take()


def pending_ids(b, suffix=".json"):
    return sorted(n for n in os.listdir(b.spool("pending")) if n.endswith(suffix))


class AtomicPublication(ThreadSafeSubmit, helpers.BenchCase):
    """F1: `pending/ID.json` appears only once its complete bytes are on disk; a consumer tick between the
    first byte and the publication finds nothing to take, and an interrupted write leaves nothing behind."""

    def paused(self, b, where):
        """Run a submit in a thread that stops at `where` ("lock": staged and fsynced, lock not yet taken;
        "link": inside the lock, about to publish). Returns (thread, reached, release, result, patcher)."""
        reached, release, result = threading.Event(), threading.Event(), {}
        real_link, real_lock = os.link, tc.spool_lock

        def stop(real):
            def wrapper(*a, **kw):
                if threading.current_thread().name == "submitter":
                    reached.set()
                    self.assertTrue(release.wait(30))
                return real(*a, **kw)
            return wrapper

        patchers = [mock.patch("os.link", stop(real_link))] if where == "link" else [mock.patch.object(tc, "spool_lock", stop(real_lock))]

        def submitter():
            result["out"] = self.submit(b, task_id=helpers.TASK_ID)

        t = threading.Thread(target=submitter, name="submitter")
        return t, reached, release, result, patchers

    def finish_and_check(self, b, result):
        self.assertEqual(result["out"][0], 0, result["out"])
        self.assertEqual(result["out"][1].strip(), helpers.TASK_ID)
        self.assertEqual(os.listdir(b.spool("rejected")), [])
        self.assertEqual(b.read_receipt()["status"], "verified")
        self.assertEqual(os.listdir(b.spool("done")), [helpers.TASK_ID + ".json"])
        self.assertEqual(os.listdir(b.spool("pending")), [])

    def verified_bench(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT)
        b.docker_behavior(rule="contains:roster.py:-(-n")
        return b

    def test_a_runner_tick_between_the_staged_write_and_the_publication_neither_rejects_nor_loses_the_request(self):
        b = self.verified_bench()
        t, reached, release, result, patchers = self.paused(b, "lock")
        with patchers[0]:
            t.start()
            try:
                self.assertTrue(reached.wait(30), "the submitter never reached its publication step")
                staged = os.listdir(b.spool("pending"))
                self.assertEqual(pending_ids(b), [], staged)
                self.assertEqual(len(staged), 1, staged)
                self.assertFalse(staged[0].endswith(".json"), "the staging name must not look like a request")
                with open(os.path.join(b.spool("pending"), staged[0]), encoding="utf-8") as fh:
                    self.assertEqual(json.load(fh)["task_id"], helpers.TASK_ID, "the staged file is already complete")
                self.assertEqual(quiet_runner(b), 0, "a tick with only a staged file has nothing to do")
                self.assertEqual(os.listdir(b.spool("rejected")), [])
                self.assertEqual(os.listdir(b.spool("pending")), staged)
            finally:
                release.set()
                t.join(30)
        self.assertEqual(os.listdir(b.spool("pending")), [helpers.TASK_ID + ".json"])
        self.assertEqual(quiet_runner(b), 0)
        self.finish_and_check(b, result)

    def test_a_runner_tick_in_the_middle_of_the_first_write_cannot_reject_a_request_that_is_being_written(self):
        # the review's exact interleaving: stop the submitter at its first write into the pending directory
        b = self.verified_bench()
        reached, release, result = threading.Event(), threading.Event(), {}
        real_write = os.write

        def paused_write(fd, data):
            if threading.current_thread().name == "submitter" and os.readlink(f"/proc/self/fd/{fd}").startswith(b.spool("pending")) \
                    and not reached.is_set():
                reached.set()
                self.assertTrue(release.wait(30))
            return real_write(fd, data)

        def submitter():
            result["out"] = self.submit(b, task_id=helpers.TASK_ID)

        t = threading.Thread(target=submitter, name="submitter")
        with mock.patch("os.write", paused_write):
            t.start()
            try:
                self.assertTrue(reached.wait(30))
                self.assertEqual(quiet_runner(b), 0)
                self.assertEqual(os.listdir(b.spool("rejected")), [], "the runner rejected a request that was still being written")
            finally:
                release.set()
                t.join(30)
        self.assertEqual(os.listdir(b.spool("pending")), [helpers.TASK_ID + ".json"])
        self.assertEqual(quiet_runner(b), 0)
        self.finish_and_check(b, result)

    def test_a_runner_tick_during_the_publication_waits_and_then_takes_the_complete_request(self):
        b = self.verified_bench()
        t, reached, release, result, patchers = self.paused(b, "link")
        ticked = {}
        with patchers[0]:
            t.start()
            try:
                self.assertTrue(reached.wait(30))
                tick = threading.Thread(target=lambda: ticked.setdefault("code", quiet_runner(b)))
                tick.start()
                tick.join(0.5)
                self.assertTrue(tick.is_alive(), "the tick must wait for the publication, not read around it")
                self.assertEqual(os.listdir(b.spool("rejected")), [])
            finally:
                release.set()
                t.join(30)
                tick.join(60)
        self.assertEqual(ticked["code"], 0)
        self.finish_and_check(b, result)

    def test_the_published_file_is_complete_and_fsynced_before_it_appears(self):
        b = self.bench()
        order = []
        real_fsync, real_link = os.fsync, os.link

        def fsync(fd):
            order.append(("fsync", os.readlink(f"/proc/self/fd/{fd}")))
            return real_fsync(fd)

        def link(src, dst, *a, **kw):
            with open(src, "rb") as fh:
                order.append(("link", len(fh.read())))
            return real_link(src, dst, *a, **kw)

        with mock.patch("os.fsync", fsync), mock.patch("os.link", link):
            self.assertEqual(self.submit(b)[0], 0)
        kinds = [k for k, _ in order]
        self.assertEqual(kinds[0], "fsync", order)
        self.assertLess(kinds.index("fsync"), kinds.index("link"), "the contents are fsynced before the link")
        self.assertEqual(kinds[-1], "fsync", "the directory is fsynced after the publication")
        self.assertTrue(order[0][1].split("/")[-1].startswith("."), order[0])
        self.assertGreater(dict(order)["link"], 100)

    def test_a_write_that_fails_leaves_no_request_no_staging_file_and_no_rejection(self):
        b = self.bench()
        real_write = os.write

        def failing(fd, data):
            if os.readlink(f"/proc/self/fd/{fd}").startswith(b.spool("pending")):
                raise OSError(errno.ENOSPC, "no space")
            return real_write(fd, data)

        with mock.patch("os.write", failing):
            code, out, err = self.submit(b)
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(os.listdir(b.spool("pending")), [])
        self.assertEqual(os.listdir(b.spool("rejected")), [])

    def test_an_interrupt_at_any_step_leaves_no_staging_file(self):
        for step in ("fsync", "link"):
            with self.subTest(step):
                b = self.bench()
                with mock.patch(f"os.{step}", side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        self.submit(b)
                self.assertEqual(os.listdir(b.spool("pending")), [])

    def test_a_short_write_is_completed_never_published_short(self):
        b = self.bench()
        real_write = os.write

        def dribble(fd, data):
            return real_write(fd, bytes(data)[:7])

        with mock.patch("os.write", dribble):
            code, out, err = self.submit(b)
        self.assertEqual(code, 0, err)
        with open(os.path.join(b.spool("pending"), out.strip() + ".json"), encoding="utf-8") as fh:
            tc.validate_request(json.load(fh), tc.load_profiles(b.config))

    def test_a_staging_file_left_by_a_crash_is_ignored_not_counted_and_pruned_when_old(self):
        b = self.bench()
        b.put_request()
        os.makedirs(b.spool("pending"), exist_ok=True)
        stale = os.path.join(b.spool("pending"), ".tmp-4242-deadbeef")
        fresh = os.path.join(b.spool("pending"), ".tmp-4243-cafe")
        for path in (stale, fresh):
            with open(path, "w") as fh:
                fh.write('{"half": ')
        old = time.time() - 7200
        os.utime(stale, (old, old))
        for i in range(7):
            b.put_request(b.request(task_id=f"t-20261214T1530{i:02d}Z-a1b2c{i}"))
        self.assertEqual(len(pending_ids(b)), 8)
        self.assertEqual(self.submit(b)[0], 2, "eight real requests are the bound")
        os.unlink(os.path.join(b.spool("pending"), helpers.TASK_ID + ".json"))
        self.assertEqual(self.submit(b)[0], 0, "staging files never count against the bound of eight")
        quiet_runner(b)
        self.assertEqual(os.listdir(b.spool("rejected")), [], "a staging file is never rejected as a request")
        self.assertFalse(os.path.exists(stale), "a staging file older than an hour is removed")
        self.assertTrue(os.path.exists(fresh), "a recent one may belong to a submitter that is still writing")

    def test_a_duplicate_is_refused_in_every_directory_even_with_a_collision_suffix(self):
        for sub, name in (("pending", ""), ("running", ""), ("done", ""), ("rejected", ""), ("rejected", ".2")):
            with self.subTest(sub + name):
                b = self.bench()
                path = b.put_request(sub=sub)
                if name:
                    os.rename(path, path[: -len(".json")] + name + ".json")
                code, _, err = self.submit(b, task_id=helpers.TASK_ID)
                self.assertEqual(code, 2)
                self.assertIn("already", err)
                self.assertEqual([n for n in os.listdir(b.spool("pending")) if n.startswith(".")], [])


class SpoolLock(ThreadSafeSubmit, helpers.BenchCase):
    """F2: the duplicate check, the bound of eight and the publication are one transaction under a short
    spool lock that the runner also takes for its own state moves, and never across model execution."""

    def race(self, b, ids):
        """Start one submitter per id together, each held for 0.2 s right after it has listed the pending
        directory, so that without a lock every submitter decides on the same stale picture."""
        real_listdir = os.listdir
        start = threading.Barrier(len(ids), timeout=30)
        results, threads = [None] * len(ids), []

        def slow_listdir(path="."):
            names = real_listdir(path)
            if str(path).endswith("pending") and threading.current_thread() in threads:
                time.sleep(0.2)
            return names

        def worker(n):
            start.wait()
            results[n] = self.submit(b, task_id=ids[n])

        with mock.patch("os.listdir", slow_listdir):
            threads.extend(threading.Thread(target=worker, args=(n,)) for n in range(len(ids)))
            for t in threads:
                t.start()
            for t in threads:
                t.join(60)
        return results

    def seed(self, b, n):
        for i in range(n):
            b.put_request(b.request(task_id=f"t-20261214T1530{i:02d}Z-a1b2c{i}"))

    def test_two_submitters_racing_at_seven_pending_let_exactly_one_in(self):
        b = self.bench()
        self.seed(b, 7)
        results = self.race(b, ["t-20261214T160000Z-aaaaaa", "t-20261214T160001Z-bbbbbb"])
        codes = sorted(r[0] for r in results)
        self.assertEqual(codes, [0, 2], results)
        self.assertEqual(len(pending_ids(b)), 8)
        refused = next(r for r in results if r[0] == 2)
        self.assertIn("8", refused[2])

    def test_several_submitters_at_the_bound_never_push_pending_past_eight(self):
        b = self.bench()
        self.seed(b, 6)
        ids = [f"t-20261214T16000{i}Z-a1b2c{i}" for i in range(5)]
        results = self.race(b, ids)
        self.assertEqual(sorted(r[0] for r in results), [0, 0, 2, 2, 2], results)
        self.assertEqual(len(pending_ids(b)), 8)

    def test_two_submitters_racing_with_the_same_task_id_let_exactly_one_in(self):
        b = self.bench()
        results = self.race(b, ["t-20261214T160000Z-aaaaaa"] * 2)
        self.assertEqual(sorted(r[0] for r in results), [0, 2], results)
        self.assertEqual(pending_ids(b), ["t-20261214T160000Z-aaaaaa.json"])
        self.assertIn("already", next(r for r in results if r[0] == 2)[2])

    def test_a_submit_is_never_blocked_by_a_model_that_is_running(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT)
        b.docker_behavior(rule="contains:roster.py:-(-n")
        b.put_request()
        real = runner.run_group
        seen = {}

        def run_group(argv, **kw):
            if "--workdir" in argv:
                t0 = time.monotonic()
                seen["submit"] = self.submit(b, task_id="t-20261214T170000Z-cccccc")
                seen["took"] = time.monotonic() - t0
                seen["running"] = os.listdir(b.spool("running"))
            return real(argv, **kw)

        with mock.patch.object(runner, "run_group", run_group):
            self.assertEqual(quiet_runner(b), 0)
        self.assertEqual(seen["running"], [helpers.TASK_ID + ".json"], "the model was running when the submit was made")
        self.assertEqual(seen["submit"][0], 0, seen["submit"])
        self.assertLess(seen["took"], 5)

    def test_the_runners_state_moves_wait_for_the_spool_lock(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT)
        b.docker_behavior(rule="contains:roster.py:-(-n")
        b.put_request()
        spool = os.path.join(b.state, "spool")
        held, done = threading.Event(), {}

        def take():
            held.wait(30)
            done["code"] = quiet_runner(b)

        t = threading.Thread(target=take)
        with tc.spool_lock(spool):
            t.start()
            held.set()
            time.sleep(0.5)
            self.assertEqual(os.listdir(b.spool("pending")), [helpers.TASK_ID + ".json"], "the runner took a request under another holder's lock")
            self.assertNotIn("code", done)
        t.join(60)
        self.assertEqual(done["code"], 0)
        self.assertEqual(os.listdir(b.spool("done")), [helpers.TASK_ID + ".json"])

    def test_the_lock_gives_up_with_an_error_instead_of_waiting_forever(self):
        b = self.bench()
        spool = os.path.join(b.state, "spool")
        os.makedirs(spool)
        with tc.spool_lock(spool):
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                with tc.spool_lock(spool, wait=0.3):
                    self.fail("the lock was taken twice")
            self.assertLess(time.monotonic() - t0, 5)
        with tc.spool_lock(spool, wait=0.3):
            pass

    def test_a_submit_that_cannot_get_the_lock_exits_1_and_writes_nothing(self):
        b = self.bench()
        spool = os.path.join(b.state, "spool")
        self.assertEqual(self.submit(b)[0], 0)
        os.unlink(os.path.join(b.spool("pending"), os.listdir(b.spool("pending"))[0]))
        with mock.patch.object(tc, "SPOOL_LOCK_WAIT_S", 0.2), tc.spool_lock(spool):
            code, out, err = self.submit(b)
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(os.listdir(b.spool("pending")), [])


class Status(helpers.BenchCase):
    def write_receipt(self, b, **over):
        fields = dict(task_id=helpers.TASK_ID, submitted_at=helpers.SUBMITTED, finished_at="2026-12-14T15:31:10Z", status="verified",
                      stop_reason="finish", patch_recheck="passed", mac_guard_ok=True, edits=1, elapsed_ms=34000, diff_bytes=0,
                      diff_sha256=tc.EMPTY_SHA, output=["OK"], offload_sha256="sha256:" + "d" * 64, verifier_id="py-unittest",
                      workdir_label="sandbox-roster")
        fields.update(over)
        receipt = tc.build_receipt(**fields)
        os.makedirs(os.path.dirname(b.receipt_path()), exist_ok=True)
        with open(b.receipt_path(fields["task_id"]), "wb") as fh:
            fh.write(tc.receipt_bytes(receipt))
        return receipt

    def status(self, b, *extra):
        return run(task_status, ["--config", b.config, *extra])

    def test_it_lists_counts_and_entries_per_directory(self):
        b = self.bench()
        b.put_request(b.request(task_id="t-20261214T153001Z-a1b2c1"), sub="pending")
        b.put_request(b.request(task_id="t-20261214T153002Z-a1b2c2"), sub="done")
        b.put_request(b.request(task_id="t-20261214T153003Z-a1b2c3"), sub="rejected")
        with open(os.path.join(b.spool("rejected"), "t-20261214T153003Z-a1b2c3.note"), "w") as fh:
            fh.write("the profile is not in the allow-list\n")
        code, out, _ = self.status(b, "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual({k: v["count"] for k, v in data["spool"].items()}, {"pending": 1, "running": 0, "done": 1, "rejected": 1})
        self.assertEqual(data["spool"]["rejected"]["entries"][0]["note"], "the profile is not in the allow-list")
        text = self.status(b)[1]
        self.assertIn("pending: 1", text)
        self.assertIn("rejected: 1", text)

    def test_a_task_shows_its_receipt_and_patch_paths(self):
        b = self.bench()
        self.write_receipt(b)
        os.makedirs(os.path.join(b.state, "patches"), exist_ok=True)
        with open(os.path.join(b.state, "patches", helpers.TASK_ID + ".patch"), "w") as fh:
            fh.write("")
        code, out, _ = self.status(b, "--task", helpers.TASK_ID, "--json")
        self.assertEqual(code, 0)
        info = json.loads(out)
        self.assertEqual(info["receipt"], b.receipt_path())
        self.assertTrue(info["patch"].endswith(helpers.TASK_ID + ".patch"))
        self.assertEqual(info["status"], "verified")

    def test_verify_passes_on_an_untouched_receipt_and_prints_the_digest_core_shows(self):
        b = self.bench()
        r = self.write_receipt(b)
        code, out, _ = self.status(b, "--verify", helpers.TASK_ID)
        self.assertEqual(code, 0)
        self.assertIn("receipt: " + r["receipt_sha256"], out)

    def test_verify_fails_on_a_tampered_receipt(self):
        b = self.bench()
        self.write_receipt(b)
        path = b.receipt_path()
        with open(path) as fh:
            data = json.load(fh)
        data["edits"] = 5
        with open(path, "w") as fh:
            json.dump(data, fh)
        code, out, err = self.status(b, "--verify", helpers.TASK_ID)
        self.assertEqual(code, 1)
        self.assertNotIn("OK", out)
        self.assertIn("does not match", out + err)

    def test_verify_fails_when_the_receipt_is_missing_or_unreadable(self):
        b = self.bench()
        self.assertEqual(self.status(b, "--verify", helpers.TASK_ID)[0], 2)
        os.makedirs(os.path.dirname(b.receipt_path()), exist_ok=True)
        with open(b.receipt_path(), "w") as fh:
            fh.write('{"a": 1, "a": 2}')
        self.assertEqual(self.status(b, "--verify", helpers.TASK_ID)[0], 2)

    def test_verify_refuses_an_id_that_could_name_a_path(self):
        b = self.bench()
        self.assertEqual(self.status(b, "--verify", "../latest")[0], 2)

    def test_it_never_writes(self):
        b = self.bench()
        self.write_receipt(b)
        snap = b.tree_snapshot(b.receipts)
        self.status(b)
        self.status(b, "--verify", helpers.TASK_ID)
        self.assertEqual(b.tree_snapshot(b.receipts), snap)


if __name__ == "__main__":
    unittest.main()
