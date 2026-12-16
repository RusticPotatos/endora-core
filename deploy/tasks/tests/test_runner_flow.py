"""task_runner run-one: the spool, the preflight, the copies, the lock and crash recovery (C.4, C.5, B4)."""
import contextlib
import fcntl
import io
import json
import os
import shlex
import stat
import subprocess
import sys
import time
import unittest
from unittest import mock

import helpers
import task_common as tc
import task_runner as runner

RUNNER = os.path.join(helpers.TASKS_DIR, "task_runner.py")
GOOD_EDIT = {"roster.py": "def pages(n, size):\n    return -(-n // size)\n"}
PASSES_WHEN_FIXED = "contains:roster.py:-(-n"
ALLOWED_ENV = {"PATH", "HOME", "LANG", "LC_ALL", "TZ", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR",
                "LC_CTYPE", "PYTHONDONTWRITEBYTECODE", "ENDORA_TASK_SCOPE"}  # the last is the runner's own random token


def go(b, env=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        if env:
            with mock.patch.dict(os.environ, env):
                code = runner.run_one(b.config)
        else:
            code = runner.run_one(b.config)
    return code


def verified_world(test, **kw):
    b = test.bench(**kw)
    b.offload_behavior(write=GOOD_EDIT, finish_summary="FINISH_SUMMARY_MARKER", detail="DETAIL_MARKER", record_tree=True)
    b.docker_behavior(rule=PASSES_WHEN_FIXED)
    b.put_request()
    return b


class HappyPath(helpers.BenchCase):
    def test_a_task_runs_end_to_end_and_writes_a_verified_receipt(self):
        b = verified_world(self)
        self.assertEqual(go(b), 0)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["exit_code"], r["patch_recheck"], r["stop_reason"], r["mac_guard_ok"]),
                         ("verified", 0, "passed", "finish", True))
        patch_path = os.path.join(b.state, "patches", helpers.TASK_ID + ".patch")
        with open(patch_path, "rb") as fh:
            patch = fh.read()
        self.assertGreater(len(patch), 0)
        self.assertEqual((r["diff_bytes"], r["diff_sha256"]), (len(patch), helpers.digest_of(patch)))
        self.assertEqual(oct(os.stat(patch_path).st_mode & 0o777), "0o600")
        self.assertIn("OK", r["verifier_output_excerpt"])
        self.assertEqual(r["offload_sha256"], b.offload_sha())
        self.assertEqual((r["workdir_label"], r["verifier_id"], r["task_id"]), ("sandbox-roster", "py-unittest", helpers.TASK_ID))

    def test_the_request_ends_in_done_the_copy_is_gone_and_latest_equals_the_task_receipt(self):
        b = verified_world(self)
        go(b)
        self.assertEqual(os.listdir(b.spool("done")), [helpers.TASK_ID + ".json"])
        self.assertEqual(os.listdir(b.spool("pending")), [])
        self.assertEqual(os.listdir(b.spool("running")), [])
        self.assertFalse(os.path.exists(os.path.join(b.state, "work", helpers.TASK_ID)))
        self.assertEqual(sorted(os.listdir(os.path.dirname(b.receipt_path()))), ["latest.json", helpers.TASK_ID + ".json"])
        with open(b.receipt_path()) as a, open(b.receipt_path(name="latest.json")) as c:
            self.assertEqual(a.read(), c.read())

    def test_the_receipt_has_exactly_19_keys_and_never_the_models_own_words(self):
        b = verified_world(self)
        go(b)
        r = b.read_receipt()
        self.assertEqual(sorted(r), sorted(tc.KEYS))
        text = json.dumps(r)
        for banned in ("FINISH_SUMMARY_MARKER", "DETAIL_MARKER", "diff_excerpt", "finish_summary", "detail"):
            self.assertNotIn(banned, text)

    def test_local_offload_is_run_with_the_exact_fixed_argument_list(self):
        b = verified_world(self)
        go(b)
        entry = b.offload_log()[0]
        argv = entry["argv"]
        work = os.path.join(b.state, "work", helpers.TASK_ID)

        def val(flag):
            return argv[argv.index(flag) + 1]

        self.assertEqual(val("--workdir"), os.path.join(work, "tree"))
        self.assertEqual(val("--task-file"), os.path.join(work, "prompt.txt"))
        self.assertEqual(entry["prompt"], "Fix the page count.")
        self.assertFalse(val("--task-file").startswith(os.path.join(work, "tree")))
        self.assertEqual(val("--mac-ssh-target"), helpers.MAC_TARGET)
        self.assertEqual((val("--wall-cap"), val("--max-turns"), val("--max-tokens")), ("30", "12", "2048"))
        self.assertEqual(val("--receipt"), os.path.join(b.state, "raw", helpers.TASK_ID + ".json"))
        self.assertEqual([argv[i + 1] for i, x in enumerate(argv) if x == "--protect"], ["test_*.py", "conftest.py"])
        self.assertNotIn("--skip-mac-guard", argv)
        self.assertGreater(float(val("--verifier-timeout")), b.wall + 1)

    def test_the_verifier_argument_is_the_fixed_helper_with_a_profile_and_a_task_id_only(self):
        b = verified_world(self)
        go(b)
        argv = b.offload_log()[0]["argv"]
        words = shlex.split(argv[argv.index("--verifier") + 1])
        self.assertEqual(words[1:3], ["-B", os.path.join(helpers.TASKS_DIR, "verifier_container.py")])
        flags = dict(zip(words[3::2], words[4::2]))
        self.assertEqual(flags["--profile"], "sandbox-roster/py-unittest")
        self.assertEqual(flags["--task-id"], helpers.TASK_ID)
        self.assertEqual(flags["--target"], "tree")
        self.assertEqual(set(flags), {"--config", "--profile", "--task-id", "--scratch", "--target", "--capture"})
        self.assertNotIn("python3 -m unittest", argv[argv.index("--verifier") + 1])

    def test_the_environment_given_to_local_offload_is_scrubbed(self):
        b = verified_world(self)
        env = {"SECRET_TEST_VALUE": "x" * 8, "AWS_SECRET_ACCESS_KEY": "y" * 8, "SSH_AUTH_SOCK": "/tmp/agent", "PYTHONPATH": "/evil",
               "GIT_DIR": "/evil", "GIT_SSH_COMMAND": "evil", "LD_PRELOAD": "/evil.so"}
        go(b, env)
        got = b.offload_log()[0]["env"]
        self.assertLessEqual(set(got), ALLOWED_ENV, sorted(set(got) - ALLOWED_ENV))
        self.assertEqual(got["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertRegex(got["ENDORA_TASK_SCOPE"], r"\A[0-9a-f]{16}\Z")
        self.assertIn("PATH", got)
        self.assertEqual(got.get("HOME"), os.environ.get("HOME"))

    def test_no_dot_git_ever_reaches_a_mounted_tree_and_every_mount_is_read_only(self):
        b = verified_world(self)
        go(b)
        runs = [e for e in b.docker_log() if e["argv"][:1] == ["run"]]
        self.assertGreaterEqual(len(runs), 2)
        for e in runs:
            self.assertNotIn(".git", e["mount_ls"])
            self.assertIn("roster.py", e["mount_ls"])
            mounts = [e["argv"][i + 1] for i, x in enumerate(e["argv"]) if x == "-v"]
            self.assertEqual(len(mounts), 1)
            self.assertTrue(mounts[0].endswith(":/work:ro"))

    def test_the_copy_is_the_committed_ref_not_the_dirty_working_tree(self):
        b = verified_world(self)
        with open(os.path.join(b.repo, "roster.py"), "a") as fh:
            fh.write("# uncommitted edit\n")
        with open(os.path.join(b.repo, "untracked.txt"), "w") as fh:
            fh.write("not committed\n")
        go(b)
        tree = b.offload_tree()
        self.assertEqual(tree["roster.py"], "def pages(n, size):\n    return n // size\n")
        self.assertNotIn("untracked.txt", tree)
        self.assertNotIn(".git/", tree)
        self.assertFalse(any(k.startswith(".git") for k in tree))

    def test_the_owners_clone_is_never_written_and_its_hostile_config_never_runs(self):
        b = verified_world(self)
        marker = os.path.join(b.root, "fsmonitor-ran")
        hook = os.path.join(b.repo, ".git", "hooks", "post-checkout")
        with open(hook, "w") as fh:
            fh.write(f"#!/bin/sh\ntouch {marker}\n")
        os.chmod(hook, 0o755)
        helpers.git(b.repo, "config", "core.fsmonitor", f"touch {marker}")
        helpers.git(b.repo, "config", "core.hooksPath", os.path.join(b.repo, ".git", "hooks"))
        quiet = ("-c", "core.fsmonitor=false", "status", "--porcelain")
        before = b.tree_snapshot(os.path.join(b.repo, ".git", "hooks")), helpers.git(b.repo, *quiet).stdout
        head = helpers.git(b.repo, "rev-parse", "HEAD").stdout
        go(b)
        self.assertFalse(os.path.exists(marker))
        self.assertEqual((b.tree_snapshot(os.path.join(b.repo, ".git", "hooks")), helpers.git(b.repo, *quiet).stdout), before)
        self.assertEqual(helpers.git(b.repo, "rev-parse", "HEAD").stdout, head)

    def test_every_git_call_runs_with_the_system_and_global_config_off_and_the_safe_flags(self):
        b = verified_world(self)
        go(b)
        calls = b.git_log()
        subs = [next(a for a in c["argv"] if a in ("rev-parse", "archive", "diff", "apply")) for c in calls]
        self.assertEqual(subs, ["rev-parse", "archive", "archive", "diff", "archive", "apply"])
        flags = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.symlinks=false"]
        for c in calls:
            self.assertEqual(c["env"].get("GIT_CONFIG_NOSYSTEM"), "1")
            self.assertEqual(c["env"].get("GIT_CONFIG_GLOBAL"), "/dev/null")
            self.assertTrue(set(c["env"]) <= {"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_CEILING_DIRECTORIES", "GIT_TERMINAL_PROMPT"}, c["env"])
            for i in range(0, 6, 2):
                self.assertIn(flags[i + 1], c["argv"])
        diff = next(c for c in calls if "diff" in c["argv"])
        tail = diff["argv"][diff["argv"].index("diff"):]
        self.assertEqual(tail, ["diff", "--no-index", "--no-color", "--no-ext-diff", "--no-textconv", "--", "base", "tree"])
        self.assertEqual(diff["cwd"], os.path.join(b.state, "work", helpers.TASK_ID))
        rev = next(c for c in calls if "rev-parse" in c["argv"])
        self.assertIn("--verify", rev["argv"])
        self.assertTrue(rev["argv"][-1].startswith("main"))

    def test_an_untracked_new_file_is_part_of_the_diff_and_the_recheck_proves_it(self):
        b = self.bench()
        b.offload_behavior(write={"helper_new.py": "VALUE = 1\n"})
        b.docker_behavior(rule="file_exists:helper_new.py")
        b.put_request()
        self.assertEqual(go(b), 0)
        r = b.read_receipt()
        self.assertEqual((r["status"], r["patch_recheck"]), ("verified", "passed"))
        with open(os.path.join(b.state, "patches", helpers.TASK_ID + ".patch")) as fh:
            self.assertIn("+++ b/helper_new.py", fh.read())

    def test_a_hostile_repository_above_the_work_directory_is_never_consulted(self):
        b = self.bench()
        marker = os.path.join(b.root, "parent-fsmonitor")
        helpers.git(b.root, "init", "-q")
        helpers.git(b.root, "config", "core.fsmonitor", f"touch {marker}")
        helpers.git(b.root, "config", "core.hooksPath", b.bin)
        b.docker_behavior(rule="always_pass")
        b.offload_behavior(write=GOOD_EDIT)
        b.put_request()
        go(b)
        self.assertFalse(os.path.exists(marker))
        for c in b.git_log():
            if "diff" in c["argv"] or "apply" in c["argv"]:
                self.assertIn("GIT_CEILING_DIRECTORIES", c["env"])

    def test_the_runner_makes_missing_state_directories_private(self):
        b = verified_world(self)
        go(b)
        for sub, mode in (("spool/pending", "0o750"), ("work", "0o700"), ("patches", "0o700"), ("raw", "0o700")):
            self.assertEqual(oct(os.stat(os.path.join(b.state, sub)).st_mode & 0o777), mode, sub)

    def test_exit_codes_follow_the_receipt_through_main(self):
        b = verified_world(self)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(runner.main(["run-one", "--config", b.config]), 0)
        b2 = self.bench()
        b2.offload_behavior(mode="failed_stop")
        b2.docker_behavior(rule="always_fail")
        b2.put_request()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(runner.main(["run-one", "--config", b2.config]), 1)

    def test_nothing_pending_is_exit_0_and_touches_no_docker(self):
        b = self.bench()
        self.assertEqual(go(b), 0)
        self.assertEqual(b.docker_log(), [])
        self.assertEqual(b.offload_log(), [])


class Preflight(helpers.BenchCase):
    def prep_failed(self, b, expect_note):
        self.assertEqual(go(b), 2)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["stop_reason"], r["patch_recheck"], r["exit_code"]), ("unavailable", "prep_failed", "skipped", 2))
        self.assertTrue(any(expect_note in line for line in r["verifier_output_excerpt"]), r["verifier_output_excerpt"])
        self.assertEqual(b.offload_log(), [], "local_offload must not start after a failed preflight")
        for e in b.docker_log():
            self.assertNotEqual(e["argv"][0], "pull")
            self.assertNotEqual(e["argv"][:1], ["run"])
        self.assertEqual(os.listdir(b.spool("done")), [helpers.TASK_ID + ".json"])

    def test_a_missing_ref(self):
        b = self.bench()
        b.write_config(text=b.config_text().replace(" main\n", " no-such-ref\n"))
        b.put_request()
        self.prep_failed(b, "ref")

    def test_a_missing_repository(self):
        b = self.bench()
        b.write_config(text=b.config_text().replace(b.repo, os.path.join(b.root, "repos", "gone")))
        b.put_request()
        self.prep_failed(b, "ref")

    def test_an_image_that_is_not_present_is_never_pulled(self):
        b = self.bench()
        b.docker_behavior(missing_image=True)
        b.put_request()
        self.prep_failed(b, "image")
        inspect = [e["argv"] for e in b.docker_log() if e["argv"][:2] == ["image", "inspect"]]
        self.assertEqual(inspect, [["image", "inspect", helpers.IMAGE]])

    def test_docker_that_does_not_answer(self):
        b = self.bench()
        b.docker_behavior(info_fail=True)
        b.put_request()
        self.prep_failed(b, "docker")

    def test_not_enough_free_disk_space(self):
        b = self.bench()
        b.write_config(text=b.config_text().replace("min_free_mb=1 ", "min_free_mb=1000000 "))
        b.put_request()
        self.prep_failed(b, "disk")

    def test_the_pinned_digest_of_local_offload_must_match(self):
        b = self.bench()
        b.write_config(offload_sha="sha256:" + "0" * 64)
        b.put_request()
        self.prep_failed(b, "digest")

    def test_a_changed_local_offload_is_refused_even_by_one_byte(self):
        b = self.bench()
        with open(b.offload, "a") as fh:
            fh.write("# one more byte\n")
        b.put_request()
        self.prep_failed(b, "digest")

    def test_a_tree_over_the_caps_is_refused_as_prep_failed(self):
        files = {f"f{i}.txt": "x" for i in range(5001)}
        b = self.bench(repo_files=files)
        b.put_request()
        self.prep_failed(b, "copy")

    def test_a_symlink_committed_to_the_ref_is_refused_as_prep_failed(self):
        b = self.bench()
        os.symlink("/etc/hostname", os.path.join(b.repo, "lnk"))
        helpers.git(b.repo, "add", "lnk")
        helpers.git(b.repo, "commit", "-q", "-m", "link")
        b.put_request()
        self.prep_failed(b, "copy")

    def test_a_missing_mac_target_in_the_configuration_is_a_config_error_not_a_skipped_guard(self):
        b = self.bench()
        b.write_config(text=b.config_text().replace(f"mac_ssh_target={helpers.MAC_TARGET} ", ""))
        b.put_request()
        self.assertEqual(go(b), 2)
        self.assertEqual(b.offload_log(), [])
        self.assertEqual(os.listdir(b.spool("pending")), [helpers.TASK_ID + ".json"])

    def test_a_missing_receipts_root_is_never_created(self):
        b = self.bench()
        os.rmdir(os.path.join(b.receipts, "sandbox-roster", "py-unittest"))
        os.rmdir(os.path.join(b.receipts, "sandbox-roster"))
        os.rmdir(b.receipts)
        b.put_request()
        self.assertEqual(go(b), 2)
        self.assertFalse(os.path.exists(b.receipts))
        self.assertEqual(os.listdir(b.spool("pending")), [helpers.TASK_ID + ".json"])

    def test_the_profile_directory_is_made_under_an_existing_root_and_the_root_keeps_its_inode(self):
        b = verified_world(self)
        os.rmdir(os.path.join(b.receipts, "sandbox-roster", "py-unittest"))
        os.rmdir(os.path.join(b.receipts, "sandbox-roster"))
        ino = os.stat(b.receipts).st_ino
        go(b)
        self.assertEqual(os.stat(b.receipts).st_ino, ino)
        self.assertTrue(os.path.isfile(b.receipt_path()))


class Spool(helpers.BenchCase):
    def rejected(self, b, task_id=helpers.TASK_ID):
        self.assertTrue(os.path.isfile(os.path.join(b.spool("rejected"), task_id + ".json")))
        self.assertTrue(os.path.isfile(os.path.join(b.spool("rejected"), task_id + ".note")))
        self.assertFalse(os.path.exists(b.receipt_path(task_id)))
        self.assertFalse(os.path.exists(b.receipt_path(name="latest.json")))

    def test_invalid_requests_are_rejected_with_a_note_and_no_receipt(self):
        secret = "hunter" + "2" * 9
        cases = {
            "unknown profile": lambda b: b.request(profile="nowhere/py-unittest", prompt=secret),
            "extra key": lambda b: b.request(command="rm -rf /", prompt=secret),
            "path key": lambda b: b.request(workdir="/etc", prompt=secret),
            "NUL in the prompt": lambda b: b.request(prompt=secret + "\0"),
            "prompt too long": lambda b: b.request(prompt=secret + "a" * 4000),
            "not Core's task id": lambda b: b.request(task_id="task-1", prompt=secret),
            "a future submission time": lambda b: b.request(submitted=tc.utc_string(time.time() + 3600), prompt=secret),
        }
        for name, make in cases.items():
            with self.subTest(name):
                b = self.bench()
                body = make(b)
                b.put_request(body)
                self.assertEqual(go(b), 0)
                self.rejected(b, body["task_id"])
                with open(os.path.join(b.spool("rejected"), body["task_id"] + ".note")) as fh:
                    self.assertNotIn(secret, fh.read())
                self.assertEqual(b.offload_log(), [])

    def test_an_oversized_request_file_a_symlinked_one_and_junk_are_rejected(self):
        b = self.bench()
        d = b.spool("pending")
        os.makedirs(d)
        big = os.path.join(d, "t-20261214T153001Z-a1b2c1.json")
        with open(big, "w") as fh:
            fh.write(json.dumps(b.request(task_id="t-20261214T153001Z-a1b2c1", pad="x" * 9000)))
        real = os.path.join(b.root, "real.json")
        with open(real, "w") as fh:
            json.dump(b.request(task_id="t-20261214T153002Z-a1b2c2"), fh)
        os.symlink(real, os.path.join(d, "t-20261214T153002Z-a1b2c2.json"))
        with open(os.path.join(d, "t-20261214T153003Z-a1b2c3.json"), "w") as fh:
            fh.write("{not json")
        for _ in range(3):
            go(b)
        self.assertEqual(sorted(n for n in os.listdir(b.spool("rejected")) if n.endswith(".json")),
                         ["t-20261214T153001Z-a1b2c1.json", "t-20261214T153002Z-a1b2c2.json", "t-20261214T153003Z-a1b2c3.json"])
        self.assertEqual(b.offload_log(), [])

    def test_a_duplicate_task_id_is_rejected_when_it_already_ran_or_was_rejected_or_has_a_receipt(self):
        for sub in ("done", "rejected", "running"):
            with self.subTest(sub):
                b = self.bench()
                b.put_request(sub=sub)
                b.put_request(sub="pending")
                go(b)
                if sub != "running":
                    self.assertTrue(os.path.isfile(os.path.join(b.spool("rejected"), helpers.TASK_ID + ".note")))
                self.assertEqual(b.offload_log(), [])
        b = self.bench()
        os.makedirs(os.path.dirname(b.receipt_path()), exist_ok=True)
        with open(b.receipt_path(), "w") as fh:
            fh.write("{}")
        b.put_request()
        go(b)
        self.assertTrue(os.path.isfile(os.path.join(b.spool("rejected"), helpers.TASK_ID + ".note")))
        self.assertEqual(b.offload_log(), [])

    def test_a_bad_request_does_not_block_the_next_good_one_in_the_same_run(self):
        b = verified_world(self)
        bad = b.request(task_id="t-20261214T150000Z-bbbbbb", profile="nowhere/py-unittest")
        p = b.put_request(bad)
        os.utime(p, (time.time() - 100, time.time() - 100))
        self.assertEqual(go(b), 0)
        self.assertTrue(os.path.isfile(os.path.join(b.spool("rejected"), "t-20261214T150000Z-bbbbbb.note")))
        self.assertTrue(os.path.isfile(b.receipt_path()))

    def test_one_request_per_invocation_oldest_first(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT)
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        ids = ["t-20261214T150001Z-aaaaaa", "t-20261214T150002Z-bbbbbb", "t-20261214T150003Z-cccccc"]
        for n, tid in enumerate(ids):
            p = b.put_request(b.request(task_id=tid))
            os.utime(p, (time.time() - 100 + n, time.time() - 100 + n))
        go(b)
        self.assertEqual(sorted(os.listdir(b.spool("pending"))), [ids[1] + ".json", ids[2] + ".json"])
        self.assertTrue(os.path.isfile(b.receipt_path(ids[0])))
        go(b)
        self.assertTrue(os.path.isfile(b.receipt_path(ids[1])))
        self.assertFalse(os.path.exists(b.receipt_path(ids[2])))

    def test_a_second_runner_exits_0_at_once_while_the_lock_is_held(self):
        b = verified_world(self)
        os.makedirs(b.state, exist_ok=True)
        fd = os.open(os.path.join(b.state, "runner.lock"), os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.assertEqual(go(b), 0)
        res = subprocess.run([sys.executable, "-B", RUNNER, "run-one", "--config", b.config], capture_output=True, timeout=30)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(os.listdir(b.spool("pending")), [helpers.TASK_ID + ".json"])
        self.assertEqual(b.offload_log(), [])

    def test_the_lock_is_released_when_the_run_ends(self):
        b = verified_world(self)
        go(b)
        fd = os.open(os.path.join(b.state, "runner.lock"), os.O_RDWR)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_a_request_left_in_running_by_a_crash_is_rejected_with_a_note_and_a_receipt_stands(self):
        b = self.bench()
        b.put_request(sub="running")
        os.makedirs(os.path.dirname(b.receipt_path()), exist_ok=True)
        with open(b.receipt_path(), "w") as fh:
            fh.write("an existing receipt")
        before = os.stat(b.receipt_path()).st_mtime_ns
        self.assertEqual(go(b), 0)
        self.assertEqual(os.listdir(b.spool("running")), [])
        self.assertTrue(os.path.isfile(os.path.join(b.spool("rejected"), helpers.TASK_ID + ".json")))
        with open(os.path.join(b.spool("rejected"), helpers.TASK_ID + ".note")) as fh:
            self.assertIn("interrupted", fh.read())
        with open(b.receipt_path()) as fh:
            self.assertEqual(fh.read(), "an existing receipt")
        self.assertEqual(os.stat(b.receipt_path()).st_mtime_ns, before)

    def test_a_crash_after_the_receipt_leaves_it_standing_and_the_next_tick_rejects_the_request(self):
        b = verified_world(self)
        with mock.patch.object(runner, "finish_request", side_effect=RuntimeError("simulated crash")):
            with self.assertRaises(RuntimeError):
                go(b)
        self.assertTrue(os.path.isfile(b.receipt_path()))
        self.assertEqual(os.listdir(b.spool("running")), [helpers.TASK_ID + ".json"])
        with open(b.receipt_path()) as fh:
            before = fh.read()
        b.put_request(b.request(task_id="t-20261214T150009Z-dddddd"), sub="pending")
        b.offload_behavior(write=GOOD_EDIT)
        self.assertEqual(go(b), 0)
        self.assertTrue(os.path.isfile(os.path.join(b.spool("rejected"), helpers.TASK_ID + ".note")))
        with open(b.receipt_path()) as fh:
            self.assertEqual(fh.read(), before)
        self.assertTrue(os.path.isfile(b.receipt_path("t-20261214T150009Z-dddddd")))


class Cleanup(helpers.BenchCase):
    def reaped(self, b):
        argvs = [e["argv"] for e in b.docker_log()]
        ps = [a for a in argvs if a[:1] == ["ps"]]
        rms = [a for a in argvs if a[:2] == ["rm", "-f"]]
        return ps, rms

    def test_step_11_reaps_every_container_with_the_task_prefix(self):
        b = verified_world(self)
        b.docker_behavior(rule=PASSES_WHEN_FIXED, leftover=["cid1", "cid2"])
        go(b)
        ps, rms = self.reaped(b)
        self.assertEqual(ps, [["ps", "-aq", "--filter", f"name=eltr-{helpers.TASK_ID}-"]])
        self.assertEqual(rms, [["rm", "-f", "cid1", "cid2"]])

    def test_the_reap_also_runs_after_a_failed_preflight(self):
        b = self.bench()
        b.docker_behavior(missing_image=True, leftover=["cid9"])
        b.put_request()
        go(b)
        self.assertEqual(self.reaped(b)[1], [["rm", "-f", "cid9"]])

    def test_the_reap_also_runs_after_an_unexpected_error(self):
        b = verified_world(self)
        b.docker_behavior(rule=PASSES_WHEN_FIXED, leftover=["cid7"])
        with mock.patch.object(runner, "host_diff", side_effect=RuntimeError("boom")):
            go(b)
        self.assertEqual(self.reaped(b)[1], [["rm", "-f", "cid7"]])
        r = b.read_receipt()
        self.assertEqual((r["status"], r["stop_reason"]), ("unavailable", "internal_error"))
        self.assertFalse(os.path.exists(os.path.join(b.state, "work", helpers.TASK_ID)))

    def test_old_patches_and_raw_files_are_pruned_and_recent_ones_kept(self):
        b = verified_world(self)
        for sub in ("patches", "raw"):
            os.makedirs(os.path.join(b.state, sub), mode=0o700, exist_ok=True)
            for name, age in (("t-old." + sub, 3 * 86400), ("t-new." + sub, 60)):
                path = os.path.join(b.state, sub, name)
                with open(path, "w") as fh:
                    fh.write("x")
                os.utime(path, (time.time() - age, time.time() - age))
        go(b)
        for sub in ("patches", "raw"):
            names = os.listdir(os.path.join(b.state, sub))
            self.assertNotIn("t-old." + sub, names)
            self.assertIn("t-new." + sub, names)

    def test_a_total_wall_overrun_kills_the_whole_process_group_and_is_unavailable(self):
        b = self.bench(loop_wall=1, total_wall=2)
        b.offload_behavior(mode="hang", spawn_child=True)
        b.put_request()
        t0 = time.monotonic()
        self.assertEqual(go(b), 2)
        self.assertLess(time.monotonic() - t0, 30)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["stop_reason"]), ("unavailable", "internal_error"))
        self.assertTrue(any("total_wall" in line for line in r["verifier_output_excerpt"]))
        with open(os.path.join(b.bin, "child.pid")) as fh:
            pid = int(fh.read())
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            self.fail("the child of local_offload survived the outer timeout")


if __name__ == "__main__":
    unittest.main()
