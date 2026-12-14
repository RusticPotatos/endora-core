"""task_runner run-one: the patch gate (B6), the independent recheck (Q3), the red baseline (Q12), the
classification (Q11, N6) and the excerpt (N5, B1), all through the real runner with a fake docker and offload."""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

import helpers
import task_common as tc
import task_runner as runner

GOOD_EDIT = {"roster.py": "def pages(n, size):\n    return -(-n // size)\n"}
PASSES_WHEN_FIXED = "contains:roster.py:-(-n"


def go(b):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return runner.run_one(b.config)


def runs(b):
    """The `docker run` calls, as the base name of the directory each one mounted."""
    out = []
    for e in b.docker_log():
        if e["argv"][:1] == ["run"]:
            out.append(os.path.basename(e["argv"][e["argv"].index("-v") + 1].split(":")[0]))
    return out


def subcommands(b):
    return [next(a for a in c["argv"] if a in ("rev-parse", "archive", "diff", "apply")) for c in b.git_log()]


class PatchGate(helpers.BenchCase):
    def refused(self, b, note):
        self.assertEqual(go(b), 1)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["patch_recheck"], r["exit_code"]), ("failed", "failed", 1))
        self.assertTrue(any(line.startswith("[runner] ") and note in line for line in r["verifier_output_excerpt"]),
                        r["verifier_output_excerpt"])
        self.assertNotIn("apply", subcommands(b))
        return r

    def test_a_diff_over_256_kib_is_refused_never_truncated_and_never_stored(self):
        b = self.bench()
        b.offload_behavior(write_big={"big.txt": 12000})
        b.docker_behavior(rule="file_exists:big.txt")
        b.put_request()
        r = self.refused(b, "too large")
        self.assertGreater(r["diff_bytes"], 256 * 1024)
        self.assertNotEqual(r["diff_sha256"], tc.EMPTY_SHA)
        self.assertFalse(os.path.exists(os.path.join(b.state, "patches", helpers.TASK_ID + ".patch")))
        self.assertEqual(runs(b), ["tree"], "no recheck container for a refused patch")

    def test_a_diff_just_under_the_cap_is_accepted_and_rechecked(self):
        b = self.bench()
        b.offload_behavior(write_big={"mid.txt": 7400})
        b.docker_behavior(rule="file_exists:mid.txt")
        b.put_request()
        self.assertEqual(go(b), 0)
        r = b.read_receipt()
        self.assertTrue(190_000 < r["diff_bytes"] < 256 * 1024, r["diff_bytes"])
        self.assertEqual((r["status"], r["patch_recheck"]), ("verified", "passed"))
        self.assertEqual(runs(b), ["tree", "recheck"])

    def test_a_change_to_a_protected_file_is_refused(self):
        b = self.bench()
        b.offload_behavior(write={"test_roster.py": "import roster\n# weakened\n"})
        b.put_request()
        self.refused(b, "protected")

    def test_a_python_hijack_file_is_refused_even_with_no_protect_globs(self):
        for name in ("sitecustomize.py", "usercustomize.py", "conftest.py", "pkg/evil.pth"):
            with self.subTest(name):
                b = self.bench(protect=())
                b.offload_behavior(write={name: "import os\n"})
                b.put_request()
                self.refused(b, "hijack")

    def test_a_symlink_made_after_the_verifier_ran_is_refused_before_any_diff(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT, symlink_after={"lnk": "/etc/hostname"})
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        r = self.refused(b, "tree")
        self.assertNotIn("diff", subcommands(b))
        self.assertEqual(r["diff_bytes"], 0)

    def test_a_dot_git_planted_after_the_verifier_is_refused_and_never_consulted(self):
        b = self.bench()
        marker = os.path.join(b.root, "planted-ran")
        b.offload_behavior(write=GOOD_EDIT, plant_git_after=marker)
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        self.refused(b, "tree")
        self.assertFalse(os.path.exists(marker))
        self.assertNotIn("diff", subcommands(b))

    def test_a_dot_git_planted_before_the_verifier_is_refused_by_the_container_helper(self):
        b = self.bench()
        marker = os.path.join(b.root, "planted-ran")
        b.offload_behavior(write=GOOD_EDIT, plant_git=marker)
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        self.assertEqual(go(b), 1)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["patch_recheck"]), ("failed", "skipped"))
        self.assertEqual(runs(b), [], "no container may start on a tree that holds a .git")
        self.assertFalse(os.path.exists(marker))

    def test_a_special_file_in_the_tree_is_refused(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT, symlink_after={"sub": "."})
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        self.refused(b, "tree")

    def test_a_patch_that_does_not_apply_to_a_fresh_copy_is_failed(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT, move_ref={"repo": b.repo, "file": "roster.py", "text": "def pages(n, size):\n    return n % size\n"})
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        self.assertEqual(go(b), 1)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["patch_recheck"]), ("failed", "failed"))
        self.assertTrue(any("[runner]" in line and "apply" in line for line in r["verifier_output_excerpt"]))
        self.assertEqual(runs(b), ["tree"], "a patch that does not apply is never run")

    def test_a_pass_that_depends_on_leftover_state_fails_the_recheck(self):
        b = self.bench()
        b.offload_behavior(mkdir=["cache"])
        b.docker_behavior(rule="dir_exists:cache")
        b.put_request()
        self.assertEqual(go(b), 1)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["patch_recheck"], r["stop_reason"]), ("failed", "failed", "finish"))
        self.assertEqual((r["diff_bytes"], r["diff_sha256"]), (0, tc.EMPTY_SHA))
        self.assertEqual(runs(b), ["tree", "recheck"])
        self.assertNotIn("apply", subcommands(b), "an empty patch has nothing to apply")

    def test_the_recheck_runs_on_a_copy_that_never_held_the_models_files(self):
        b = self.bench()
        b.offload_behavior(write={"junk_left_behind.txt": "x\n", **GOOD_EDIT})
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        go(b)
        recheck = [e for e in b.docker_log() if e["argv"][:1] == ["run"]][-1]
        self.assertIn("roster.py", recheck["mount_ls"])
        self.assertIn("junk_left_behind.txt", [e for e in b.docker_log() if e["argv"][:1] == ["run"]][0]["mount_ls"])

    def test_the_stored_patch_applies_cleanly_to_the_committed_ref(self):
        b = self.bench()
        b.offload_behavior(write={"helper_new.py": "VALUE = 1\n", **GOOD_EDIT})
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        go(b)
        patch = os.path.join(b.state, "patches", helpers.TASK_ID + ".patch")
        helpers.git(b.repo, "worktree", "add", "-q", "--detach", os.path.join(b.root, "wt"), "main")
        helpers.git(os.path.join(b.root, "wt"), "apply", "--check", patch)

    def test_an_original_file_without_a_final_newline_is_a_valid_patch_and_verifies(self):
        # F5: git writes `\\ No newline at end of file` right after the old line, before the added line
        b = self.bench(repo_files={"value.py": "value = 1", "test_value.py": "import value\n"})
        b.offload_behavior(write={"value.py": "value = 2\n"})
        b.docker_behavior(rule="contains:value.py:value = 2")
        b.put_request()
        self.assertEqual(go(b), 0)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["patch_recheck"]), ("verified", "passed"))
        with open(os.path.join(b.state, "patches", helpers.TASK_ID + ".patch"), "rb") as fh:
            self.assertIn(b"\\ No newline at end of file", fh.read())
        self.assertEqual(runs(b), ["tree", "recheck"])


class RedBaseline(helpers.BenchCase):
    def test_off_by_default_so_the_base_copy_is_never_run(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT)
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        go(b)
        self.assertEqual(runs(b), ["tree", "recheck"])

    def test_when_on_a_red_baseline_lets_the_task_proceed(self):
        b = self.bench(require_red=True)
        b.offload_behavior(write=GOOD_EDIT)
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        self.assertEqual(go(b), 0)
        self.assertEqual(runs(b), ["base", "tree", "recheck"])
        self.assertEqual(b.read_receipt()["status"], "verified")

    def test_when_on_a_green_baseline_is_a_prep_failure_and_offload_never_starts(self):
        b = self.bench(require_red=True)
        b.docker_behavior(rule="always_pass")
        b.put_request()
        self.assertEqual(go(b), 2)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["stop_reason"]), ("unavailable", "prep_failed"))
        self.assertTrue(any("baseline" in line for line in r["verifier_output_excerpt"]))
        self.assertEqual(b.offload_log(), [])


class Classification(helpers.BenchCase):
    def check(self, b, status, code, stop, recheck, guard):
        self.assertEqual(go(b), code)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["exit_code"], r["stop_reason"], r["patch_recheck"], r["mac_guard_ok"]),
                         (status, code, stop, recheck, guard), r)
        return r

    def test_a_helper_that_wrote_no_receipt_or_garbage_or_help_text_is_never_a_pass(self):
        for mode in ("help", "no_receipt", "garbage_receipt"):
            with self.subTest(mode):
                b = self.bench()
                b.offload_behavior(mode=mode)
                b.put_request()
                self.check(b, "unavailable", 2, "internal_error", "skipped", False)

    def test_a_process_exit_code_that_disagrees_with_the_receipt_is_internal_error(self):
        b = self.bench()
        b.offload_behavior(exit_override=0)
        b.docker_behavior(rule="always_fail")
        b.put_request()
        self.check(b, "unavailable", 2, "internal_error", "skipped", False)

    def test_a_receipt_of_another_schema_is_internal_error(self):
        b = self.bench()
        b.offload_behavior(schema="local_offload/2")
        b.put_request()
        self.check(b, "unavailable", 2, "internal_error", "skipped", False)

    def test_a_mid_run_api_error_with_a_passing_verifier_is_verified_after_the_recheck(self):
        b = self.bench()
        b.offload_behavior(mode="api_error_mid", write=GOOD_EDIT)
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        self.check(b, "verified", 0, "api_error", "passed", True)

    def test_a_mid_run_api_error_with_a_failing_verifier_is_unavailable(self):
        b = self.bench()
        b.offload_behavior(mode="api_error_mid")
        b.docker_behavior(rule="always_fail")
        b.put_request()
        self.check(b, "unavailable", 2, "api_error", "skipped", True)

    def test_a_guard_that_tripped_never_samples_or_is_off_is_not_a_pass(self):
        for name, beh in (("tripped", {"guard": "tripped"}), ("no samples", {"guard": "none"}), ("disabled", {"guard_enabled": False})):
            with self.subTest(name):
                b = self.bench()
                b.offload_behavior(write=GOOD_EDIT, **beh)
                b.docker_behavior(rule=PASSES_WHEN_FIXED)
                b.put_request()
                self.check(b, "unavailable", 2, "internal_error", "skipped", False)
                self.assertEqual(runs(b), ["tree"], "a run the guard did not cover is never rechecked")

    def test_a_guard_stop_is_exit_2_with_the_guard_false(self):
        b = self.bench()
        b.offload_behavior(mode="guard_stop")
        b.put_request()
        self.check(b, "guard_stop", 2, "guard_stop", "skipped", False)

    def test_an_unavailable_helper_is_exit_2(self):
        b = self.bench()
        b.offload_behavior(mode="unavailable")
        b.put_request()
        self.check(b, "unavailable", 2, "api_error", "skipped", True)

    def test_a_loop_that_ran_out_of_turns_is_failed_and_skips_the_recheck(self):
        b = self.bench()
        b.offload_behavior(mode="failed_stop", stop="max_turns")
        b.docker_behavior(rule="always_fail")
        b.put_request()
        self.check(b, "failed", 1, "max_turns", "skipped", True)
        self.assertEqual(runs(b), ["tree"])

    def test_a_finish_whose_verifier_still_fails_is_failed(self):
        b = self.bench()
        b.docker_behavior(rule="always_fail")
        b.put_request()
        self.check(b, "failed", 1, "finish", "skipped", True)

    def test_the_edit_count_comes_from_the_helper_and_is_clamped(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT, edits=7)
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        go(b)
        self.assertEqual(b.read_receipt()["edits"], 7)


TREE_PASSES = {"tree": PASSES_WHEN_FIXED}


class RecheckInfrastructure(helpers.BenchCase):
    """F3: a recheck that could not run is `unavailable`, never a failing task; a recheck that ran and said no is
    `failed`. Every emitted combination must be one of the 27 legal ones."""

    def world(self, recheck_rule, **kw):
        b = self.bench(**kw)
        b.offload_behavior(write=GOOD_EDIT)
        b.docker_behavior(rule=PASSES_WHEN_FIXED, rules_by_dir={"tree": PASSES_WHEN_FIXED, "recheck": recheck_rule})
        b.put_request()
        return b

    def unavailable(self, b, ran=("tree", "recheck")):
        self.assertEqual(go(b), 2)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["exit_code"], r["stop_reason"], r["patch_recheck"], r["mac_guard_ok"]),
                         ("unavailable", 2, "internal_error", "skipped", True), r)
        self.assertTrue(tc.legal_combo(r["status"], r["stop_reason"], r["patch_recheck"], r["mac_guard_ok"]))
        self.assertIn("[runner] the recheck could not run", r["verifier_output_excerpt"])
        self.assertEqual(runs(b), list(ran))
        return r

    def test_docker_reserved_exit_codes_on_the_recheck_are_unavailable(self):
        for code in (125, 126, 127):
            with self.subTest(code):
                self.unavailable(self.world(f"exit:{code}"))

    def test_a_helper_refusal_on_the_recheck_is_unavailable(self):
        self.unavailable(self.world("exit:2"))

    def test_an_interrupted_recheck_is_unavailable(self):
        for code in (130, 143):
            with self.subTest(code):
                self.unavailable(self.world(f"exit:{code}"))

    def test_a_helper_that_is_missing_or_crashes_on_the_recheck_is_unavailable(self):
        orig = runner.verifier_argv
        crash = os.path.join(self.bench().root, "crash.py")
        with open(crash, "w") as fh:
            fh.write("import sys\nsys.exit(125)\n")
        for name, target in (("missing", os.path.join(os.path.dirname(crash), "nope.py")), ("crashing", crash)):
            with self.subTest(name):
                b = self.world("always_pass")

                def swap(config_path, req, work, tgt, capture, _t=target):
                    argv = orig(config_path, req, work, tgt, capture)
                    if tgt == "recheck":
                        argv[2] = _t
                    return argv

                with mock.patch.object(runner, "verifier_argv", swap):
                    self.unavailable(b, ran=("tree",))  # the swapped helper never reaches docker

    def test_a_recheck_that_times_out_is_unavailable_not_failed(self):
        orig = runner.verifier_argv

        def no_grace(config_path, req, work, tgt, capture):
            argv = orig(config_path, req, work, tgt, capture)
            return argv + ["--host-grace", "0"] if tgt == "recheck" else argv

        b = self.bench(wall=1)
        b.offload_behavior(write=GOOD_EDIT)
        b.docker_behavior(rule=PASSES_WHEN_FIXED, rules_by_dir={"tree": PASSES_WHEN_FIXED, "recheck": "sleep"}, sleep_s=20)
        b.put_request()
        with mock.patch.object(runner, "verifier_argv", no_grace):
            r = self.unavailable(b)
        self.assertEqual(r["edits"], 1)

    def test_the_outer_timeout_of_the_recheck_helper_is_unavailable(self):
        b = self.world("always_pass")
        real = runner.run_group

        def run_group(argv, **kw):
            if "recheck" in argv:
                return None, True
            return real(argv, **kw)

        with mock.patch.object(runner, "run_group", run_group):
            self.unavailable(b, ran=("tree",))

    def test_a_helper_that_dies_by_a_signal_on_the_recheck_is_unavailable(self):
        b = self.world("always_pass")
        real = runner.run_group

        def run_group(argv, **kw):
            if "recheck" in argv:
                return -9, False
            return real(argv, **kw)

        with mock.patch.object(runner, "run_group", run_group):
            self.unavailable(b, ran=("tree",))

    def test_a_completed_verifier_that_fails_the_recheck_is_still_failed(self):
        b = self.world("always_fail")
        self.assertEqual(go(b), 1)
        r = b.read_receipt()
        tc.check_receipt(r)
        self.assertEqual((r["status"], r["exit_code"], r["stop_reason"], r["patch_recheck"]), ("failed", 1, "finish", "failed"))
        self.assertNotIn("[runner] the recheck could not run", r["verifier_output_excerpt"])

    def test_a_verifier_exit_of_one_is_a_failure_not_an_outage(self):
        b = self.world("exit:1")
        self.assertEqual(go(b), 1)
        r = b.read_receipt()
        self.assertEqual((r["status"], r["patch_recheck"]), ("failed", "failed"))

    def test_a_patch_that_does_not_apply_is_still_failed(self):
        b = self.bench()
        b.offload_behavior(write=GOOD_EDIT, move_ref={"repo": b.repo, "file": "roster.py", "text": "def pages(n, size):\n    return n % size\n"})
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        self.assertEqual(go(b), 1)
        r = b.read_receipt()
        self.assertEqual((r["status"], r["exit_code"], r["patch_recheck"]), ("failed", 1, "failed"))

    def test_a_refused_patch_is_still_failed(self):
        b = self.bench()
        b.offload_behavior(write={"conftest.py": "x = 1\n", **GOOD_EDIT})
        b.docker_behavior(rule=PASSES_WHEN_FIXED)
        b.put_request()
        self.assertEqual(go(b), 1)
        r = b.read_receipt()
        self.assertEqual((r["status"], r["patch_recheck"]), ("failed", "failed"))

    def test_the_table_has_27_legal_combinations_and_every_emitted_one_is_among_them(self):
        legal = [(s, o, c, g) for s in tc.STATUSES for o in tc.STOPS for c in tc.RECHECKS for g in (True, False)
                 if tc.legal_combo(s, o, c, g)]
        self.assertEqual((len(tc.STATUSES) * len(tc.STOPS) * len(tc.RECHECKS) * 2, len(legal)), (240, 27))
        for rule, want in (("always_pass", "verified"), ("always_fail", "failed"), ("exit:125", "unavailable"), ("exit:127", "unavailable")):
            with self.subTest(rule):
                b = self.world(rule)
                go(b)
                r = b.read_receipt()
                self.assertEqual(r["status"], want)
                self.assertIn((r["status"], r["stop_reason"], r["patch_recheck"], r["mac_guard_ok"]), legal)


class Excerpt(helpers.BenchCase):
    def test_a_failed_receipt_shows_the_last_40_lines_of_the_real_output_not_a_600_character_tail(self):
        b = self.bench()
        b.docker_behavior(rule="always_fail", fail_lines=[f"fail line {i}" for i in range(60)])
        b.put_request()
        go(b)
        lines = b.read_receipt()["verifier_output_excerpt"]
        self.assertEqual(len(lines), 40)
        self.assertEqual(lines[0], "fail line 23")
        self.assertEqual(lines[-1], "FAILED (failures=1)")

    def test_secret_and_personal_shapes_in_the_output_never_reach_the_receipt(self):
        secret = "ghp_" + "A1b2C3d4" * 5
        bearer = "Bearer " + "Zy9x8w7v" * 4
        home = "/home/" + "john" + "/project/file.py"
        mail = "jane" + "@" + "corp-" + "example.net"
        ip = "10.20." + "30.40"
        lines = [f"token={secret}", f"Authorization: {bearer}", f"File \"{home}\", line 3", f"mailto {mail}", f"host {ip}", "plain line"]
        b = self.bench()
        b.docker_behavior(rule="always_fail", fail_lines=lines)
        b.put_request()
        go(b)
        with open(b.receipt_path()) as fh:
            text = fh.read()
        tc.check_receipt(json.loads(text))
        for needle in (secret, "Zy9x8w7v", home, "john", mail, ip):
            self.assertNotIn(needle, text)
        self.assertIn("plain line", text)

    def test_a_verifier_that_prints_two_mebibytes_costs_a_small_receipt(self):
        b = self.bench()
        b.docker_behavior(rule="spam", spam_mib=2, spam_exit=1)
        b.put_request()
        go(b)
        with open(b.receipt_path()) as fh:
            text = fh.read()
        r = json.loads(text)
        tc.check_receipt(r)
        self.assertLessEqual(len(r["verifier_output_excerpt"]), 40)
        self.assertLess(len(text), 20_000)

    def test_runner_notes_are_fixed_words_and_last(self):
        b = self.bench()
        b.offload_behavior(write={"test_roster.py": "x\n"})
        b.put_request()
        go(b)
        lines = b.read_receipt()["verifier_output_excerpt"]
        self.assertTrue(lines[-1].startswith("[runner] "))
        self.assertNotIn(b.root, " ".join(lines))


if __name__ == "__main__":
    unittest.main()
