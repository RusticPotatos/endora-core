"""task-receipt-v1: canonical hash, the legal table, classification and strict offload parsing.
Parity with Core is proved against the golden fixtures Core's own Rust tests pin."""
import copy
import json
import os
import unittest

import helpers
import task_common as tc

FIXTURES = os.path.normpath(os.path.join(helpers.TASKS_DIR, "..", "..", "domains", "foundation-observe", "tests", "fixtures", "task"))


def goldens():
    out = {}
    for name in sorted(os.listdir(FIXTURES)):
        if name.endswith(".json"):
            with open(os.path.join(FIXTURES, name), "rb") as fh:
                out[name[:-5]] = json.loads(fh.read().decode("ascii"))
    return out


class CoreParity(unittest.TestCase):
    def test_the_six_goldens_exist(self):
        self.assertEqual(len(goldens()), 6)

    def test_canonical_sha_equals_the_digest_core_pins_for_every_golden(self):
        for name, obj in goldens().items():
            with self.subTest(name):
                self.assertEqual(tc.canonical_sha(obj), obj["receipt_sha256"])

    def test_every_golden_passes_the_strict_receipt_check(self):
        for name, obj in goldens().items():
            with self.subTest(name):
                tc.check_receipt(obj)

    def test_the_escape_golden_exercises_the_six_sensitive_characters(self):
        text = "\n".join(goldens()["valid-failed-escapes"]["verifier_output_excerpt"])
        for ch in '"\\/<>&':
            self.assertIn(ch, text)

    def test_the_key_list_is_exactly_the_19_keys_of_the_golden(self):
        self.assertEqual(sorted(tc.KEYS), sorted(goldens()["valid-verified"]))
        self.assertEqual(len(tc.KEYS), 19)
        for banned in ("diff_excerpt", "finish_summary", "detail"):
            self.assertNotIn(banned, tc.KEYS)

    def test_a_tampered_golden_fails_the_check(self):
        base = goldens()["valid-verified"]
        for key, value in (("edits", 7), ("status", "failed"), ("task_id", "t-20261214T153000Z-ffffff"),
                           ("verifier_output_excerpt", ["changed"])):
            obj = copy.deepcopy(base)
            obj[key] = value
            with self.subTest(key):
                with self.assertRaises(tc.ReceiptError):
                    tc.check_receipt(obj)

    def test_seal_makes_a_tampered_but_resealed_receipt_checkable_again(self):
        obj = copy.deepcopy(goldens()["valid-verified"])
        obj["edits"] = 7
        tc.check_receipt(tc.seal(obj))


class LegalTable(unittest.TestCase):
    def test_240_combinations_27_legal_7_13_6_1(self):
        counts = {s: 0 for s in tc.STATUSES}
        total = 0
        for status in tc.STATUSES:
            for stop in tc.STOPS:
                for recheck in tc.RECHECKS:
                    for guard in (True, False):
                        total += 1
                        if tc.legal_combo(status, stop, recheck, guard):
                            counts[status] += 1
        self.assertEqual(total, 240)
        self.assertEqual(counts, {"verified": 7, "failed": 13, "unavailable": 6, "guard_stop": 1})

    def test_unknown_words_are_never_legal(self):
        self.assertFalse(tc.legal_combo("verified", "magic", "passed", True))
        self.assertFalse(tc.legal_combo("weird", "finish", "passed", True))
        self.assertFalse(tc.legal_combo("verified", "finish", "maybe", True))


def off(status, stop, verified=False, guard=True, final_exit=None):
    d = {"status": status, "stop_reason": stop, "verified": verified, "mac_guard_enabled": guard, "mac_guard_ok": guard}
    return d


class Classification(unittest.TestCase):
    def test_the_table(self):
        table = [
            ("VERIFIED and the patch rechecks", off("VERIFIED", "finish", True), "passed", ("verified", 0, "finish", True)),
            ("VERIFIED but the patch does not recheck", off("VERIFIED", "finish", True), "failed", ("failed", 1, "finish", True)),
            ("VERIFIED but the recheck could not run", off("VERIFIED", "finish", True), "skipped", ("unavailable", 2, "internal_error", True)),
            ("VERIFIED by the wall cap", off("VERIFIED", "wall_cap", True), "passed", ("verified", 0, "wall_cap", True)),
            ("VERIFIED after a mid-run outage", off("VERIFIED", "api_error", True), "passed", ("verified", 0, "api_error", True)),
            ("FAILED after the model gave up", off("FAILED", "stuck_loop"), "skipped", ("failed", 1, "stuck_loop", True)),
            ("FAILED after a mid-run outage is an outage (Q11)", off("FAILED", "api_error"), "skipped", ("unavailable", 2, "api_error", True)),
            ("GUARD_STOP", off("GUARD_STOP", "guard_stop", guard=False), "skipped", ("guard_stop", 2, "guard_stop", False)),
            ("UNAVAILABLE with an api error", off("UNAVAILABLE", "api_error"), "skipped", ("unavailable", 2, "api_error", True)),
            ("a status the table does not know", off("WEIRD", "finish"), "skipped", ("unavailable", 2, "internal_error", True)),
            ("an unknown stop word", off("VERIFIED", "magic", True), "passed", ("unavailable", 2, "internal_error", True)),
            ("VERIFIED without the verified flag", off("VERIFIED", "finish", False), "passed", ("unavailable", 2, "internal_error", True)),
            ("VERIFIED that reports a prep failure", off("VERIFIED", "prep_failed", True), "passed", ("unavailable", 2, "internal_error", True)),
            ("VERIFIED that reports an internal error", off("VERIFIED", "internal_error", True), "failed", ("unavailable", 2, "internal_error", True)),
            ("VERIFIED with the guard switched off", off("VERIFIED", "finish", True, guard=False), "passed", ("unavailable", 2, "internal_error", True)),
            ("FAILED with the guard never ok", off("FAILED", "max_turns", guard=False), "skipped", ("unavailable", 2, "internal_error", True)),
        ]
        for name, o, recheck, want in table:
            with self.subTest(name):
                self.assertEqual(tc.classify(o, recheck), want)

    def test_verified_needs_the_guard_enabled_and_ok_each_on_its_own(self):
        for enabled, ok in ((False, True), (True, False), (None, True), (True, None), ("yes", True), (True, 1)):
            o = {"status": "VERIFIED", "stop_reason": "finish", "verified": True, "mac_guard_enabled": enabled, "mac_guard_ok": ok}
            with self.subTest(enabled=enabled, ok=ok):
                self.assertEqual(tc.classify(o, "passed")[:2], ("unavailable", 2))

    def test_no_receipt_at_all_is_never_verified(self):
        for nothing in (None, {}, "exit 0", 0, [], True):
            self.assertEqual(tc.classify(nothing, "passed"), ("unavailable", 2, "internal_error", True))

    def test_every_classification_is_a_legal_receipt_combination(self):
        stops = tc.STOPS + ("magic",)
        for status in ("VERIFIED", "FAILED", "GUARD_STOP", "UNAVAILABLE", "WEIRD"):
            for stop in stops:
                for guard in (True, False):
                    for verified in (True, False):
                        o = off(status, stop, verified, guard)
                        for recheck in (tc.RECHECKS if status == "VERIFIED" else ("skipped",)):
                            st, code, why, g = tc.classify(o, recheck)
                            with self.subTest(status=status, stop=stop, guard=guard, verified=verified, recheck=recheck):
                                self.assertEqual(code, tc.EXIT_FOR[st])
                                rc = recheck if st in ("verified", "failed") else "skipped"
                                self.assertTrue(tc.legal_combo(st, why, rc, g), (st, why, rc, g))


def raw_offload(**over):
    d = {
        "schema": "local_offload/1", "status": "VERIFIED", "exit_code": 0, "stop_reason": "finish", "verified": True,
        "edits": 2, "mac_guard_enabled": True, "mac_guard": [{"label": "before_turn_1", "ok": True}],
        "final_verifier": {"exit": 0, "timed_out": False, "duration_s": 1.0, "output_tail": "OK"},
    }
    d.update(over)
    return d


class OffloadNormalisation(unittest.TestCase):
    def test_a_good_receipt_is_normalised_and_the_guard_state_derived(self):
        n = tc.normalize_offload(raw_offload(), 0)
        self.assertEqual((n["status"], n["stop_reason"], n["edits"]), ("VERIFIED", "finish", 2))
        self.assertTrue(n["mac_guard_enabled"] and n["mac_guard_ok"] and n["verified"])

    def test_every_malformed_receipt_is_none(self):
        good = raw_offload()
        cases = {
            "not a dict": [1], "wrong schema": dict(good, schema="local_offload/2"), "no schema": {k: v for k, v in good.items() if k != "schema"},
            "unknown status": dict(good, status="WEIRD"), "exit code disagrees with the status": dict(good, exit_code=1),
            "exit code is a bool": dict(good, exit_code=False), "exit code is a string": dict(good, exit_code="0"),
            "stop is not a string": dict(good, stop_reason=3), "edits negative": dict(good, edits=-1), "edits a string": dict(good, edits="2"),
            "guard flag a string": dict(good, mac_guard_enabled="yes"), "guard log not a list": dict(good, mac_guard={}),
            "guard entry not a dict": dict(good, mac_guard=[1]), "verified not a bool": dict(good, verified=1),
        }
        for name, raw in cases.items():
            with self.subTest(name):
                self.assertIsNone(tc.normalize_offload(raw, 0))

    def test_the_process_exit_code_must_agree_with_the_receipt(self):
        self.assertIsNone(tc.normalize_offload(raw_offload(), 1))
        self.assertIsNone(tc.normalize_offload(raw_offload(), None))
        self.assertIsNotNone(tc.normalize_offload(raw_offload(status="FAILED", exit_code=1, verified=False,
                                                              final_verifier={"exit": 1, "timed_out": False}), 1))

    def test_a_verified_claim_needs_the_final_verifier_to_have_passed(self):
        for fv in (None, {"exit": 1, "timed_out": False}, {"exit": 0, "timed_out": True}, {}, "ok"):
            n = tc.normalize_offload(raw_offload(final_verifier=fv), 0)
            with self.subTest(fv=fv):
                self.assertTrue(n is None or n["verified"] is False)

    def test_guard_ok_needs_a_sample_and_no_tripped_sample(self):
        ok = tc.normalize_offload(raw_offload(), 0)
        self.assertTrue(ok["mac_guard_ok"])
        empty = tc.normalize_offload(raw_offload(mac_guard=[]), 0)
        self.assertFalse(empty["mac_guard_ok"])
        tripped = tc.normalize_offload(raw_offload(mac_guard=[{"ok": True}, {"ok": False}]), 0)
        self.assertFalse(tripped["mac_guard_ok"])
        off_ = tc.normalize_offload(raw_offload(mac_guard_enabled=False, mac_guard=[]), 0)
        self.assertFalse(off_["mac_guard_enabled"])
        self.assertFalse(off_["mac_guard_ok"])

    def test_a_help_style_exit_zero_with_no_receipt_cannot_be_a_pass(self):
        self.assertEqual(tc.classify(tc.normalize_offload(None, 0), "passed"), ("unavailable", 2, "internal_error", True))


class Building(unittest.TestCase):
    def fields(self, **over):
        f = dict(task_id=helpers.TASK_ID, submitted_at=helpers.SUBMITTED, finished_at="2026-12-14T15:31:10Z", status="verified",
                 stop_reason="finish", patch_recheck="passed", mac_guard_ok=True, edits=1, elapsed_ms=34000, diff_bytes=0,
                 diff_sha256=tc.EMPTY_SHA, output=["OK"], offload_sha256="sha256:" + "d" * 64,
                 verifier_id="py-unittest", workdir_label="sandbox-roster")
        f.update(over)
        return f

    def test_a_built_receipt_has_exactly_the_19_keys_and_checks(self):
        r = tc.build_receipt(**self.fields())
        self.assertEqual(sorted(r), sorted(tc.KEYS))
        self.assertEqual(r["exit_code"], 0)
        self.assertEqual(r["model"], "Qwen4-oQ3e")
        tc.check_receipt(r)

    def test_exit_code_comes_from_the_status(self):
        r = tc.build_receipt(**self.fields(status="unavailable", stop_reason="prep_failed", patch_recheck="skipped", mac_guard_ok=False))
        self.assertEqual(r["exit_code"], 2)

    def test_an_illegal_combination_cannot_be_built(self):
        with self.assertRaises(tc.ReceiptError):
            tc.build_receipt(**self.fields(status="verified", patch_recheck="failed"))

    def test_scrubbing_is_applied_to_every_output_line_when_building(self):
        secret = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
        r = tc.build_receipt(**self.fields(output=["fine", "key " + secret, "caf\u00e9"]))
        self.assertEqual(r["verifier_output_excerpt"][0], "fine")
        self.assertNotIn(secret, json.dumps(r))
        self.assertEqual(r["verifier_output_excerpt"][2], "caf?")
        tc.check_receipt(r)

    def test_elapsed_is_clamped_to_what_the_span_allows_and_finish_never_precedes_submit(self):
        r = tc.build_receipt(**self.fields(elapsed_ms=900_000))
        self.assertEqual(r["elapsed_ms"], 70_000 + 1000)
        early = tc.build_receipt(**self.fields(finished_at="2026-12-14T15:00:00Z", elapsed_ms=5))
        self.assertEqual(early["finished_at"], helpers.SUBMITTED)
        tc.check_receipt(early)

    def test_edits_and_diff_bytes_are_clamped_into_their_ranges(self):
        r = tc.build_receipt(**self.fields(edits=99999, diff_bytes=10**12, diff_sha256="sha256:" + "e" * 64))
        self.assertEqual(r["edits"], 1000)
        self.assertEqual(r["diff_bytes"], 16 * 1024 * 1024)

    def test_the_excerpt_is_at_most_40_lines_of_160(self):
        r = tc.build_receipt(**self.fields(output=["z" * 300] * 90))
        self.assertEqual(len(r["verifier_output_excerpt"]), 40)
        self.assertTrue(all(len(l) <= 160 for l in r["verifier_output_excerpt"]))

    def test_check_receipt_refuses_the_18_ways_the_reference_names(self):
        base = tc.build_receipt(**self.fields())
        mutations = {
            "exit code disagrees": {"exit_code": 1}, "float edits": {"edits": 1.5}, "bool as int": {"edits": True},
            "unknown key": {"extra": 1}, "model other": {"model": "Other"}, "schema": {"schema": "task-receipt-v2"},
            "bad task id": {"task_id": "task-1"}, "bad label": {"workdir_label": "Bad Label"},
            "bad time": {"submitted_at": "2026-02-30T00:00:00Z"}, "uppercase digest": {"offload_sha256": "sha256:" + "D" * 64},
            "excerpt as a string": {"verifier_output_excerpt": "OK"}, "41 lines": {"verifier_output_excerpt": ["a"] * 41},
            "161 chars": {"verifier_output_excerpt": ["a" * 161]}, "non ascii": {"verifier_output_excerpt": ["caf\u00e9"]},
            "empty digest with bytes": {"diff_bytes": 5}, "bytes zero but a digest": {"diff_sha256": "sha256:" + "f" * 64},
            "guard not a bool": {"mac_guard_ok": 1},
        }
        for name, change in mutations.items():
            obj = dict(base, **change)
            with self.subTest(name):
                with self.assertRaises(tc.ReceiptError):
                    tc.check_receipt(tc.seal(obj) if name not in ("unknown key",) else obj)

    def test_check_receipt_refuses_a_secret_shaped_excerpt_even_with_a_valid_hash(self):
        base = tc.build_receipt(**self.fields())
        base["verifier_output_excerpt"] = ["token=" + "hunter2value"]
        with self.assertRaises(tc.ReceiptError):
            tc.check_receipt(tc.seal(base))

    def test_check_receipt_refuses_a_span_shorter_than_the_elapsed_time(self):
        base = tc.build_receipt(**self.fields())
        base["elapsed_ms"] = 999_999
        with self.assertRaises(tc.ReceiptError):
            tc.check_receipt(tc.seal(base))


if __name__ == "__main__":
    unittest.main()
