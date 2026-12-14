"""A receipt the runner really emits has the same shape as Core's golden `valid-verified.json`, passes the same
checks, and (when the reference implementation is given) the reference's own checker."""
import contextlib
import importlib.util
import io
import json
import os
import unittest

import helpers
import task_common as tc
import task_runner as runner

FIXTURE = os.path.normpath(os.path.join(helpers.TASKS_DIR, "..", "..", "domains", "foundation-observe", "tests", "fixtures", "task", "valid-verified.json"))
GOOD_EDIT = {"roster.py": "def pages(n, size):\n    return -(-n // size)\n"}


def emit(test):
    b = test.bench()
    b.offload_behavior(write=GOOD_EDIT)
    b.docker_behavior(rule="contains:roster.py:-(-n")
    b.put_request()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert runner.run_one(b.config) == 0
    with open(b.receipt_path(), "rb") as fh:
        return b, fh.read()


class CoreParity(helpers.BenchCase):
    def test_same_keys_and_value_types_as_the_golden_verified_fixture(self):
        _, raw = emit(self)
        got = json.loads(raw)
        with open(FIXTURE) as fh:
            gold = json.load(fh)
        self.assertEqual(sorted(got), sorted(gold))
        for key in gold:
            self.assertIs(type(got[key]), type(gold[key]), key)
        for key in ("schema", "model", "status", "stop_reason", "patch_recheck", "exit_code", "mac_guard_ok"):
            self.assertEqual(got[key], gold[key], key)

    def test_the_hash_is_the_canonical_hash_of_the_other_eighteen_keys(self):
        _, raw = emit(self)
        got = json.loads(raw)
        rest = {k: v for k, v in got.items() if k != "receipt_sha256"}
        self.assertEqual(len(rest), 18)
        import hashlib
        text = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        self.assertEqual(got["receipt_sha256"], "sha256:" + hashlib.sha256(text.encode()).hexdigest())

    def test_the_file_is_small_ascii_json_with_a_trailing_newline_and_under_core_s_64_kib(self):
        _, raw = emit(self)
        self.assertLess(len(raw), 64 * 1024)
        self.assertTrue(raw.endswith(b"\n"))
        self.assertTrue(all(c < 128 for c in raw))

    def test_status_tool_verifies_the_emitted_receipt(self):
        import task_status
        b, _ = emit(self)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = task_status.main(["--config", b.config, "--verify", helpers.TASK_ID])
        self.assertEqual(code, 0, out.getvalue())

    @unittest.skipUnless(os.environ.get("TASK_RECEIPT_REF"), "set TASK_RECEIPT_REF to the reference implementation to run this")
    def test_the_reference_implementation_accepts_the_receipt_and_agrees_on_the_table_and_the_classifier(self):
        import itertools
        spec = importlib.util.spec_from_file_location("task_receipt_ref", os.environ["TASK_RECEIPT_REF"])
        ref = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ref)
        _, raw = emit(self)
        parsed = ref.parse_receipt(raw)
        self.assertEqual(parsed["receipt_sha256"], json.loads(raw)["receipt_sha256"])
        self.assertEqual(ref.canonical_sha(json.loads(raw)), json.loads(raw)["receipt_sha256"])
        combos = list(itertools.product(tc.STATUSES, tc.STOPS, tc.RECHECKS, (True, False)))
        self.assertEqual(len(combos), 240)
        legal = [c for c in combos if tc.legal_combo(*c)]
        self.assertEqual(len(legal), 27)
        for c in combos:
            self.assertEqual(bool(tc.legal_combo(*c)), bool(ref.legal_combo(*c)), c)
        offloads = []
        for status, stop, enabled, guard_ok, verified in itertools.product(
                ("VERIFIED", "FAILED", "UNAVAILABLE", "GUARD_STOP"), tc.STOPS, (True, False), (True, False), (True, False)):
            offloads.append({"status": status, "stop_reason": stop, "mac_guard_enabled": enabled, "mac_guard_ok": guard_ok,
                             "verified": verified, "edits": 1, "output_tail": ""})
        for off in offloads:
            for recheck in tc.RECHECKS:
                self.assertEqual(tc.classify(off, recheck), ref.classify(off, recheck), (off, recheck))
        self.assertEqual(tc.classify(None, "skipped"), ref.classify(None, "skipped"))


if __name__ == "__main__":
    unittest.main()
