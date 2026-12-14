"""task-request-v1: the closed shape the submitter writes and the runner re-validates."""
import json
import unittest

import helpers
import task_common as tc

CFG = tc.parse_profiles(f"""\
state /srv/endora/tasks
receipts /srv/endora/feeds/task-receipts
repo sandbox-roster /srv/endora/repos/sandbox-roster main
verifier py-unittest image=python@sha256:{'b' * 64} wall=60 cmd=python3 -m unittest
profile sandbox-roster py-unittest
""")


def req(**over):
    body = {"schema": "task-request-v1", "profile": "sandbox-roster/py-unittest", "task_id": helpers.TASK_ID,
            "prompt": "Fix the page count.", "submitted_at": helpers.SUBMITTED, "via": "cli"}
    body.update(over)
    return body


class Requests(unittest.TestCase):
    def test_a_good_request_is_accepted_in_both_profile_forms(self):
        r = tc.validate_request(req(), CFG)
        self.assertEqual((r.label, r.verifier, r.task_id), ("sandbox-roster", "py-unittest", helpers.TASK_ID))
        pair = req()
        del pair["profile"]
        pair.update(workdir_label="sandbox-roster", verifier_id="py-unittest")
        self.assertEqual(tc.validate_request(pair, CFG).verifier, "py-unittest")

    def test_both_forms_at_once_or_neither_is_refused(self):
        both = req(workdir_label="sandbox-roster", verifier_id="py-unittest")
        half = req()
        del half["profile"]
        half["workdir_label"] = "sandbox-roster"
        neither = req()
        del neither["profile"]
        for name, body in (("both", both), ("half", half), ("neither", neither)):
            with self.subTest(name):
                with self.assertRaises(tc.RequestError):
                    tc.validate_request(body, CFG)

    def test_every_malformed_request_is_refused(self):
        cases = {
            "unknown key": req(command="rm -rf /"),
            "path key": req(workdir="/etc"),
            "image key": req(image="evil@sha256:" + "c" * 64),
            "missing prompt": {k: v for k, v in req().items() if k != "prompt"},
            "wrong schema": req(schema="task-request-v2"),
            "unknown profile": req(profile="nowhere/py-unittest"),
            "unknown verifier": req(profile="sandbox-roster/other"),
            "profile without a slash": req(profile="sandbox-roster"),
            "prompt of 4001 characters": req(prompt="a" * 4001),
            "empty prompt": req(prompt=""),
            "blank prompt": req(prompt="  \n\t "),
            "prompt with a NUL": req(prompt="fix\0it"),
            "prompt with an escape character": req(prompt="fix\x1b[31mit"),
            "prompt with a carriage return": req(prompt="fix\rit"),
            "prompt with a bidi override": req(prompt="fix \u202eit"),
            "prompt that is a list": req(prompt=["fix"]),
            "task id with a slash": req(task_id="a/b"),
            "task id with dot dot": req(task_id="..%2f"),
            "task id too long": req(task_id="a" * 65),
            "task id starting with a dash": req(task_id="-rf"),
            "task id with a space": req(task_id="a b"),
            "task id empty": req(task_id=""),
            "submitted_at not a time": req(submitted_at="yesterday"),
            "submitted_at on 30 February": req(submitted_at="2026-02-30T00:00:00Z"),
            "submitted_at in the year 1999": req(submitted_at="1999-01-01T00:00:00Z"),
            "submitted_at in the year 3000": req(submitted_at="3000-01-01T00:00:00Z"),
            "unknown via": req(via="web"),
            "via missing": {k: v for k, v in req().items() if k != "via"},
        }
        for name, body in cases.items():
            with self.subTest(name):
                with self.assertRaises(tc.RequestError):
                    tc.validate_request(body, CFG)

    def test_the_prompt_limit_is_exact_and_tab_and_newline_are_allowed(self):
        tc.validate_request(req(prompt="a" * 4000), CFG)
        tc.validate_request(req(prompt="line one\n\tline two"), CFG)
        tc.validate_request(req(prompt="Corrige le d\u00e9faut"), CFG)

    def test_task_id_forms(self):
        self.assertTrue(tc.is_task_id("t-20261214T153000Z-a1b2c3", core_form=True))
        for bad in ("t-20261214T153000Z-A1B2C3", "t-20261214T153000Z-a1b2c", "t-2026121T153000Z-a1b2c3", "task-1", "x" * 25):
            self.assertFalse(tc.is_task_id(bad, core_form=True), bad)
        for good in ("task-1", "a.b_c-d", "A" * 64, helpers.TASK_ID):
            self.assertTrue(tc.is_task_id(good), good)
        for bad in ("", ".hidden", "-x", "a/b", "a b", "a" * 65, "caf\u00e9", "a\nb"):
            self.assertFalse(tc.is_task_id(bad), bad)

    def test_parsing_bytes_is_strict_json(self):
        good = json.dumps(req()).encode()
        self.assertEqual(tc.parse_request_bytes(good)["task_id"], helpers.TASK_ID)
        dup = b'{"schema":"task-request-v1","schema":"task-request-v1"}'
        for name, raw in {
            "duplicate key": dup, "not json": b"{nope", "a list": b"[]", "a float": b'{"prompt": 1.5}', "NaN": b'{"x": NaN}',
            "over 8 KiB": json.dumps(req(prompt="a" * 4000, pad="x" * 9000)).encode(),
            "invalid utf-8": b'{"prompt": "\xff"}', "empty": b"",
        }.items():
            with self.subTest(name):
                with self.assertRaises(tc.RequestError):
                    tc.parse_request_bytes(raw)

    def test_a_refusal_never_echoes_the_prompt(self):
        secret = "hunter" + "2" * 10
        try:
            tc.validate_request(req(prompt=secret + "\0"), CFG)
        except tc.RequestError as exc:
            self.assertNotIn(secret, str(exc))
        else:
            self.fail("expected a refusal")


if __name__ == "__main__":
    unittest.main()
