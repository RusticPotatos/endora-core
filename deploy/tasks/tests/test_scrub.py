"""B1: the runner's scrubber is a superset of Core's scrub gate. Every hostile shape is built at run time."""
import random
import unittest
from unittest import mock

import helpers  # noqa: F401  (sets sys.path)
import task_common as tc

HOME = "/ho" + "me/"
USERS = "/Us" + "ers/"


def samples():
    """Secret-shaped and personal-shaped lines, assembled here so no literal sits in the file."""
    aws = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
    google = "AI" + "za" + "A" * 35
    live = "sk" + "_live_" + "a1B2c3D4e5F6g7H8"
    rlive = "rk" + "_live_" + "a1B2c3D4e5F6g7H8"
    pat = "github" + "_pat_" + "A1b2C3d4E5f6G7h8I9j0K1"
    ghp = {p: p + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2" for p in ("ghp", "gho", "ghu", "ghs", "ghr")}
    slack = {c: "xo" + "x" + c + "-" + "1234567890-abcdefghij" for c in "baprs"}
    pem = "-----BEGIN " + "RSA PRIVATE KEY"
    jwt = "ey" + "J" + "hbGciOiJIUzI1" + "." + "eyJzdWIiOiIxMjM0NTY3" + "." + "SflKxwRJSMeKKF2QT4fw"
    out = {
        "aws": aws, "google": google, "stripe live": live, "stripe restricted": rlive, "github pat": pat,
        "bearer": "Bearer " + "abcdef0123456789xyz", "bearer lower": "bearer " + "abcdef0123456789xyz",
        "basic": "Basic " + "dXNlcjpwYXNzd29yZA==", "pem header no dashes": pem, "pem header with dashes": pem + "-----",
        "pem end": "-----END " + "RSA PRIVATE KEY-----", "jwt": jwt, "sk key": "sk-" + "a1B2c3D4e5F6g7H8i9J0k1",
        "url credential": "https://user:" + "hunter2pw" + "@host.example.com/path",
        "home path": "File \"" + HOME + "john/proj/app.py\", line 3", "users path": "at " + USERS + "john/app",
        "windows path": "C:\\" + "Users" + "\\john\\proj\\app.py",
        "email": "contact " + "john.smith" + "@" + "corp.net" + " now",
        "ipv4": "connect to " + ".".join(["10", "23", "45", "67"]) + " failed",
    }
    for k, v in ghp.items():
        out["github " + k] = v
    for k, v in slack.items():
        out["slack " + k] = v
    for name in ("password", "passwd", "pass", "pwd", "secret", "token", "api_key", "key", "auth", "authorization",
                 "cookie", "credential", "credentials", "DB_PASSWORD", "client_secret", "X-Api-Key", "access_token"):
        out[f"kv eq {name}"] = f"{name}=" + "hunter2value"
        out[f"kv colon {name}"] = f"{name}: " + "hunter2value"
        out[f"kv spaced {name}"] = f"{name} = " + "hunter2value"
    out["kv quoted"] = '"api_key": "' + "hunter2 value" + '"'
    out["kv single quoted"] = "token = '" + "hunter2 value" + "'"
    out["slack r"] = "xo" + "xr-" + "1234567890abcdef"
    return out


def raw_values():
    """The value part that must not survive scrubbing for each sample."""
    return {
        "aws": "AK" + "IAABCDEFGHIJKLMNOP", "bearer": "abcdef0123456789xyz", "basic": "dXNlcjpwYXNzd29yZA==",
        "url credential": "hunter2pw", "home path": "john", "users path": "john", "windows path": "john",
        "email": "john.smith", "ipv4": ".".join(["10", "23", "45", "67"]),
    }


class Superset(unittest.TestCase):
    def test_every_sample_is_scrubbed_to_something_core_would_accept(self):
        for name, line in samples().items():
            with self.subTest(name):
                once = tc.scrub_line("context " + line + " more")
                self.assertIsNone(tc.core_gate(once), once)
                self.assertIsNone(tc.core_gate("out| " + once), once)
                self.assertNotIn("Bearer [redacted]", once)
                self.assertNotIn("bearer [redacted]", once)

    def test_the_sample_values_are_gone_not_just_flagged(self):
        for name, value in raw_values().items():
            line = samples()[name]
            with self.subTest(name):
                self.assertNotIn(value, tc.scrub_line(line))

    # Shapes the brief asks the runner to hide although Core's own gate does not look for them: the runner
    # is a superset, never a subset.
    SUPERSET_ONLY = ("windows path", "github ghu", "github ghr", "slack s")

    def test_the_raw_samples_would_have_been_refused_by_core(self):
        """Proves the port of Core's gate is not vacuous: every sample but the superset-only shapes trips it
        before scrubbing, and each of those four is still scrubbed away."""
        for name, line in samples().items():
            with self.subTest(name):
                if name in self.SUPERSET_ONLY:
                    self.assertIsNone(tc.core_gate(line), line)
                    self.assertNotEqual(tc.scrub_line(line), line)
                else:
                    self.assertIsNotNone(tc.core_gate(line), line)

    def test_bearer_and_basic_become_a_single_redaction_never_bearer_redacted(self):
        self.assertEqual(tc.scrub_line("Bearer " + "abcdef0123456789xyz"), "[redacted]")
        self.assertEqual(tc.scrub_line("Basic " + "dXNlcjpwYXNz"), "[redacted]")
        self.assertEqual(tc.scrub_line("sent Authorization: Bearer " + "abcdef0123"), "sent Authorization: [redacted]")
        self.assertIsNone(tc.core_gate(tc.scrub_line("Bearer " + "abcdef0123456789xyz")))

    def test_a_private_key_header_without_trailing_dashes_is_caught(self):
        header = "-----BEGIN " + "OPENSSH PRIVATE KEY"
        self.assertNotIn("PRIVATE KEY", tc.scrub_line(header))
        self.assertNotIn("PRIVATE KEY", tc.scrub_line("x " + header + " y"))

    def test_a_whole_private_key_block_is_blanked_line_by_line_and_the_lines_after_it_survive(self):
        body = ["MIIEpAIBAAKCAQEA" + "x" * 30, "abcDEF123" * 5]
        lines = ["before", "-----BEGIN " + "RSA PRIVATE KEY-----"] + body + ["-----END " + "RSA PRIVATE KEY-----", "after"]
        got = tc.scrub_lines(lines)
        self.assertEqual(got[0], "before")
        self.assertEqual(got[-1], "after")
        self.assertEqual(len(got), len(lines))
        self.assertNotIn(body[0], "\n".join(got))
        self.assertTrue(all(tc.core_gate(g) is None for g in got))

    def test_an_unterminated_key_block_hides_every_later_line_like_the_kernel(self):
        got = tc.scrub_lines(["-----BEGIN " + "PRIVATE KEY", "line a", "line b"])
        self.assertEqual(len(got), 3)
        self.assertNotIn("line a", "\n".join(got))

    def test_key_value_forms_keep_the_name_and_hide_the_value(self):
        self.assertEqual(tc.scrub_line("DB_PASSWORD=" + "hunter2"), "DB_PASSWORD=[redacted]")
        self.assertEqual(tc.scrub_line("api_key: " + "abc123"), "api_key: [redacted]")
        self.assertEqual(tc.scrub_line("key = " + "12345"), "key = [redacted]")
        self.assertEqual(tc.scrub_line("auth = true"), "auth = [redacted]")

    def test_benign_build_noise_is_left_alone(self):
        for s in ["Ran 5 tests in 0.001s", "sha256:" + "ab" * 32, "127.0.0.1:8080 ok", "user@example.com sent", "OK", "",
                  "python3 -m unittest discover -s . -p 'test_*.py'", "token_count = 12", "password policy test passed",
                  "monkey = 12", "bypass = 1", "keyboard = us", "0.0.0.0 listening", "192.168." + "1.10 ok",
                  "AssertionError: 3 != 4", "FAILED (failures=1)", "version 1.2.3 built", "File \"app.py\", line 3, in <module>"]:
            with self.subTest(s):
                self.assertEqual(tc.scrub_line(s), s)

    def test_a_four_part_version_is_a_known_conservative_false_positive(self):
        self.assertEqual(tc.scrub_line("version " + ".".join("1234") + " built"), "version [redacted] built")

    def test_scrubbing_is_idempotent_ascii_only_and_cut_at_160(self):
        for s in list(samples().values()) + ["caf\u00e9 \x01 ok", "x" * 400, "a\tb"]:
            once = tc.scrub_line(s)
            self.assertEqual(tc.scrub_line(once), once, s)
            self.assertTrue(all(0x20 <= ord(c) <= 0x7E for c in once))
            self.assertLessEqual(len(once), 160)

    def test_non_printable_ascii_becomes_a_question_mark(self):
        self.assertEqual(tc.scrub_line("a\x01b\x7fc\u00e9d\te"), "a?b?c?d?e")

    def test_the_cut_never_leaves_a_secret_behind_a_boundary(self):
        line = "x" * 150 + " password=" + "hunter2value"
        got = tc.scrub_line(line)
        self.assertLessEqual(len(got), 160)
        self.assertIsNone(tc.core_gate(got))
        self.assertNotIn("hunter2", got)

    def test_the_final_gate_redacts_a_line_the_earlier_passes_missed(self):
        aws = samples()["aws"]
        with mock.patch.object(tc, "_regex_scrub", lambda line: line), mock.patch.object(tc, "_kernel_scrub", lambda line: line):
            self.assertEqual(tc.scrub_line("x " + aws), "[redacted]")

    def test_a_scrubbed_value_is_not_flagged_again(self):
        self.assertIsNone(tc.core_gate("DB_PASSWORD=[redacted]"))
        self.assertIsNone(tc.core_gate("Authorization: [redacted]"))

    def test_a_deterministic_fuzz_of_fragments_always_ends_clean(self):
        rng = random.Random(235)
        frags = list(samples().values()) + ["foo", "  ", "=", ":", "[", "]", "\"", "'", "/", "@", "|", "-----BEGIN", "PRIVATE KEY", "x" * 30,
                                              "key", "token", "Bearer", "Basic", "ok", "127.0.0.1", "a.b.c.d", ".".join("1234")]
        for _ in range(3000):
            line = rng.choice(["", " ", "\t"]).join(rng.choice(frags) for _ in range(rng.randint(1, 6)))
            got = tc.scrub_line(line)
            self.assertIsNone(tc.core_gate(got), (line, got))
            self.assertIsNone(tc.core_gate("out| " + got), (line, got))


class Excerpt(unittest.TestCase):
    def test_the_excerpt_is_the_tail_at_most_40_lines_of_160_scrubbed(self):
        text = "\n".join(f"line {i} " + "y" * 200 for i in range(100)) + "\n"
        lines = tc.excerpt_from_text(text)
        self.assertEqual(len(lines), 40)
        self.assertTrue(lines[-1].startswith("line 99 "))
        self.assertTrue(all(len(l) <= 160 for l in lines))

    def test_trailing_blank_lines_are_dropped_and_a_short_text_is_whole(self):
        self.assertEqual(tc.excerpt_from_text("a\nb\n\n\n"), ["a", "b"])
        self.assertEqual(tc.excerpt_from_text(""), [])

    def test_a_key_that_began_before_the_tail_still_blanks_the_lines_in_it(self):
        lines = ["-----BEGIN " + "RSA PRIVATE KEY-----"] + ["MIIEpAIBAAKCAQEA" + "z" * 20] * 60 + ["done"]
        out = tc.excerpt_from_text("\n".join(lines))
        self.assertTrue(all("MIIEp" not in l for l in out))

    def test_crlf_and_lone_carriage_returns_do_not_hide_a_secret(self):
        out = tc.excerpt_from_text("ok\r\npassword=" + "hunter2value" + "\rnext")
        self.assertNotIn("hunter2", "\n".join(out))


if __name__ == "__main__":
    unittest.main()
