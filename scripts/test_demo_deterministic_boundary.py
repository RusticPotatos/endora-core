"""Fast tests for scripts/demo_deterministic_boundary.py (work #388). Standard library only.

    python3 -B -W error::ResourceWarning -m unittest scripts/test_demo_deterministic_boundary.py

Needs a built endora-desk (target/release or target/debug, or ENDORA_DESK_BIN); skipped otherwise.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEMO = os.path.join(HERE, "demo_deterministic_boundary.py")


def desk_bin():
    env = os.environ.get("ENDORA_DESK_BIN")
    if env:
        return env
    for rel in ("target/release/endora-desk", "target/debug/endora-desk"):
        p = os.path.join(ROOT, rel)
        if os.path.isfile(p):
            return p
    return None


def run_demo(script, binary):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-B", script, "--desk-bin", binary], capture_output=True,
                          text=True, timeout=120, env=env)


class DemoTests(unittest.TestCase):
    def setUp(self):
        self.bin = desk_bin()
        if not self.bin:
            self.skipTest("no built endora-desk")

    def test_runs_clean_end_to_end(self):
        r = run_demo(DEMO, self.bin)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("DEMO OK", r.stdout)
        for n in range(1, 7):
            self.assertIn("%d. " % n, r.stdout)
        self.assertNotIn("FAIL", r.stdout)
        self.assertTrue(r.stdout.isascii())

    def test_broken_negative_control_fails_non_zero(self):
        text = open(DEMO).read()
        needle = 'EXPECT_RED_LINE_DECISION = "require_owner_approval"'
        self.assertIn(needle, text)
        d = tempfile.mkdtemp(prefix="demo-test-")
        try:
            broken = os.path.join(d, "demo_broken.py")
            with open(broken, "w") as f:
                f.write(text.replace(needle, 'EXPECT_RED_LINE_DECISION = "execute_immediate_with_receipt"'))
            r = run_demo(broken, self.bin)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("DEMO FAILED", r.stdout)
            self.assertIn("FAIL", r.stdout)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_missing_binary_is_a_clear_error(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run([sys.executable, "-B", DEMO, "--desk-bin", "/nonexistent/endora-desk"],
                           capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
