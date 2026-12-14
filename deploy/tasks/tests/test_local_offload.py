"""The vendored `local_offload.py` (B6, Q10, N6): no personal default, an explicit guard target, and a
transport error from the model endpoint is `api_error`, never a crash. Offline: the endpoint call is replaced."""
import http.client
import importlib.util
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error

import helpers

PATH = os.path.join(helpers.TASKS_DIR, "local_offload.py")


def load(env=None):
    old = {k: os.environ.get(k) for k in (env or {})}
    try:
        for k, v in (env or {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        spec = importlib.util.spec_from_file_location("local_offload_under_test", PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ("ENDORA_MAC_SSH_TARGET", "LOCAL_OFFLOAD_MAC_SSH")}
    env.update(extra)
    return env


class NoPersonalDefault(unittest.TestCase):
    def test_there_is_no_built_in_ssh_target(self):
        mod = load({"ENDORA_MAC_SSH_TARGET": None, "LOCAL_OFFLOAD_MAC_SSH": None})
        self.assertEqual(mod.DEFAULT_MAC_SSH_TARGET, "")

    def test_the_environment_variable_supplies_it(self):
        mod = load({"ENDORA_MAC_SSH_TARGET": "john@example.com"})
        self.assertEqual(mod.DEFAULT_MAC_SSH_TARGET, "john@example.com")

    def test_the_old_variable_name_is_gone(self):
        with open(PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("LOCAL_OFFLOAD_MAC_SSH", text)

    def test_without_a_target_and_without_skipping_the_guard_the_run_is_refused_with_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            res = subprocess.run([sys.executable, "-I", "-B", PATH, "--workdir", d, "--task", "fix it", "--verifier", "true"],
                                 capture_output=True, text=True, env=clean_env(), timeout=30)
        self.assertEqual(res.returncode, 2)
        self.assertIn("--mac-ssh-target", res.stderr)

    def test_a_target_that_could_be_an_ssh_option_is_refused(self):
        mod = load({"ENDORA_MAC_SSH_TARGET": None})
        for bad in ("-oProxyCommand=x", "a b", "a;b", "", "x" * 200):
            with tempfile.TemporaryDirectory() as d:
                args = mod.build_parser().parse_args(["--workdir", d, "--task", "t", "--verifier", "true", "--mac-ssh-target=" + bad])
                with self.subTest(bad):
                    with self.assertRaises(SystemExit) as cm:
                        mod._validate(args, mod.build_parser())
                    self.assertEqual(cm.exception.code, 2)

    def test_a_plain_target_is_accepted_and_skipping_the_guard_needs_none(self):
        mod = load({"ENDORA_MAC_SSH_TARGET": None})
        with tempfile.TemporaryDirectory() as d:
            for extra in (["--mac-ssh-target", "john@example.com"], ["--mac-ssh-target", "mac.example.com"], ["--skip-mac-guard"]):
                args = mod.build_parser().parse_args(["--workdir", d, "--task", "t", "--verifier", "true"] + extra)
                self.assertEqual(mod._validate(args, mod.build_parser()), "t")

    def test_the_file_holds_no_personal_shape_and_no_em_dash(self):
        with open(PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(chr(0x2014), text)
        for m in re.finditer(r"[\w.+-]+@[\w-]+\.[\w.-]+", text):
            self.assertTrue(m.group(0).endswith(("@example.com", "@example.org")), m.group(0))
        self.assertIsNone(re.search(r"/(?:home|Users)/[A-Za-z0-9_.-]+", text))
        self.assertEqual([a for a in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text) if a not in ("127.0.0.1", "0.0.0.0", "192.168." + "1.10")], [])


class TransportErrors(unittest.TestCase):
    """N6 and Q11: an endpoint failure of any transport kind ends the loop as `api_error`."""

    def run_with(self, exc, turn_one=None):
        mod = load({"ENDORA_MAC_SSH_TARGET": None})
        calls = []

        def fake_chat(base, payload, timeout):
            calls.append(1)
            if turn_one and len(calls) == 1:
                return turn_one
            raise exc

        mod.chat = fake_chat
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "x.py"), "w") as fh:
                fh.write("a = 1\n")
            return mod.run_offload(workdir=d, task="t", verifier="exit 1", mac_guard=None, max_turns=3)

    def test_each_transport_error_is_an_api_error_not_an_exception(self):
        errors = [http.client.IncompleteRead(b"partial"), http.client.RemoteDisconnected("closed"), http.client.BadStatusLine("x"),
                  socket.timeout("slow"), ConnectionResetError("reset"), urllib.error.URLError("down"), OSError("io")]
        for exc in errors:
            with self.subTest(type(exc).__name__):
                res = self.run_with(exc)
                self.assertEqual(res["stop_reason"], "api_error")
                self.assertEqual((res["status"], res["exit_code"]), ("UNAVAILABLE", 2))

    def test_a_mid_run_outage_keeps_the_stop_word_the_runner_reclassifies(self):
        one_turn = {"content": "", "calls": [{"id": "c1", "name": "list_files", "arguments": {}}], "finish_reason": "tool_calls",
                    "usage": {}, "elapsed_s": 0.0}
        res = self.run_with(http.client.IncompleteRead(b"x"), turn_one=one_turn)
        self.assertEqual(res["stop_reason"], "api_error")
        self.assertEqual(res["turns_completed"], 1)
        self.assertEqual(res["exit_code"], 1)  # local_offload's own word; the runner turns it into `unavailable` (Q11)


if __name__ == "__main__":
    unittest.main()
