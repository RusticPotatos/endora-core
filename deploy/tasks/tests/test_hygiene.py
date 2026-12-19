"""The shipped files stay clean: no em dash, no personal shape, no private path, no bytecode, the units are
hardened and the entry points are executable."""
import configparser
import os
import re
import stat
import unittest

import helpers
import task_common as tc

ROOT = helpers.TASKS_DIR
EM_DASH = chr(0x2014)


def shipped():
    for dirpath, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in files:
            yield os.path.join(dirpath, name)


def text_of(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class Hygiene(helpers.BenchCase):
    def test_no_em_dash_anywhere(self):
        for path in shipped():
            self.assertNotIn(EM_DASH, text_of(path), path)

    def test_every_file_is_ascii(self):
        for path in shipped():
            with open(path, "rb") as fh:
                data = fh.read()
            self.assertTrue(all(b < 128 for b in data), path)

    def test_no_bytecode_left_behind(self):
        self.no_bytecode()
        for path in shipped():
            self.assertFalse(path.endswith((".pyc", ".pyo")), path)

    def test_no_private_notes_path_or_personal_shape_in_any_shipped_file(self):
        for path in shipped():
            for n, line in enumerate(text_of(path).splitlines(), 1):
                self.assertNotIn("." + "local/", line, f"{path}:{n}")
                name = os.path.basename(path)
                if name.startswith("test_") or name in ("helpers.py", "task_common.py"):
                    continue  # tests and the scrubber hold shapes on purpose, built at run time
                if name == "local_offload.py":
                    # a vendored file: only the personal shapes, not the secret-name heuristic (`scrub if s`)
                    self.assertFalse(tc._has_home_path(line) or tc._has_personal_email(line) or tc._has_other_ip(line),
                                     f"{path}:{n}")
                    continue
                self.assertIsNone(tc.core_gate(line), f"{path}:{n}: {line[:80]}")

    def test_the_five_entry_points_are_executable_and_start_with_python3_env(self):
        for name in ("task_runner.py", "verifier_container.py", "task_submit.py", "task_status.py", "desk_inbox_promote.py"):
            path = os.path.join(ROOT, name)
            self.assertTrue(os.stat(path).st_mode & stat.S_IXUSR, name)
            with open(path) as fh:
                self.assertEqual(fh.readline().strip(), "#!/usr/bin/env python3")

    def test_only_the_standard_library_is_imported(self):
        import sys
        stdlib = sys.stdlib_module_names
        local = {"task_common", "task_runner", "verifier_container", "task_submit", "task_status", "local_offload", "helpers",
                 "desk_inbox_promote"}
        for path in shipped():
            if not path.endswith(".py"):
                continue
            for line in text_of(path).splitlines():
                m = re.match(r"\s*(?:import|from)\s+([A-Za-z_][A-Za-z0-9_]*)", line)
                if m and not line.lstrip().startswith("#"):
                    mod = m.group(1)
                    if re.match(r"\s*from\s+\.", line):
                        continue
                    self.assertTrue(mod in stdlib or mod in local or mod.startswith("test_"), f"{path}: {line}")

    def test_the_example_config_parses_and_uses_only_example_values(self):
        cfg = tc.load_profiles(os.path.join(ROOT, "profiles.example.conf.txt")) if self._owned(os.path.join(ROOT, "profiles.example.conf.txt")) \
            else tc.parse_profiles(text_of(os.path.join(ROOT, "profiles.example.conf.txt")))
        self.assertIn(("sandbox-roster", "py-unittest"), cfg.profiles)
        self.assertTrue(cfg.runner.mac_ssh_target.endswith("@example.com"))
        self.assertTrue(cfg.state.startswith("/srv/endora/"))

    @staticmethod
    def _owned(path):
        st = os.stat(path)
        return st.st_uid == os.getuid() and not st.st_mode & 0o022

    def test_the_readme_starts_with_the_status_line_the_docs_check_wants(self):
        self.assertEqual(text_of(os.path.join(ROOT, "README.md")).splitlines()[0], "Status: EXPERIMENTAL")

    def test_the_service_is_a_hardened_oneshot_that_accepts_receipt_exit_codes(self):
        cp = configparser.ConfigParser(strict=False, interpolation=None)
        cp.optionxform = str
        cp.read(os.path.join(ROOT, "endora-task-runner.service.txt"))
        s = cp["Service"]
        self.assertEqual(s["Type"], "oneshot")
        self.assertEqual(s["SuccessExitStatus"], "1 2")
        self.assertIn("task_runner.py run-one --config ", s["ExecStart"])
        self.assertTrue(s["ExecStart"].startswith("/usr/bin/python3 -I -B "))
        for key, want in (("NoNewPrivileges", "yes"), ("PrivateTmp", "yes"), ("ProtectSystem", "strict"), ("ProtectHome", "yes"),
                          ("RestrictSUIDSGID", "yes"), ("UMask", "0027")):
            self.assertEqual(s[key], want, key)
        self.assertGreaterEqual(int(s["TimeoutStartSec"]), 7200, "longer than the largest total_wall")
        self.assertNotIn("User=root", text_of(os.path.join(ROOT, "endora-task-runner.service.txt")))

    def test_the_timer_ticks_every_60_seconds(self):
        cp = configparser.ConfigParser(strict=False, interpolation=None)
        cp.optionxform = str
        cp.read(os.path.join(ROOT, "endora-task-runner.timer.txt"))
        self.assertEqual(cp["Timer"]["OnUnitActiveSec"], "60s")
        self.assertEqual(cp["Install"]["WantedBy"], "timers.target")

    def test_the_vendored_helper_carries_no_personal_default_and_is_never_the_unsanitized_original(self):
        text = text_of(os.path.join(ROOT, "local_offload.py"))
        self.assertIn('DEFAULT_MAC_SSH_TARGET = os.environ.get("ENDORA_MAC_SSH_TARGET", "")', text)
        self.assertNotIn("skip_mac_guard=True", text)


if __name__ == "__main__":
    unittest.main()
