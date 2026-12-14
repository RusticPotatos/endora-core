"""profiles.conf: the closed, owner-written allow-list. Strict parser, nothing guessed."""
import os
import unittest

import helpers
import task_common as tc

GOOD = f"""\
# comment
state /srv/endora/tasks
receipts /srv/endora/feeds/task-receipts
runner mac_ssh_target=john@example.com offload_path=/srv/endora/tasks/local_offload.py offload_sha256=sha256:{'a' * 64} docker_bin=/usr/bin/docker git_bin=/usr/bin/git retention_days=14 min_free_mb=512
repo sandbox-roster /srv/endora/repos/sandbox-roster main
verifier py-unittest image=python@sha256:{'b' * 64} wall=60 protect=test_*.py protect=conftest.py cmd=python3 -m unittest discover -s . -p 'test_*.py'
profile sandbox-roster py-unittest turns=12 loop_wall=180 total_wall=420 require_red_baseline=false
"""


def bad(old, new):
    assert old in GOOD, old
    return GOOD.replace(old, new)


class ProfilesParse(unittest.TestCase):
    def test_a_good_file_parses_into_typed_records(self):
        cfg = tc.parse_profiles(GOOD)
        self.assertEqual(cfg.state, "/srv/endora/tasks")
        self.assertEqual(cfg.receipts, "/srv/endora/feeds/task-receipts")
        self.assertEqual(cfg.runner.mac_ssh_target, "john@example.com")
        self.assertEqual(cfg.runner.offload_sha256, "sha256:" + "a" * 64)
        self.assertEqual(cfg.runner.retention_days, 14)
        self.assertEqual(cfg.repos["sandbox-roster"].ref, "main")
        v = cfg.verifiers["py-unittest"]
        self.assertEqual(v.wall, 60)
        self.assertEqual(v.protect, ["test_*.py", "conftest.py"])
        self.assertEqual(v.argv, ["python3", "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"])
        p = cfg.profiles[("sandbox-roster", "py-unittest")]
        self.assertEqual((p.turns, p.loop_wall, p.total_wall, p.require_red_baseline), (12, 180, 420, False))

    def test_require_red_baseline_defaults_to_false_and_can_be_enabled(self):
        text = GOOD.replace(" require_red_baseline=false", "")
        self.assertFalse(tc.parse_profiles(text).profiles[("sandbox-roster", "py-unittest")].require_red_baseline)
        on = tc.parse_profiles(bad("require_red_baseline=false", "require_red_baseline=true"))
        self.assertTrue(on.profiles[("sandbox-roster", "py-unittest")].require_red_baseline)

    def test_every_malformed_file_is_refused(self):
        digest = "a" * 64
        cases = {
            "unknown directive": GOOD + "extra thing\n",
            "unknown key on a runner line": bad("min_free_mb=512", "min_free_mb=512 shell=yes"),
            "unknown key on a verifier line": bad("wall=60", "wall=60 net=host"),
            "unknown key on a profile line": bad("turns=12", "turns=12 model=other"),
            "image without a digest": bad("python@sha256:" + "b" * 64, "python:3.12"),
            "image with a tag only": bad("python@sha256:" + "b" * 64, "python:latest"),
            "image with a short digest": bad("python@sha256:" + "b" * 64, "python@sha256:" + "b" * 63),
            "image with an uppercase digest": bad("python@sha256:" + "b" * 64, "python@sha256:" + "B" * 64),
            "relative repo path": bad("/srv/endora/repos/sandbox-roster", "repos/sandbox-roster"),
            "dot dot in a repo path": bad("/srv/endora/repos/sandbox-roster", "/srv/endora/../repos/x"),
            "relative state path": bad("state /srv/endora/tasks", "state tasks"),
            "relative offload path": bad("/srv/endora/tasks/local_offload.py", "local_offload.py"),
            "relative docker bin": bad("docker_bin=/usr/bin/docker", "docker_bin=docker"),
            "uppercase label": bad("repo sandbox-roster", "repo Sandbox"),
            "label with a slash": bad("repo sandbox-roster", "repo sand/box"),
            "label too long": bad("repo sandbox-roster", "repo " + "a" * 33),
            "verifier label with an underscore": bad("verifier py-unittest", "verifier py_unittest"),
            "ref starting with a dash": bad("main\n", "--upload-pack=x\n"),
            "ref with dot dot": bad("main\n", "a..b\n"),
            "ref with a space": bad("main\n", "main branch\n"),
            "ssh target starting with a dash": bad("mac_ssh_target=john@example.com", "mac_ssh_target=-oProxyCommand=x"),
            "ssh target with a space": bad("mac_ssh_target=john@example.com", "mac_ssh_target=a;b"),
            "offload digest without a prefix": bad("sha256:" + digest, digest),
            "offload digest too short": bad("sha256:" + digest, "sha256:abc"),
            "wall of zero": bad("wall=60", "wall=0"),
            "wall too large": bad("wall=60", "wall=100000"),
            "total_wall under loop_wall": bad("total_wall=420", "total_wall=100"),
            "turns of zero": bad("turns=12", "turns=0"),
            "non boolean red baseline": bad("require_red_baseline=false", "require_red_baseline=maybe"),
            "profile naming an unknown repo": bad("profile sandbox-roster", "profile nowhere"),
            "profile naming an unknown verifier": bad("profile sandbox-roster py-unittest", "profile sandbox-roster other"),
            "duplicate repo": GOOD + "repo sandbox-roster /srv/endora/repos/x main\n",
            "duplicate verifier": GOOD + GOOD.splitlines()[5] + "\n",
            "duplicate profile": GOOD + GOOD.splitlines()[6] + "\n",
            "duplicate key in a line": bad("wall=60", "wall=60 wall=61"),
            "empty command": bad("cmd=python3 -m unittest discover -s . -p 'test_*.py'", "cmd="),
            "unbalanced quote in the command": bad("-p 'test_*.py'", "-p 'test_*.py"),
            "nul byte": GOOD + "\0",
            "protect glob with a slash prefix": bad("protect=conftest.py", "protect=/etc/passwd"),
            "protect glob with dot dot": bad("protect=conftest.py", "protect=../x"),
            "second runner line": GOOD + GOOD.splitlines()[3] + "\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                with self.assertRaises(tc.ConfigError):
                    tc.parse_profiles(text)

    def test_no_mac_ssh_target_in_the_runner_line_is_a_config_error_for_the_runner(self):
        text = bad("mac_ssh_target=john@example.com ", "")
        cfg = tc.parse_profiles(text)
        with self.assertRaises(tc.ConfigError):
            cfg.require_runner()

    def test_at_most_16_profiles(self):
        lines = [GOOD.splitlines()[i] for i in (1, 2, 3)]
        lines.append(GOOD.splitlines()[5])
        for n in range(17):
            lines.append(f"repo r{n} /srv/endora/repos/r{n} main")
            lines.append(f"profile r{n} py-unittest")
        with self.assertRaises(tc.ConfigError):
            tc.parse_profiles("\n".join(lines) + "\n")
        ok = [l for l in lines if not l.endswith(("r16 py-unittest", "r16 /srv/endora/repos/r16 main"))]
        self.assertEqual(len(tc.parse_profiles("\n".join(ok) + "\n").profiles), 16)

    def test_load_refuses_a_file_that_group_or_other_can_write(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "profiles.conf")
            with open(path, "w") as fh:
                fh.write(GOOD)
            os.chmod(path, 0o644)
            self.assertEqual(tc.load_profiles(path).state, "/srv/endora/tasks")
            for mode in (0o664, 0o646, 0o666):
                os.chmod(path, mode)
                with self.subTest(oct(mode)):
                    with self.assertRaises(tc.ConfigError):
                        tc.load_profiles(path)

    def test_load_refuses_a_missing_file_and_a_symlink(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(tc.ConfigError):
                tc.load_profiles(os.path.join(d, "nope.conf"))
            real = os.path.join(d, "real.conf")
            with open(real, "w") as fh:
                fh.write(GOOD)
            os.chmod(real, 0o644)
            link = os.path.join(d, "link.conf")
            os.symlink(real, link)
            with self.assertRaises(tc.ConfigError):
                tc.load_profiles(link)

    def test_the_example_file_in_the_repo_parses_and_has_no_personal_value(self):
        path = os.path.join(helpers.TASKS_DIR, "profiles.example.conf.txt")
        with open(path) as fh:
            text = fh.read()
        cfg = tc.parse_profiles(text)
        self.assertEqual(list(cfg.repos), ["sandbox-roster"])
        self.assertTrue(cfg.verifiers["py-unittest"].image.endswith("@sha256:" + "0" * 64))


if __name__ == "__main__":
    unittest.main()
