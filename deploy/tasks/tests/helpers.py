"""Shared fixtures for the offline task-runner tests: a fake `docker`, a fake `local_offload.py`, real
temporary git repositories and a profiles.conf writer. Nothing here touches Docker, the network or a Mac.
Secret-shaped and personal-shaped strings are always built at run time, never written as literals."""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

TASKS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if TASKS_DIR not in sys.path:
    sys.path.insert(0, TASKS_DIR)

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

import task_common as tc  # noqa: E402  (after the path is set)

IDENTITY = {
    "GIT_AUTHOR_NAME": "John Doe", "GIT_AUTHOR_EMAIL": "john@example.com",
    "GIT_COMMITTER_NAME": "John Doe", "GIT_COMMITTER_EMAIL": "john@example.com",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
}
TASK_ID = "t-20261214T153000Z-a1b2c3"
SUBMITTED = "2026-12-14T15:30:00Z"
MAC_TARGET = "john@example.com"


def digest_of(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


IMAGE = "python@sha256:" + "ab" * 32


def git(cwd, *args, check=True):
    env = dict(os.environ, **IDENTITY)
    proc = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise AssertionError(f"git {args} failed: {proc.stderr}")
    return proc


def make_repo(path, files=None, branch="main"):
    """A real git repository with one commit on `branch` holding `files` (path -> text)."""
    files = files or {
        "roster.py": "def pages(n, size):\n    return n // size\n",
        "test_roster.py": "import roster\n",
        "README.md": "A fictional roster module.\n",
    }
    os.makedirs(path, exist_ok=True)
    git(path, "init", "-q", "-b", branch)
    for rel, text in files.items():
        full = os.path.join(path, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text)
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "initial")
    return path


FAKE_DOCKER = '''#!{python}
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
argv = sys.argv[1:]
entry = {{"argv": argv, "env": sorted(os.environ)}}
if argv[:1] == ["run"] and "-v" in argv:
    try:
        entry["mount_ls"] = sorted(os.listdir(argv[argv.index("-v") + 1].split(":")[0]))
    except OSError:
        entry["mount_ls"] = None
with open(os.path.join(HERE, "docker.log"), "a") as fh:
    fh.write(json.dumps(entry) + "\\n")
beh = {{}}
p = os.path.join(HERE, "docker.behavior.json")
if os.path.exists(p):
    with open(p) as fh:
        beh = json.load(fh)
if argv[:1] == ["info"]:
    sys.exit(1 if beh.get("info_fail") else 0)
if argv[:2] == ["image", "inspect"]:
    sys.exit(1 if beh.get("missing_image") else 0)
if argv[:1] == ["ps"]:
    for cid in beh.get("leftover", []):
        print(cid)
    sys.exit(0)
if argv[:1] in (["rm"], ["kill"]):
    sys.exit(0)
if argv[:1] != ["run"]:
    sys.exit(0)
mount = None
for i, a in enumerate(argv):
    if a == "-v":
        mount = argv[i + 1].split(":")[0]
rule = beh.get("rule", "always_pass")
if "rules_by_dir" in beh:
    rule = beh["rules_by_dir"].get(os.path.basename(mount), rule)
if rule == "spam":
    chunk = ("x" * 1023 + "\\n") * 1024
    for _ in range(int(beh.get("spam_mib", 2))):
        sys.stdout.write(chunk)
    sys.stdout.flush()
    sys.exit(int(beh.get("spam_exit", 0)))
if rule == "sleep":
    time.sleep(float(beh.get("sleep_s", 30)))
    sys.exit(0)
if rule.startswith("exit:"):
    sys.exit(int(rule.split(":", 1)[1]))
if rule == "always_fail":
    for line in beh.get("fail_lines", []):
        print(line)
    print("FAIL: test_pages (test_roster.Roster)")
    print("AssertionError: 3 != 4")
    print("FAILED (failures=1)")
    sys.exit(1)
if rule.startswith("file_exists:"):
    ok = os.path.isfile(os.path.join(mount, rule.split(":", 1)[1]))
elif rule.startswith("dir_exists:"):
    ok = os.path.isdir(os.path.join(mount, rule.split(":", 1)[1]))
elif rule.startswith("contains:"):
    name, want = rule.split(":", 2)[1:]
    try:
        with open(os.path.join(mount, name)) as fh:
            ok = want in fh.read()
    except OSError:
        ok = False
else:
    ok = True
if ok:
    print("Ran 1 test in 0.000s")
    print("OK")
    sys.exit(0)
print("FAIL: check did not pass")
print(beh.get("fail_line", "FAILED (failures=1)"))
sys.exit(1)
'''

FAKE_OFFLOAD = '''#!{python}
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
argv = sys.argv[1:]
with open(os.path.join(HERE, "offload.log"), "a") as fh:
    fh.write(json.dumps({{"argv": argv, "cwd": os.getcwd(), "env": dict(os.environ),
                          "prompt": open(argv[argv.index("--task-file") + 1]).read() if "--task-file" in argv else None}}) + "\\n")
beh = {{}}
p = os.path.join(HERE, "offload.behavior.json")
if os.path.exists(p):
    with open(p) as fh:
        beh = json.load(fh)
def opt(name, default=None):
    return argv[argv.index(name) + 1] if name in argv else default
mode = beh.get("mode", "verified")
if mode == "help":
    print("usage: fake")
    sys.exit(0)
workdir = opt("--workdir")
if beh.get("record_tree"):
    seen = {{}}
    for dp, dns, fns in os.walk(workdir):
        for n in dns:
            seen[os.path.relpath(os.path.join(dp, n), workdir) + "/"] = None
        for n in fns:
            fp = os.path.join(dp, n)
            seen[os.path.relpath(fp, workdir)] = open(fp, errors="replace").read(2000) if not os.path.islink(fp) else "<link>"
    with open(os.path.join(HERE, "offload.tree.json"), "w") as fh:
        json.dump(seen, fh)
for rel, text in beh.get("write", {{}}).items():
    full = os.path.join(workdir, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as fh:
        fh.write(text)
for rel, size in beh.get("write_big", {{}}).items():
    with open(os.path.join(workdir, rel), "w") as fh:
        fh.write("".join("line %d of padding text\\n" % i for i in range(size)))
for rel in beh.get("mkdir", []):
    os.makedirs(os.path.join(workdir, rel), exist_ok=True)
for rel, target in beh.get("symlink", {{}}).items():
    os.symlink(target, os.path.join(workdir, rel))
for rel, mode_bits in beh.get("chmod", {{}}).items():
    os.chmod(os.path.join(workdir, rel), int(mode_bits, 8))
for rel in beh.get("remove", []):
    os.remove(os.path.join(workdir, rel))
if beh.get("plant_git"):
    os.makedirs(os.path.join(workdir, ".git"), exist_ok=True)
    marker = beh["plant_git"]
    with open(os.path.join(workdir, ".git", "config"), "w") as fh:
        fh.write("[core]\\n\\tfsmonitor = touch " + marker + "\\n")
if beh.get("spawn_child"):
    child = subprocess.Popen(["sleep", "120"])
    with open(os.path.join(HERE, "child.pid"), "w") as fh:
        fh.write(str(child.pid))
if beh.get("spawn_detached"):
    detached = subprocess.Popen(["sleep", "120"], start_new_session=True)
    with open(os.path.join(HERE, "detached.pid"), "w") as fh:
        fh.write(str(detached.pid))
if mode == "hang" or beh.get("spawn_child") or beh.get("spawn_detached"):
    time.sleep(120)
if beh.get("move_ref"):
    mv = beh["move_ref"]
    with open(os.path.join(mv["repo"], mv["file"]), "w") as fh:
        fh.write(mv["text"])
    env = dict(os.environ, GIT_AUTHOR_NAME="John Doe", GIT_AUTHOR_EMAIL="john@example.com",
               GIT_COMMITTER_NAME="John Doe", GIT_COMMITTER_EMAIL="john@example.com")
    subprocess.run(["git", "-C", mv["repo"], "commit", "-q", "-am", "moved"], env=env, check=True)
guard = beh.get("guard", "ok")
log = [{{"label": "before_turn_1", "ok": True, "free_pct": 60, "pressure": 1}}]
if guard == "tripped":
    log = [{{"label": "before_turn_1", "ok": False, "reason": "pressure"}}]
if guard == "none":
    log = []
status, code, stop = "VERIFIED", 0, beh.get("stop", "finish")
final = None
if mode == "guard_stop":
    status, code, stop = "GUARD_STOP", 2, "guard_stop"
    log = [{{"label": "before_turn_1", "ok": False, "reason": "pressure"}}]
elif mode == "unavailable":
    status, code, stop = "UNAVAILABLE", 2, "api_error"
else:
    res = subprocess.run(["sh", "-c", opt("--verifier")], cwd=workdir, capture_output=True, text=True)
    final = {{"exit": res.returncode, "timed_out": False, "duration_s": 0.1, "output_tail": (res.stdout + res.stderr)[-600:]}}
    if res.returncode != 0:
        status, code = "FAILED", 1
    if mode == "api_error_mid":
        stop = "api_error"
    if mode == "failed_stop":
        stop = beh.get("stop", "max_turns")
for rel, target in beh.get("symlink_after", {{}}).items():
    os.symlink(target, os.path.join(workdir, rel))
if beh.get("plant_git_after"):
    os.makedirs(os.path.join(workdir, ".git"), exist_ok=True)
    with open(os.path.join(workdir, ".git", "config"), "w") as fh:
        fh.write("[core]\\n\\tfsmonitor = touch " + beh["plant_git_after"] + "\\n")
receipt = {{
    "schema": beh.get("schema", "local_offload/1"), "status": status, "exit_code": code, "stop_reason": stop,
    "verified": status == "VERIFIED", "claimed_finish": True, "finish_summary": beh.get("finish_summary", "done"),
    "edits": beh.get("edits", 1), "detail": beh.get("detail", ""), "wall_s": 1.0,
    "mac_guard_enabled": beh.get("guard_enabled", True), "mac_guard": log, "final_verifier": final,
    "model": "Qwen4-oQ3e",
}}
if mode == "no_receipt":
    pass
elif mode == "garbage_receipt":
    with open(opt("--receipt"), "w") as fh:
        fh.write("{{not json")
else:
    with open(opt("--receipt"), "w") as fh:
        json.dump(receipt, fh)
print(json.dumps({{"status": status, "exit_code": code, "stop_reason": stop}}))
sys.exit(beh.get("exit_override", code))
'''


FAKE_GIT = '''#!{python}
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "git.log"), "a") as fh:
    fh.write(json.dumps({{"argv": sys.argv[1:], "cwd": os.getcwd(), "env": {{k: v for k, v in os.environ.items() if k.startswith("GIT_")}}}}) + "\\n")
os.execv("{real_git}", ["git"] + sys.argv[1:])
'''


class Bench:
    """A temporary world: fake docker and offload, an owner repo, state and receipt directories, a config."""

    def __init__(self, test, *, require_red=False, protect=("test_*.py", "conftest.py"), extra_runner="",
                 repo_files=None, wall=5, total_wall=60, loop_wall=30):
        self.root = tempfile.mkdtemp(prefix="eltr-test-")
        test.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.bin = os.path.join(self.root, "bin")
        os.makedirs(self.bin)
        self.docker = self._script("docker", FAKE_DOCKER)
        self.git_wrapper = self._script("git", FAKE_GIT, real_git=shutil.which("git"))
        self.offload = self._script("local_offload.py", FAKE_OFFLOAD)
        self.repo = make_repo(os.path.join(self.root, "repos", "sandbox-roster"), repo_files)
        self.state = os.path.join(self.root, "state")
        self.receipts = os.path.join(self.root, "receipts")
        os.makedirs(self.receipts)
        os.makedirs(os.path.join(self.receipts, "sandbox-roster", "py-unittest"))
        self.config = os.path.join(self.root, "profiles.conf")
        self.protect = protect
        self.require_red = require_red
        self.extra_runner = extra_runner
        self.wall = wall
        self.total_wall = total_wall
        self.loop_wall = loop_wall
        self.write_config()

    def _script(self, name, body, **extra):
        path = os.path.join(self.bin, name)
        with open(path, "w") as fh:
            fh.write(body.format(python=sys.executable, **extra))
        os.chmod(path, 0o755)
        return path

    def offload_sha(self):
        with open(self.offload, "rb") as fh:
            return digest_of(fh.read())

    def config_text(self, offload_sha=None):
        prot = " ".join(f"protect={p}" for p in self.protect)
        return textwrap.dedent(f"""\
            # a test configuration
            state {self.state}
            receipts {self.receipts}
            runner mac_ssh_target={MAC_TARGET} offload_path={self.offload} offload_sha256={offload_sha or self.offload_sha()} docker_bin={self.docker} git_bin={self.git_wrapper} retention_days=1 min_free_mb=1 {self.extra_runner}
            repo sandbox-roster {self.repo} main
            verifier py-unittest image={IMAGE} wall={self.wall} {prot} cmd=python3 -m unittest discover -s . -p 'test_*.py'
            profile sandbox-roster py-unittest turns=12 loop_wall={self.loop_wall} total_wall={self.total_wall} require_red_baseline={'true' if self.require_red else 'false'}
            """)

    def write_config(self, offload_sha=None, text=None):
        with open(self.config, "w") as fh:
            fh.write(text if text is not None else self.config_text(offload_sha))
        os.chmod(self.config, 0o644)

    def docker_behavior(self, **beh):
        with open(os.path.join(self.bin, "docker.behavior.json"), "w") as fh:
            json.dump(beh, fh)

    def offload_behavior(self, **beh):
        with open(os.path.join(self.bin, "offload.behavior.json"), "w") as fh:
            json.dump(beh, fh)

    def docker_log(self):
        path = os.path.join(self.bin, "docker.log")
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def git_log(self):
        path = os.path.join(self.bin, "git.log")
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def offload_tree(self):
        with open(os.path.join(self.bin, "offload.tree.json")) as fh:
            return json.load(fh)

    def offload_log(self):
        path = os.path.join(self.bin, "offload.log")
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def request(self, task_id=TASK_ID, prompt="Fix the page count.", profile="sandbox-roster/py-unittest",
                submitted=None, **extra):
        submitted = submitted or tc.utc_string(time.time() - 60)
        body = {"schema": "task-request-v1", "profile": profile, "task_id": task_id, "prompt": prompt,
                "submitted_at": submitted, "via": "cli"}
        body.update(extra)
        return body

    def spool(self, sub):
        return os.path.join(self.state, "spool", sub)

    def put_request(self, body=None, sub="pending"):
        body = body or self.request()
        d = self.spool(sub)
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, body["task_id"] + ".json")
        with open(path, "w") as fh:
            json.dump(body, fh)
        return path

    def receipt_path(self, task_id=TASK_ID, name=None):
        return os.path.join(self.receipts, "sandbox-roster", "py-unittest", name or (task_id + ".json"))

    def read_receipt(self, task_id=TASK_ID):
        with open(self.receipt_path(task_id)) as fh:
            return json.load(fh)

    def tree_snapshot(self, path):
        out = {}
        for dirpath, dirs, files in os.walk(path):
            for name in sorted(files + dirs):
                full = os.path.join(dirpath, name)
                out[os.path.relpath(full, path)] = (stat.S_IMODE(os.lstat(full).st_mode), os.path.getmtime(full))
        return out


class BenchCase(unittest.TestCase):
    def bench(self, **kw):
        return Bench(self, **kw)

    def no_bytecode(self):
        for dirpath, dirs, _ in os.walk(TASKS_DIR):
            self.assertNotIn("__pycache__", dirs, dirpath)
