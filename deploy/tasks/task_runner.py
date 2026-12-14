#!/usr/bin/env python3
"""The host task runner (Slice 3a, EXPERIMENTAL): `task_runner.py run-one --config profiles.conf`.

One invocation takes the oldest valid request from the spool, runs the vendored `local_offload.py` on a
`.git`-free copy of the configured ref, rechecks the resulting patch on a fresh copy, and writes one
`task-receipt-v1` (and `latest.json`) atomically. Exit code: 0 verified or nothing to do, 1 failed,
2 unavailable, guard stop, or a configuration problem.

Safety summary (B4, B5, B6, Q3, Q11, Q12):
- the model only ever sees a plain copy (`git archive`, regular files and directories only, capped); the
  owner's clone is read by `git archive` and `git rev-parse` alone, with the system and global git config off;
- the verifier is `verifier_container.py` (hardened container, tree mounted read-only), never a request field;
- the patch is parsed and refused (never truncated) before `git apply`, then rechecked on a fresh archive;
- the receipt holds closed words, hashes, counts and at most 40 scrubbed lines, and passes the same checks
  Core applies, before it is written.
"""
import argparse
import fcntl
import os
import re
import secrets
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import task_common as tc  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
VERIFIER_CONTAINER = os.path.join(HERE, "verifier_container.py")
ENV_ALLOW = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
             "XDG_RUNTIME_DIR")
GIT_FLAGS = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.symlinks=false",
             "-c", "diff.renames=false", "-c", "core.quotepath=false"]
REQUEST_NAME = tc.REQUEST_NAME
MAX_FUTURE_S = 300
MAX_TOKENS = "2048"
CAPTURE_READ = 16 * 1024
RAW_RECEIPT_READ = 1024 * 1024
OFFLOAD_VERIFIER_SLACK = 15
DOCKER_QUICK_S = 30
TAR_NAME_MAX = 1024
RECHECK_INFRA_CODES = (2, 124, 125, 126, 127, 130, 143)
SCOPE_ENV = "ENDORA_TASK_SCOPE"
TERM_GRACE_S = 2.0
KILL_DEADLINE_S = 15.0


class PrepFailed(Exception):
    """A step before `local_offload` could not be done; the text is a fixed note, never a path or a secret."""


class ScopeCleanupError(RuntimeError):
    """One or more tracked child processes remained alive past the shutdown deadline."""


class Layout:
    def __init__(self, cfg):
        self.cfg = cfg
        s = cfg.state
        self.state = s
        self.spool = os.path.join(s, "spool")
        self.work = os.path.join(s, "work")
        self.patches = os.path.join(s, "patches")
        self.raw = os.path.join(s, "raw")
        self.lock = os.path.join(s, "runner.lock")

    def sp(self, sub):
        return os.path.join(self.spool, sub)


# ------------------------------------------------------------------------------------------ environments
def clean_env(extra=None):
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def git_env(ceiling=None):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE") if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"})
    if ceiling:
        env["GIT_CEILING_DIRECTORIES"] = ceiling
    return env


def docker_env():
    return {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}


# ------------------------------------------------------------------------------------------ spool
def _mkdir(path, mode):
    os.makedirs(path, mode=mode, exist_ok=True)
    os.chmod(path, mode)


def ensure_layout(st):
    _mkdir(st.state, 0o750)
    _mkdir(st.spool, 0o750)
    for sub in tc.SPOOL_DIRS:
        _mkdir(st.sp(sub), 0o750)
    for path in (st.work, st.patches, st.raw):
        _mkdir(path, 0o700)


def _unique(directory, name):
    dest = os.path.join(directory, name)
    stem = name[: -len(".json")] if name.endswith(".json") else name
    n = 0
    while os.path.lexists(dest):
        n += 1
        dest = os.path.join(directory, f"{stem}.{n}.json")
    return dest


def reject(st, src, name, why):
    """Move a request to `rejected/` with a fixed one-line note. The note never holds request text."""
    dest_dir = st.sp("rejected")
    os.rename(src, _unique(dest_dir, name))
    stem = name[: -len(".json")] if name.endswith(".json") else name
    fd = os.open(os.path.join(dest_dir, stem + ".note"), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, (why + "\n").encode("ascii", "replace"))
    finally:
        os.close(fd)


def reconcile_running(st):
    with tc.spool_lock(st.spool):
        for name in sorted(os.listdir(st.sp("running"))):
            reject(st, os.path.join(st.sp("running"), name), name,
                   "interrupted: the runner stopped before it finished; any receipt already written was left as it was")


def _read_request(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise tc.RequestError("the request is not a plain file")
        data = os.read(fd, tc.MAX_REQUEST_BYTES + 1)
    finally:
        os.close(fd)
    return data


def _seen_before(cfg, st, req, name):
    for sub in ("done", "rejected", "running"):
        for existing in os.listdir(st.sp(sub)):
            if existing == name or (existing.startswith(req.task_id + ".") and existing.endswith(".json")):
                return True
    return os.path.lexists(os.path.join(cfg.receipts, req.label, req.verifier, req.task_id + ".json"))


def take_request(cfg, st):
    """The oldest valid pending request, moved to `running/`; invalid ones go to `rejected/` and the scan
    continues. None when nothing valid is waiting. The whole scan is one short transaction under the spool lock
    (F2), so a submitter's duplicate check never sees a request halfway between two directories."""
    with tc.spool_lock(st.spool):
        return _take_request(cfg, st)


def _take_request(cfg, st):
    pending = st.sp("pending")
    entries = []
    for name in os.listdir(pending):
        if not REQUEST_NAME.match(name):
            continue
        try:
            entries.append((os.lstat(os.path.join(pending, name)).st_mtime, name))
        except OSError:
            continue
    for _, name in sorted(entries):
        src = os.path.join(pending, name)
        try:
            if not stat.S_ISREG(os.lstat(src).st_mode):
                raise tc.RequestError("the request is not a plain file")
            try:
                data = _read_request(src)
            except OSError:
                raise tc.RequestError("the request cannot be read") from None
            req = tc.validate_request(tc.parse_request_bytes(data), cfg)
            if not tc.is_task_id(req.task_id, core_form=True):
                raise tc.RequestError("the task id is not the runner's form")
            if name != req.task_id + ".json":
                raise tc.RequestError("the file name is not the task id")
            if tc.epoch(req.submitted_at) > time.time() + MAX_FUTURE_S:
                raise tc.RequestError("submitted_at is in the future")
            if _seen_before(cfg, st, req, name):
                raise tc.RequestError("this task id was already used")
        except tc.RequestError as exc:
            reject(st, src, name, f"rejected: {exc}")
            continue
        os.rename(src, os.path.join(st.sp("running"), name))
        return req, name
    return None


def finish_request(st, name):
    with tc.spool_lock(st.spool):
        os.rename(os.path.join(st.sp("running"), name), os.path.join(st.sp("done"), name))


# ------------------------------------------------------------------------------------------ child processes
def _proc_info(pid):
    """(ppid, state, start time) of a process from `/proc`, or None when it is gone or unreadable."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            rest = fh.read().rsplit(b")", 1)[1].split()
        return int(rest[1]), rest[0].decode("ascii", "replace"), rest[19]
    except (OSError, ValueError, IndexError):
        return None


def _in_scope(pid, needle):
    try:
        if os.stat(f"/proc/{pid}").st_uid != os.getuid():
            return False
        with open(f"/proc/{pid}/environ", "rb") as fh:
            return needle in b"\0" + fh.read() + b"\0"
    except OSError:
        return False


# A small Linux subreaper wrapper: arms PR_SET_CHILD_SUBREAPER (36) before launching the target command,
# emits a settled launch-state line (`ABORTED`, `ERR:<errno>`, or `STARTED`) on stdout before waiting for the
# child, and stays alive holding all reparented descendants (even scrubbed-env detached orphans whose parent
# already exited) until the caller finishes `terminate_scope` and closes its stdin pipe (F4). Using caught
# no-op handlers (not SIG_IGN) protects the wrapper without making the exec'd child inherit SIG_IGN.
_SUBREAPER_CODE = (
    "import ctypes, os, select, signal, subprocess, sys\n"
    "libc = ctypes.CDLL(None, use_errno=True)\n"
    "if libc.prctl(36, 1, 0, 0, 0) != 0:\n"
    "    raise OSError(ctypes.get_errno(), 'prctl(PR_SET_CHILD_SUBREAPER) failed')\n"
    "signal.signal(signal.SIGTERM, lambda *_a: None)\n"
    "signal.signal(signal.SIGINT, lambda *_a: None)\n"
    "if select.select([0], [], [], 0)[0]:\n"
    "    os.write(1, b'ABORTED\\n')\n"
    "    sys.exit(0)\n"
    "def _reap(*_a):\n"
    "    while True:\n"
    "        try:\n"
    "            pid, _ = os.waitpid(-1, os.WNOHANG)\n"
    "            if pid == 0:\n"
    "                break\n"
    "        except ChildProcessError:\n"
    "            break\n"
    "try:\n"
    "    p = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, "
    "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)\n"
    "except OSError as exc:\n"
    "    os.write(1, f'ERR:{exc.errno or 0}\\n'.encode('ascii'))\n"
    "    sys.exit(127)\n"
    "os.write(1, b'STARTED\\n')\n"
    "rc = p.wait()\n"
    "signal.signal(signal.SIGCHLD, _reap)\n"
    "_reap()\n"
    "try:\n"
    "    os.write(1, f'EXIT:{rc}\\n'.encode('ascii'))\n"
    "except BrokenPipeError:\n"
    "    pass\n"
    "while True:\n"
    "    _reap()\n"
    "    if not os.read(0, 1):\n"
    "        break\n"
    "_reap()\n"
)


class _ReaperState:
    def __init__(self):
        self.buf = b""
        self.eof = False
        self.launch_settled = False
        self.launched = False
        self.cancel_sent = False
        self.err = None
        self.rc = None


def _consume_reaper_lines(state):
    while b"\n" in state.buf:
        raw, state.buf = state.buf.split(b"\n", 1)
        line = raw.decode("ascii", "replace").strip()
        if line == "STARTED":
            state.launch_settled = True
            state.launched = True
        elif line == "ABORTED":
            state.launch_settled = True
            state.launched = False
        elif line.startswith("ERR:"):
            state.launch_settled = True
            state.launched = False
            state.err = int(line.split(":", 1)[1] or 0)
        elif line.startswith("EXIT:"):
            state.launch_settled = True
            state.launched = True
            state.rc = int(line.split(":", 1)[1])


def _poll_reaper(proc, state, wait_s):
    """Consume any complete status lines from the subreaper, waiting at most `wait_s` seconds for more."""
    _consume_reaper_lines(state)
    if state.eof or proc.stdout is None:
        return
    try:
        fd = proc.stdout.fileno()
    except (OSError, ValueError):
        state.eof = True
        return
    ready, _, _ = select.select([fd], [], [], max(0.0, wait_s))
    if not ready:
        return
    try:
        chunk = os.read(fd, 64)
    except OSError:
        chunk = b""
    if not chunk:
        state.eof = True
        return
    state.buf += chunk
    _consume_reaper_lines(state)


def _cancel_reaper(proc, state):
    """Request pre-launch cancellation without closing stdin so the wrapper stays alive as subreaper if it
    already crossed its pre-launch check."""
    if state.cancel_sent or proc.stdin is None:
        return
    state.cancel_sent = True
    try:
        os.write(proc.stdin.fileno(), b"C")
    except (OSError, ValueError):
        pass


def _settle_reaper_launch(proc, state, scan):
    """Synchronize launch and cancellation so cleanup never finishes on an empty scan while the excluded
    wrapper can still start a command (F4)."""
    if state.launch_settled:
        return
    _cancel_reaper(proc, state)
    deadline = time.monotonic() + KILL_DEADLINE_S
    while not state.launch_settled:
        if state.eof:
            if proc.poll() is not None:
                state.launch_settled = True
                break
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                proc.wait(timeout=min(left, 0.05))
                state.launch_settled = True
                break
            except subprocess.TimeoutExpired:
                continue
        left = deadline - time.monotonic()
        if left <= 0:
            break
        _poll_reaper(proc, state, min(left, 0.02))
    if not state.launch_settled:
        _signal_members(scan(), signal.SIGKILL)
        try:
            os.kill(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        end_wait = time.monotonic() + 0.5
        while True:
            live = scan()
            if not live or time.monotonic() >= end_wait:
                break
            _signal_members(live, signal.SIGKILL)
            time.sleep(0.02)
        raise ScopeCleanupError("task wrapper did not settle launch before shutdown deadline")


def scope_members(scope, root_pid, exclude=()):
    """Every live process that belongs to one `run_group` call: those that carry its scope token in their
    environment and every descendant of those and of the root (including any scrubbed-env orphan reparented to the
    per-call subreaper). Returns {pid: start time}; zombies have already ended."""
    needle = f"{SCOPE_ENV}={scope}".encode("ascii")
    skip = set(exclude)
    info, kids = {}, {}
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == os.getpid():
            continue
        got = _proc_info(int(name))
        if got is None or got[1] in ("Z", "X"):
            continue
        info[int(name)] = got
        kids.setdefault(got[0], []).append(int(name))
    members = {pid for pid in info if pid not in skip and _in_scope(pid, b"\0" + needle + b"\0")}
    todo = list(members)
    if root_pid in info:
        if root_pid not in skip:
            members.add(root_pid)
        todo.append(root_pid)
    while todo:
        for child in kids.get(todo.pop(), ()):
            if child not in members and child not in skip:
                members.add(child)
                todo.append(child)
    return {pid: info[pid][2] for pid in members}


def _live_retained(known):
    """Filter retained {pid: start_time} down to processes still alive with the exact same kernel start time."""
    out = {}
    for pid, start in known.items():
        got = _proc_info(pid)
        if got is not None and got[1] not in ("Z", "X") and got[2] == start:
            out[pid] = start
    return out


def _signal_members(members, sig):
    """Signal each member and, for one that leads its own group, the group too; a pid whose start time changed was
    reused by something else and is left alone."""
    for pid, start in members.items():
        got = _proc_info(pid)
        if got is None or got[2] != start:
            continue
        try:
            os.kill(pid, sig)
            if os.getpgid(pid) == pid:
                os.killpg(pid, sig)
        except (ProcessLookupError, PermissionError):
            pass


def _close_reaper(proc):
    for stream in (proc.stdin, proc.stdout):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.kill(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def terminate_scope(scope, proc, *, subreaper=False, reaper=None):
    """End everything one `run_group` call started, however deeply it nested, detached or scrubbed its environment,
    and return only when every tracked member is gone (F4). Retains discovered (pid, start_time) pairs across
    SIGTERM and SIGKILL phases so a detached child that survives reparenting is never forgotten; when running
    under the per-call subreaper, synchronizes launch and cancellation before finishing on an empty scan; raises
    `ScopeCleanupError` if settlement fails or known members remain alive past the shutdown deadline."""
    linux = os.path.isdir("/proc/self")
    exclude = (proc.pid,) if subreaper else ()
    known = {}

    def scan():
        if not linux:
            return {}
        found = scope_members(scope, proc.pid, exclude=exclude)
        known.update(found)
        live = _live_retained(known)
        known.clear()
        known.update(live)
        return live

    try:
        if subreaper:
            _settle_reaper_launch(proc, reaper if reaper is not None else _ReaperState(), scan)
        members = scan()
        _signal_members(members, signal.SIGTERM)
        if members:
            deadline = time.monotonic() + TERM_GRACE_S
            while time.monotonic() < deadline and scan():
                time.sleep(0.02)
        deadline = time.monotonic() + KILL_DEADLINE_S
        while True:
            if not subreaper:
                # always signal the group: a grandchild can outlive its parent and still hold the work tree
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            members = scan()
            _signal_members(members, signal.SIGKILL)
            if not members or time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        remaining = scan()
        if remaining:
            raise ScopeCleanupError(f"task processes still alive after shutdown deadline: {sorted(remaining)}")
    finally:
        if subreaper:
            _close_reaper(proc)
        else:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass


def _read_reaper_status(proc, state, timeout):
    """Wait up to `timeout` seconds for the subreaper to report the child's exit code on stdout."""
    deadline = time.monotonic() + timeout
    while True:
        _consume_reaper_lines(state)
        if state.err is not None:
            raise OSError(state.err, os.strerror(state.err) if state.err else "failed to start command")
        if state.rc is not None:
            return state.rc, False
        if state.launch_settled and not state.launched:
            return None, True
        if state.eof:
            rc = proc.wait(timeout=5)
            return rc, False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, True
        _poll_reaper(proc, state, min(remaining, 0.2))


def run_group(argv, *, env, cwd, timeout):
    """Run a command in its own session with no output kept. On Linux, wraps the launch in a per-call
    PR_SET_CHILD_SUBREAPER process and tags the environment with a fresh random scope token; on timeout,
    interrupt or normal exit, `terminate_scope` ends every process of the call (including detached scrubbed-env
    orphans) and waits for them. Returns (exit code or None, timed_out)."""
    scope = secrets.token_hex(8)
    child_env = dict(env, **{SCOPE_ENV: scope})
    if os.path.isdir("/proc/self"):
        reaper_argv = [sys.executable, "-I", "-B", "-c", _SUBREAPER_CODE] + list(argv)
        state = _ReaperState()
        proc = subprocess.Popen(reaper_argv, cwd=cwd, env=child_env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            return _read_reaper_status(proc, state, timeout)
        finally:
            terminate_scope(scope, proc, subreaper=True, reaper=state)
    proc = subprocess.Popen(argv, cwd=cwd, env=child_env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        try:
            return proc.wait(timeout=timeout), False
        except subprocess.TimeoutExpired:
            return None, True
    finally:
        terminate_scope(scope, proc)


def run_quick(argv, env, timeout=DOCKER_QUICK_S, stdin=None):
    try:
        return subprocess.run(argv, stdin=stdin if stdin is not None else subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=env, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


# ------------------------------------------------------------------------------------------ git: the safe copies
def git_argv(cfg, *args):
    return [cfg.runner.git_bin] + GIT_FLAGS + list(args)


def resolve_ref(cfg, repo):
    res = run_quick(git_argv(cfg, "-C", repo.path, "rev-parse", "--verify", "--quiet", repo.ref + "^{commit}"), git_env())
    if res is None or res.returncode != 0:
        raise PrepFailed("ref cannot be resolved")
    sha = res.stdout.decode("ascii", "replace").strip()
    if not re.match(r"\A[0-9a-f]{40,64}\Z", sha):
        raise PrepFailed("ref cannot be resolved")
    return sha


def _safe_member_name(name):
    if not name or len(name) > TAR_NAME_MAX or name.startswith("/") or "\0" in name:
        return False
    parts = name.rstrip("/").split("/")
    return not any(p in ("", ".", "..") or p.lower() == ".git" for p in parts)


def extract_archive(cfg, repo, rev, dest):
    """`git archive` of `rev` into `dest`: only regular files and directories, within the caps; a link, a device,
    a `.git` name or an escaping path is refused. Nothing is run and nothing is read from the owner's clone but
    the archive stream."""
    os.mkdir(dest, 0o755)
    proc = subprocess.Popen(git_argv(cfg, "-C", repo.path, "archive", "--format=tar", rev), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=git_env())
    files = dirs = total = 0
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            for member in tar:
                if not _safe_member_name(member.name):
                    raise tc.TreeRefused("bad_name", "an archive name")
                target = os.path.join(dest, member.name)
                if member.isdir():
                    dirs += 1
                    if dirs > tc.COPY_MAX_FILES:
                        raise tc.TreeRefused("too_many_files", "directories")
                    os.makedirs(target, mode=0o755, exist_ok=True)
                elif member.isreg():
                    files += 1
                    if files > tc.COPY_MAX_FILES:
                        raise tc.TreeRefused("too_many_files", "files")
                    if total + member.size > tc.COPY_MAX_BYTES:
                        raise tc.TreeRefused("too_big", "bytes")
                    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
                    try:
                        src = tar.extractfile(member)
                        left = member.size
                        while left > 0:
                            chunk = src.read(min(65536, left))
                            if not chunk:
                                raise tc.TreeRefused("short_read", "an archive member")
                            os.write(fd, chunk)
                            left -= len(chunk)
                            total += len(chunk)
                        os.fchmod(fd, 0o755 if member.mode & 0o111 else 0o644)
                    finally:
                        os.close(fd)
                else:
                    raise tc.TreeRefused("special_file", "a link or a special file")
            # a clean end of the stream: drain whatever follows so git can finish
            while proc.stdout.read(65536):
                pass
    except tarfile.TarError:
        raise tc.TreeRefused("bad_archive", "the archive cannot be read") from None
    except BaseException:
        proc.kill()
        raise
    finally:
        try:
            proc.stdout.close()
        except OSError:
            pass
        rc = proc.wait()
    if rc != 0:
        raise tc.TreeRefused("archive_failed", "git archive failed")
    tc.check_plain_tree(dest)


def host_diff(cfg, work):
    """`git diff --no-index` of base and tree, run outside any repository with git's config off. Returns
    (bytes, overflowed): reading stops one byte past the 16 MiB bound."""
    argv = git_argv(cfg, "diff", "--no-index", "--no-color", "--no-ext-diff", "--no-textconv", "--", "base", "tree")
    proc = subprocess.Popen(argv, cwd=work, env=git_env(ceiling=os.path.dirname(work)), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    chunks, size, over = [], 0, False
    try:
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            size += len(chunk)
            chunks.append(chunk)
            if size > tc.MAX_DIFF_BYTES:
                over = True
                break
    finally:
        if over:
            proc.kill()
        proc.stdout.close()
        rc = proc.wait()
    if not over and rc not in (0, 1):
        raise RuntimeError("git diff failed")
    data = b"".join(chunks)
    return (data[: tc.MAX_DIFF_BYTES] if over else data), over


# ------------------------------------------------------------------------------------------ verifier runs
def verifier_argv(config_path, req, work, target, capture):
    return [sys.executable, "-B", VERIFIER_CONTAINER, "--config", config_path, "--profile", f"{req.label}/{req.verifier}",
            "--task-id", req.task_id, "--scratch", work, "--target", target, "--capture", capture]


def run_verifier(cfg, config_path, req, work, target, verifier):
    capture = os.path.join(work, f"capture-{target}.txt")
    try:
        os.unlink(capture)
    except FileNotFoundError:
        pass
    code, timed_out = run_group(verifier_argv(config_path, req, work, target, capture), env=clean_env(), cwd=work,
                                timeout=verifier.wall + 60)
    return (124 if timed_out else code), capture


def read_capture(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return ""
    try:
        data = os.read(fd, CAPTURE_READ + 1)
    finally:
        os.close(fd)
    return data[-CAPTURE_READ:].decode("utf-8", "replace")


# ------------------------------------------------------------------------------------------ preflight
def preflight(cfg, st, repo, verifier):
    """Everything checked before the model starts; each failure is a `prep_failed` receipt."""
    try:
        with open(cfg.runner.offload_path, "rb") as fh:
            actual = tc.digest_of(fh.read())
    except OSError:
        actual = None
    if actual != cfg.runner.offload_sha256:
        raise PrepFailed("local_offload digest does not match the pin")
    sha = resolve_ref(cfg, repo)
    res = run_quick([cfg.runner.docker_bin, "info", "--format", "{{.ServerVersion}}"], docker_env())
    if res is None or res.returncode != 0:
        raise PrepFailed("docker does not answer")
    res = run_quick([cfg.runner.docker_bin, "image", "inspect", verifier.image], docker_env())
    if res is None or res.returncode != 0:
        raise PrepFailed("image is not present locally")
    try:
        free = os.statvfs(st.state)
        free_mb = free.f_bavail * free.f_frsize // (1024 * 1024)
    except OSError:
        free_mb = 0
    if free_mb < cfg.runner.min_free_mb:
        raise PrepFailed("disk space is low")
    return sha


# ------------------------------------------------------------------------------------------ one task
class Outcome:
    def __init__(self):
        self.status, self.stop, self.recheck = "unavailable", "internal_error", "skipped"
        self.guard, self.edits = False, 0
        self.diff_bytes, self.diff_sha = 0, tc.EMPTY_SHA
        self.text = ""
        self.notes = []
        self.offload_sha = None


def _tree_note(exc):
    return f"tree refused: {exc.code}"


def execute(cfg, st, config_path, req, work, out):
    """Everything between the request and the receipt. Raises PrepFailed for a preflight or copy failure."""
    repo = cfg.repos[req.label]
    verifier = cfg.verifiers[req.verifier]
    profile = cfg.profiles[(req.label, req.verifier)]
    sha = preflight(cfg, st, repo, verifier)
    out.offload_sha = cfg.runner.offload_sha256
    _mkdir(work, 0o700)
    try:
        extract_archive(cfg, repo, sha, os.path.join(work, "base"))
        extract_archive(cfg, repo, sha, os.path.join(work, "tree"))
    except tc.TreeRefused as exc:
        raise PrepFailed(f"copy refused: {exc.code}") from None
    prompt = os.path.join(work, "prompt.txt")
    fd = os.open(prompt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, req.prompt.encode("utf-8"))
    finally:
        os.close(fd)
    if profile.require_red_baseline:
        code, cap = run_verifier(cfg, config_path, req, work, "base", verifier)
        if code == 0:
            raise PrepFailed("baseline verifier already passes")
        if recheck_could_not_run(code):
            raise PrepFailed("baseline verifier could not run")
    raw_path = os.path.join(st.raw, req.task_id + ".json")
    tree = os.path.join(work, "tree")
    inner = shlex.join(verifier_argv(config_path, req, work, "tree", os.path.join(work, "capture-tree.txt")))
    argv = [sys.executable, "-B", cfg.runner.offload_path, "--workdir", tree, "--task-file", prompt, "--verifier", inner,
            "--wall-cap", str(profile.loop_wall), "--max-turns", str(profile.turns), "--max-tokens", MAX_TOKENS,
            "--verifier-timeout", str(verifier.wall + OFFLOAD_VERIFIER_SLACK), "--receipt", raw_path,
            "--mac-ssh-target", cfg.runner.mac_ssh_target]
    for glob in verifier.protect:
        argv += ["--protect", glob]
    try:
        os.unlink(raw_path)
    except FileNotFoundError:
        pass
    code, timed_out = run_group(argv, env=clean_env(), cwd=work, timeout=profile.total_wall)
    out.text = read_capture(os.path.join(work, "capture-tree.txt"))
    offload = None
    if timed_out:
        out.notes.append("total_wall exceeded; the helper was killed")
    else:
        try:
            fd = os.open(raw_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                raw = os.read(fd, RAW_RECEIPT_READ + 1)
            finally:
                os.close(fd)
            if len(raw) <= RAW_RECEIPT_READ:
                offload = tc.normalize_offload(tc.parse_offload_json(raw), code)
        except OSError:
            offload = None
        if offload is None:
            out.notes.append("local_offload gave no usable receipt")
    if offload is None:
        out.status, out.stop, out.recheck, out.guard = "unavailable", "internal_error", "skipped", False
        return
    if not out.text:
        out.text = offload["output_tail"]
    out.edits = offload["edits"]
    verified_run = offload["status"] == "VERIFIED" and offload["verified"]
    patch, patch_ok = b"", True
    try:
        tc.check_plain_tree(tree)
    except tc.TreeRefused as exc:
        out.notes.append(_tree_note(exc))
        patch_ok = False
    else:
        raw_diff, over = host_diff(cfg, work)
        if over:
            out.diff_bytes, out.diff_sha = tc.MAX_DIFF_BYTES, tc.digest_of(raw_diff)
            out.notes.append("patch refused: too large")
            patch_ok = False
        else:
            patch = tc.normalize_no_index_diff(raw_diff, "base", "tree")
            out.diff_bytes, out.diff_sha = len(patch), tc.digest_of(patch)
            if len(patch) > tc.MAX_PATCH_BYTES:
                out.notes.append("patch refused: too large")
                patch_ok = False
            else:
                patch_path = os.path.join(st.patches, req.task_id + ".patch")
                tc.write_atomic(patch_path, patch, 0o600)
    recheck = "skipped"
    covered = tc.classify(offload, "passed")[0] in ("verified", "failed")
    if verified_run and covered:
        recheck = "failed"
        if patch_ok:
            try:
                tc.validate_patch(patch, verifier.protect)
            except tc.PatchRefused as exc:
                out.notes.append(f"patch refused: {exc.code.replace('_', ' ')}")
            else:
                recheck = recheck_patch(cfg, st, config_path, req, work, repo, verifier, patch, out)
    if recheck is None:
        # F3: the recheck could not run at all (helper, Docker or timeout). That is the infrastructure skip of the
        # legal table, never a verdict on the patch: `unavailable`, an infrastructure stop, recheck `skipped`.
        out.status, out.stop, out.recheck, out.guard = "unavailable", "internal_error", "skipped", offload["mac_guard_ok"]
        return
    out.recheck = recheck
    out.status, _code, out.stop, guard = tc.classify(offload, recheck)
    out.guard = offload["mac_guard_ok"] if out.status == "unavailable" else guard


def recheck_could_not_run(code):
    """True when a verifier exit code says the recheck itself did not run, rather than that the patch failed it:
    the helper refused or crashed (2, 125), the host timeout (124), Docker's reserved codes for a run it could not
    start or a command it could not invoke (125, 126, 127), an interrupt (130, 143) or death by a signal."""
    return code is None or code < 0 or code in RECHECK_INFRA_CODES


def recheck_patch(cfg, st, config_path, req, work, repo, verifier, patch, out):
    """Q3: the patch, applied to a fresh archive of the configured ref, must make the verifier pass on its own.
    Returns "passed", "failed" (a verdict on the patch) or None (the recheck could not run: infrastructure)."""
    recheck_dir = os.path.join(work, "recheck")
    try:
        extract_archive(cfg, repo, repo.ref, recheck_dir)
    except tc.TreeRefused as exc:
        out.notes.append(f"copy refused: {exc.code}")
        return "failed"
    if patch:
        res = subprocess.run(git_argv(cfg, "apply", "--whitespace=nowarn", os.path.join(st.patches, req.task_id + ".patch")),
                             cwd=recheck_dir, env=git_env(ceiling=work), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, timeout=120)
        if res.returncode != 0:
            out.notes.append("patch does not apply to a fresh copy")
            return "failed"
    code, cap = run_verifier(cfg, config_path, req, work, "recheck", verifier)
    text = read_capture(cap)
    if text:
        out.text = text
    if code == 0:
        return "passed"
    if recheck_could_not_run(code):
        out.notes.append("the recheck could not run")
        return None
    return "failed"


def build(cfg, req, out, t0):
    lines = tc.excerpt_from_text(out.text) if out.text else []
    lines += [f"[runner] {n}" for n in out.notes]
    return tc.build_receipt(
        task_id=req.task_id, submitted_at=req.submitted_at, finished_at=tc.utc_string(time.time()), status=out.status,
        stop_reason=out.stop, patch_recheck=out.recheck, mac_guard_ok=out.guard, edits=out.edits,
        elapsed_ms=int((time.monotonic() - t0) * 1000), diff_bytes=out.diff_bytes, diff_sha256=out.diff_sha,
        output=lines, offload_sha256=out.offload_sha or cfg.runner.offload_sha256, verifier_id=req.verifier,
        workdir_label=req.label)


def publish(cfg, receipt):
    base = os.path.join(cfg.receipts, receipt["workdir_label"], receipt["verifier_id"])
    os.makedirs(base, mode=0o755, exist_ok=True)
    data = tc.receipt_bytes(receipt)
    tc.write_atomic(os.path.join(base, receipt["task_id"] + ".json"), data, 0o644)
    tc.write_atomic(os.path.join(base, "latest.json"), data, 0o644)


def reap_containers(cfg, task_id):
    res = run_quick([cfg.runner.docker_bin, "ps", "-aq", "--filter", f"name=eltr-{task_id}-"], docker_env())
    if res is None or res.returncode != 0:
        return
    ids = [w for w in res.stdout.decode("ascii", "replace").split() if re.match(r"\A[A-Za-z0-9]{1,128}\Z", w)]
    if ids:
        run_quick([cfg.runner.docker_bin, "rm", "-f"] + ids, docker_env())


def _rmtree(path):
    def fix(func, p, _exc):
        try:
            os.chmod(os.path.dirname(p), 0o700)
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=fix)


def prune(cfg, st):
    cutoff = time.time() - cfg.runner.retention_days * 86400
    # a staging name left by a submitter that died mid-write; a recent one may still be being written
    for name in os.listdir(st.sp("pending")):
        path = os.path.join(st.sp("pending"), name)
        try:
            if name.startswith(tc.STAGING_PREFIX) and stat.S_ISREG(os.lstat(path).st_mode) \
                    and os.lstat(path).st_mtime < time.time() - tc.STAGING_MAX_AGE_S:
                os.unlink(path)
        except OSError:
            pass
    for directory in (st.patches, st.raw):
        for name in os.listdir(directory):
            path = os.path.join(directory, name)
            try:
                if stat.S_ISREG(os.lstat(path).st_mode) and os.lstat(path).st_mtime < cutoff:
                    os.unlink(path)
            except OSError:
                pass


def process(cfg, st, config_path, req, name):
    work = os.path.join(st.work, req.task_id)
    if os.path.lexists(work):
        _rmtree(work)
    t0 = time.monotonic()
    out = Outcome()
    try:
        try:
            execute(cfg, st, config_path, req, work, out)
        except PrepFailed as exc:
            out.status, out.stop, out.recheck, out.guard = "unavailable", "prep_failed", "skipped", False
            out.notes.append(f"prep_failed: {exc}")
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:
            out.status, out.stop, out.recheck, out.guard = "unavailable", "internal_error", "skipped", False
            out.notes.append("internal error in the runner")
        receipt = build(cfg, req, out, t0)
        publish(cfg, receipt)
    finally:
        try:
            if os.path.lexists(work):
                _rmtree(work)
        finally:
            reap_containers(cfg, req.task_id)
    finish_request(st, name)
    return receipt["exit_code"]


# ------------------------------------------------------------------------------------------ entry points
def _term(_signum, _frame):
    raise KeyboardInterrupt


def run_one(config_path):
    config_path = os.path.abspath(config_path)
    try:
        cfg = tc.load_profiles(config_path).require_runner()
    except tc.ConfigError as exc:
        print(f"task_runner: {exc}", file=sys.stderr)
        return 2
    if os.path.islink(cfg.receipts) or not os.path.isdir(cfg.receipts):
        print("task_runner: the receipts directory does not exist; it is never created here", file=sys.stderr)
        return 2
    st = Layout(cfg)
    ensure_layout(st)
    fd = os.open(st.lock, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        try:
            for sig in (signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, _term)
        except ValueError:
            pass
        reconcile_running(st)
        taken = take_request(cfg, st)
        try:
            if taken is None:
                return 0
            return process(cfg, st, config_path, taken[0], taken[1])
        finally:
            try:
                prune(cfg, st)
            except OSError:
                pass
    finally:
        os.close(fd)


def main(argv=None):
    p = argparse.ArgumentParser(prog="task_runner.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    one = sub.add_parser("run-one", help="take the oldest valid request, run it, write one receipt")
    one.add_argument("--config", required=True)
    try:
        args = p.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code not in (0, None) else 0
    try:
        return run_one(args.config)
    except KeyboardInterrupt:
        return 143


if __name__ == "__main__":
    sys.exit(main())
