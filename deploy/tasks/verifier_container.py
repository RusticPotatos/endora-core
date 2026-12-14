#!/usr/bin/env python3
"""The only `--verifier` target of the host task runner (B5, N5). Slice 3a, EXPERIMENTAL.

`local_offload.py` runs `sh -c <verifier>` on the host; that string is this helper plus a profile id and a task
id, both checked against closed alphabets, never a request field and never a command. The helper runs the
profile's verifier command inside a hardened container: every flag of Core's own `confine.rs` argv builder
(`--pull never`, `--network none`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, `--pids-limit`,
`--memory` and `--memory-swap`, `--cpus`, `--user`, `/tmp` as `rw,noexec,nosuid` tmpfs, `--init`), the tree
mounted `:ro` at `/work`, an empty environment, the image pinned by digest, and an inner `timeout -s KILL`.

It gives every run its own container name `eltr-<task_id>-<seq>`, removes that container with `docker rm -f` on a
host timeout or a SIGTERM/SIGINT (a killed `docker run` client leaves the container running), caps the output it
hands back at 64 KiB (closing the 30M-character OOM of the audit), and keeps up to 16 KiB of the raw output tail
in a file outside the tree so a failed receipt has real lines to show.

Exit code: the container's own; 124 on a host timeout; 143 or 130 on SIGTERM or SIGINT; 127 if docker cannot
start; 125 if the helper itself fails unexpectedly; 2 for a refusal before any container is started.
"""
import argparse
import os
import re
import select
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import task_common as tc  # noqa: E402

WORKDIR = "/work"
TMPFS = "/tmp:rw,noexec,nosuid,size=64m"
ENV_NAMES = "TMPDIR HOME PYTHONDONTWRITEBYTECODE PATH"
OUTPUT_CAP = 64 * 1024
HEAD_KEEP = 32 * 1024
TAIL_KEEP = 32 * 1024
MARKER_RESERVE = 64
CAPTURE_CAP = 16 * 1024
HOST_GRACE_S = 5
HELPER_FAILED = 125
TARGETS = ("tree", "base", "recheck")
# ENDORA_TASK_SCOPE is the runner's random per-call token (no secret): it lets the runner find this client even
# after the helper that started it is gone, when it ends a timed-out task (F4).
CLIENT_ENV = ("PATH", "HOME", "LANG", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR", "ENDORA_TASK_SCOPE")
# Core's own inner script (domains/foundation-git/src/confine.rs): drop every variable that is not an allowed
# name, then run the command under `timeout`, so even a runner killed outright leaves a container that ends
# itself one second after the limit. Everything is positional, so nothing needs quoting.
INNER_SCRIPT = (
    'k=" $1 "; s=$2; shift 2; for v in $(env | sed -n \'s/^\\([A-Za-z_][A-Za-z0-9_]*\\)=.*/\\1/p\'); do '
    'case "$k" in *" $v "*) ;; *) unset "$v" 2>/dev/null;; esac; done; '
    'if command -v timeout >/dev/null 2>&1; then exec timeout -s KILL "$s" "$@"; fi; exec "$@"'
)
_MOUNT = re.compile(r"\A/[A-Za-z0-9._/+@=,~-]+\Z")


def build_docker_argv(*, verifier, task_id, seq, mount, uid, gid):
    """The `docker run` argv (without the docker binary). Pure: nothing is read from the environment."""
    if not tc.is_task_id(task_id) or not _MOUNT.match(mount) or not isinstance(seq, int) or seq < 1:
        raise ValueError("the task id, the mount or the sequence number is not acceptable")
    argv = [
        "run", "--rm", "--pull", "never", "--name", f"eltr-{task_id}-{seq}", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "512m",
        "--memory-swap", "512m", "--cpus", "1", "--user", f"{uid}:{gid}", "--tmpfs", TMPFS, "--init", "-w", WORKDIR,
        "-v", f"{mount}:{WORKDIR}:ro", "-e", "TMPDIR=/tmp", "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1",
        verifier.image, "sh", "-c", INNER_SCRIPT, "sh", ENV_NAMES, str(verifier.wall + 1),
    ]
    return argv + list(verifier.argv)


def next_seq(directory):
    """A monotonic number no other invocation of this task can have: an `O_EXCL` marker file per number."""
    os.makedirs(directory, mode=0o700, exist_ok=True)
    n = 1
    while True:
        try:
            os.close(os.open(os.path.join(directory, str(n)), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600))
            return n
        except FileExistsError:
            n += 1


class Capper:
    """Streams output while holding at most 64 KiB: the first 32 KiB, a marker, the last bytes. Also keeps the
    tail 16 KiB for the capture file."""

    def __init__(self):
        self.head, self.tail, self.total = bytearray(), bytearray(), 0

    def feed(self, chunk):
        self.total += len(chunk)
        room = HEAD_KEEP - len(self.head)
        if room > 0:
            self.head += chunk[:room]
            chunk = chunk[room:]
        if chunk:
            self.tail += chunk
            if len(self.tail) > TAIL_KEEP:
                del self.tail[: len(self.tail) - TAIL_KEEP]

    def output(self):
        if self.total <= OUTPUT_CAP:
            return bytes(self.head) + bytes(self.tail)
        keep = OUTPUT_CAP - HEAD_KEEP - MARKER_RESERVE
        cut = self.total - HEAD_KEEP - keep
        return bytes(self.head) + f"\n[... {cut} bytes cut ...]\n".encode() + bytes(self.tail[-keep:])

    def raw_tail(self):
        return (bytes(self.head) + bytes(self.tail))[-CAPTURE_CAP:]


def cap_output(data):
    c = Capper()
    c.feed(data)
    return c.output()


def _client_env():
    return {k: os.environ[k] for k in CLIENT_ENV if k in os.environ}


def remove_container(docker_bin, name):
    try:
        subprocess.run([docker_bin, "rm", "-f", name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, env=_client_env(), timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass


def _refuse(message):
    print(f"verifier_container: {message}", file=sys.stderr)
    return 2


def _inside(path, root):
    path, root = os.path.realpath(path), os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def main(argv=None):
    p = argparse.ArgumentParser(prog="verifier_container.py")
    p.add_argument("--config", required=True)
    p.add_argument("--profile", required=True, help="<label>/<verifier>")
    p.add_argument("--task-id", required=True)
    p.add_argument("--scratch", required=True, help="work/<task_id>, outside every mounted tree")
    p.add_argument("--target", required=True, choices=TARGETS)
    p.add_argument("--capture", help="where to keep up to 16 KiB of the raw output tail (outside the tree)")
    p.add_argument("--host-grace", type=int, default=HOST_GRACE_S)
    try:
        args = p.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code not in (0, None) else 0
    try:
        cfg = tc.load_profiles(args.config).require_runner()
    except tc.ConfigError as exc:
        return _refuse(str(exc))
    if args.profile.count("/") != 1:
        return _refuse("the profile must be <label>/<verifier>")
    label, vid = args.profile.split("/")
    if (label, vid) not in cfg.profiles:
        return _refuse("the profile is not in the allow-list")
    if not tc.is_task_id(args.task_id):
        return _refuse("the task id is not in the closed alphabet")
    if args.host_grace < 0 or args.host_grace > 600:
        return _refuse("the host grace is out of range")
    scratch = os.path.abspath(args.scratch)
    if os.path.basename(scratch) != args.task_id or not os.path.isdir(scratch):
        return _refuse("the scratch directory is not work/<task_id>")
    mount = os.path.join(scratch, args.target)
    if os.path.islink(mount) or not os.path.isdir(mount):
        return _refuse("the target is not a plain directory")
    if args.capture:
        if not os.path.isabs(args.capture) or _inside(os.path.dirname(args.capture) or "/", mount) or _inside(args.capture, mount):
            return _refuse("the capture file must be an absolute path outside every mounted tree")
    try:
        tc.check_plain_tree(mount)
    except tc.TreeRefused as exc:
        return _refuse(f"the tree is not a plain copy ({exc.code})")
    verifier = cfg.verifiers[vid]
    docker_bin = cfg.runner.docker_bin
    seq = next_seq(os.path.join(scratch, "seq"))
    name = f"eltr-{args.task_id}-{seq}"
    docker_argv = [docker_bin] + build_docker_argv(verifier=verifier, task_id=args.task_id, seq=seq, mount=mount,
                                                    uid=os.getuid(), gid=os.getgid())
    stop = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda s, _f: stop.append(s))
    capper, code, finished = Capper(), 0, False
    try:
        try:
            proc = subprocess.Popen(docker_argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    env=_client_env(), start_new_session=True)
        except OSError as exc:
            print(f"verifier_container: docker cannot start ({type(exc).__name__})", file=sys.stderr)
            return 127
        deadline = time.monotonic() + verifier.wall + args.host_grace
        fd, aborted = proc.stdout.fileno(), None
        while aborted is None:
            if stop:
                aborted = ("signal", stop[0])
                break
            left = deadline - time.monotonic()
            if left <= 0:
                aborted = ("timeout", None)
                break
            ready, _, _ = select.select([fd], [], [], min(0.2, left))
            if ready:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                capper.feed(chunk)
        if aborted:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            remove_container(docker_bin, name)
            finished = True
            if aborted[0] == "timeout":
                capper.feed(f"\n[verifier_container: host timeout after {verifier.wall + args.host_grace} s]\n".encode())
                code = 124
            else:
                capper.feed(b"\n[verifier_container: interrupted]\n")
                code = 128 + int(aborted[1])
            proc.wait()
        else:
            rc = proc.wait()
            code = rc if rc >= 0 else 128 - rc
            finished = True
    finally:
        if not finished:
            remove_container(docker_bin, name)
    sys.stdout.buffer.write(capper.output())
    sys.stdout.buffer.flush()
    if args.capture:
        try:
            tc.write_atomic(args.capture, capper.raw_tail(), 0o600)
        except OSError as exc:
            print(f"verifier_container: the capture file cannot be written ({type(exc).__name__})", file=sys.stderr)
    return code


def entry(argv=None):
    """`main`, with an unexpected exception turned into Docker's own "the run could not be started" code, so the
    runner reads a crashed helper as infrastructure and never as a verifier that failed with a plain 1."""
    try:
        return main(argv)
    except Exception as exc:  # noqa: BLE001  (any helper fault is an infrastructure fault)
        print(f"verifier_container: internal error ({type(exc).__name__})", file=sys.stderr)
        return HELPER_FAILED


if __name__ == "__main__":
    sys.exit(entry())
