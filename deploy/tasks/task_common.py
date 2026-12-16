"""Shared, stdlib-only pieces of the host task runner (Slice 3a, EXPERIMENTAL).

Nothing here starts a process or touches Docker: it is the strict parsers (profiles.conf, task-request-v1,
the local_offload receipt, unified diffs, trees), the scrubber that mirrors Core's gate, and the canonical
form of `task-receipt-v1`. The runner, the submitter, the status tool and the container helper all import it,
so a rule lives in exactly one place.

Locked rulings this file answers to (Neon review of Slice 3): B1 (the scrubber is a superset of
`shared/kernel/src/secrets.rs` and Core's `task.rs` gate), B3 (one legal-combination table), B6 (patch
validation, tightened classification), N3 (canonical JSON), Q4 (no diff excerpt, 19 keys), Q11 (a mid-run
outage is `unavailable`).
"""
import contextlib
import datetime
import fcntl
import fnmatch
import hashlib
import json
import os
import re
import shlex
import stat
import time
import unicodedata
from dataclasses import dataclass, field

# ------------------------------------------------------------------------------------------ constants
SCHEMA = "task-receipt-v1"
REQUEST_SCHEMA = "task-request-v1"
MODEL = "Qwen4-oQ3e"
KEYS = (
    "schema", "task_id", "submitted_at", "finished_at", "model", "exit_code", "status", "verifier_id",
    "workdir_label", "stop_reason", "patch_recheck", "mac_guard_ok", "edits", "elapsed_ms", "diff_bytes",
    "diff_sha256", "verifier_output_excerpt", "offload_sha256", "receipt_sha256",
)
STATUSES = ("verified", "failed", "unavailable", "guard_stop")
EXIT_FOR = {"verified": 0, "failed": 1, "unavailable": 2, "guard_stop": 2}
LOOP_STOPS = ("finish", "max_turns", "wall_cap", "stuck_loop", "no_tool_call", "truncated_loop")
INFRA_STOPS = ("api_error", "internal_error", "prep_failed")
STOPS = LOOP_STOPS + INFRA_STOPS + ("guard_stop",)
RECHECKS = ("passed", "failed", "skipped")
EMPTY_SHA = "sha256:" + hashlib.sha256(b"").hexdigest()
MAX_FILE_BYTES = 64 * 1024
MAX_EXCERPT_LINES = 40
MAX_LINE_CHARS = 160
MAX_ELAPSED_MS = 3_600_000
MAX_DIFF_BYTES = 16 * 1024 * 1024
MAX_EDITS = 1000
YEAR_RANGE = (2000, 2999)
MAX_PATCH_BYTES = 256 * 1024
MAX_REQUEST_BYTES = 8 * 1024
MAX_PROMPT_CHARS = 4000
MAX_PENDING = 8
MAX_PROFILES = 16
MAX_CONFIG_BYTES = 64 * 1024
COPY_MAX_FILES = 5000
COPY_MAX_BYTES = 50 * 1024 * 1024
HIJACK_GLOBS = ("conftest.py", "sitecustomize.py", "usercustomize.py", "*.pth")
VIA_WORDS = ("cli", "gate")
SPOOL_DIRS = ("pending", "running", "done", "rejected")
SPOOL_LOCK_NAME = "spool.lock"
SPOOL_LOCK_WAIT_S = 30
STAGING_PREFIX = ".tmp-"
STAGING_MAX_AGE_S = 3600

# a request in the spool: never a dotfile, so a staging name can never be taken for one
REQUEST_NAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.json\Z")
_ID = re.compile(r"\At-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}\Z")
_LOOSE_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_LABEL = re.compile(r"\A[a-z0-9][a-z0-9-]{0,31}\Z")
_TS = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


class ConfigError(Exception):
    """profiles.conf is not acceptable."""


class RequestError(Exception):
    """A task request is not acceptable. The text never echoes the prompt."""


class ReceiptError(Exception):
    """A receipt (or a receipt about to be written) breaks the closed shape."""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class PatchRefused(Exception):
    """A unified diff the runner will not apply. `code` is a closed word."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class TreeRefused(Exception):
    """A directory tree that is not a plain, bounded copy. `code` is a closed word."""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def digest_of(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------------------------ time
def epoch(ts):
    """Seconds since the epoch of `YYYY-MM-DDTHH:MM:SSZ`, a real calendar time in the years 2000 to 2999.
    Raises ValueError (never echoing the text) for anything else."""
    if type(ts) is not str or not _TS.match(ts):
        raise ValueError("not a YYYY-MM-DDTHH:MM:SSZ time")
    try:
        when = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        raise ValueError("not a real calendar time") from None
    if not YEAR_RANGE[0] <= when.year <= YEAR_RANGE[1]:
        raise ValueError("year outside the supported range")
    return int(when.timestamp())


def utc_string(seconds):
    return datetime.datetime.fromtimestamp(int(seconds), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------ profiles.conf
_PATH_CHARS = re.compile(r"\A/[A-Za-z0-9._/+@=,~-]{0,510}\Z")
_REF = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._/-]{0,63}\Z")
_IMAGE = re.compile(r"\A[a-z0-9][a-z0-9._/:-]{0,190}@sha256:[0-9a-f]{64}\Z")
_SSH_TARGET = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._@-]{0,127}\Z")
_GLOB = re.compile(r"\A[A-Za-z0-9._*?\[\]/-]{1,64}\Z")


@dataclass
class Runner:
    mac_ssh_target: str = ""
    offload_path: str = ""
    offload_sha256: str = ""
    docker_bin: str = "/usr/bin/docker"
    git_bin: str = "/usr/bin/git"
    retention_days: int = 14
    min_free_mb: int = 512


@dataclass
class Repo:
    label: str
    path: str
    ref: str


@dataclass
class Verifier:
    id: str
    image: str
    wall: int
    argv: list
    cmd: str
    protect: list = field(default_factory=list)


@dataclass
class Profile:
    label: str
    verifier: str
    turns: int = 12
    loop_wall: int = 180
    total_wall: int = 420
    require_red_baseline: bool = False


@dataclass
class Config:
    state: str = ""
    receipts: str = ""
    runner: Runner = None
    has_runner: bool = False
    repos: dict = field(default_factory=dict)
    verifiers: dict = field(default_factory=dict)
    profiles: dict = field(default_factory=dict)

    def require_runner(self):
        """The runner and the status tool need more than the submitter does."""
        if not self.state or not self.receipts or not self.has_runner:
            raise ConfigError("the runner needs a state line, a receipts line and a runner line")
        for name in ("mac_ssh_target", "offload_path", "offload_sha256"):
            if not getattr(self.runner, name):
                raise ConfigError(f"the runner line has no {name}")
        return self

    def require_state(self):
        if not self.state:
            raise ConfigError("there is no state line")
        return self


def _bad(line_no, why):
    return ConfigError(f"profiles.conf line {line_no}: {why}")


def _abs_path(value, line_no, what):
    if not _PATH_CHARS.match(value) or any(p in ("", ".", "..") for p in value[1:].split("/")) or value.endswith("/"):
        raise _bad(line_no, f"{what} must be a plain absolute path with no .. and no spaces")
    return value


def _int_in(value, lo, hi, line_no, what):
    if not re.fullmatch(r"[0-9]{1,7}", value) or not lo <= int(value) <= hi:
        raise _bad(line_no, f"{what} must be an integer from {lo} to {hi}")
    return int(value)


def _pairs(tokens, allowed, line_no, repeatable=()):
    got = {}
    for tok in tokens:
        if "=" not in tok:
            raise _bad(line_no, "expected key=value")
        key, value = tok.split("=", 1)
        if key not in allowed:
            raise _bad(line_no, "a key that is not allowed on this line")
        if key in got and key not in repeatable:
            raise _bad(line_no, "a key appears twice")
        got.setdefault(key, []).append(value)
    return got


def parse_profiles(text):
    """The strict reader of the owner's allow-list. Closed syntax: one directive per line, `key=value`
    tokens, `cmd=` last on a verifier line (it takes the rest of the line), no unknown key, no unpinned
    image, no relative path."""
    if "\0" in text or len(text.encode("utf-8", "replace")) > MAX_CONFIG_BYTES:
        raise ConfigError("profiles.conf has a NUL byte or is too large")
    cfg = Config(runner=Runner())
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not all(c == "\t" or 0x20 <= ord(c) <= 0x7E for c in line):
            raise _bad(line_no, "only printable ASCII is allowed")
        head, _, _ = line.partition(" ")
        if head == "verifier":
            m = re.search(r"(?:^|\s)cmd=(.*)$", line)
            if not m:
                raise _bad(line_no, "a verifier needs cmd=")
            cmd, tokens = m.group(1).strip(), line[: m.start()].split()
        else:
            cmd, tokens = None, line.split()
        directive, args = tokens[0], tokens[1:]
        if directive in ("state", "receipts"):
            if len(args) != 1 or getattr(cfg, directive):
                raise _bad(line_no, f"{directive} takes one absolute path, once")
            setattr(cfg, directive, _abs_path(args[0], line_no, directive))
        elif directive == "runner":
            if cfg.has_runner:
                raise _bad(line_no, "there is only one runner line")
            cfg.has_runner = True
            kv = _pairs(args, ("mac_ssh_target", "offload_path", "offload_sha256", "docker_bin", "git_bin",
                               "retention_days", "min_free_mb"), line_no)
            r = cfg.runner
            if "mac_ssh_target" in kv:
                if not _SSH_TARGET.match(kv["mac_ssh_target"][0]):
                    raise _bad(line_no, "mac_ssh_target is not a plain host or user@host")
                r.mac_ssh_target = kv["mac_ssh_target"][0]
            for key in ("offload_path", "docker_bin", "git_bin"):
                if key in kv:
                    setattr(r, key, _abs_path(kv[key][0], line_no, key))
            if "offload_sha256" in kv:
                if not _DIGEST.match(kv["offload_sha256"][0]):
                    raise _bad(line_no, "offload_sha256 must be sha256: and 64 lowercase hex digits")
                r.offload_sha256 = kv["offload_sha256"][0]
            if "retention_days" in kv:
                r.retention_days = _int_in(kv["retention_days"][0], 1, 365, line_no, "retention_days")
            if "min_free_mb" in kv:
                r.min_free_mb = _int_in(kv["min_free_mb"][0], 0, 1_000_000, line_no, "min_free_mb")
        elif directive == "repo":
            if len(args) != 3:
                raise _bad(line_no, "repo takes LABEL PATH REF")
            label, path, ref = args
            if not _LABEL.match(label) or label in cfg.repos:
                raise _bad(line_no, "a repo label must be a new lowercase label")
            if not _REF.match(ref) or ".." in ref or ref.endswith(("/", ".lock")) or "//" in ref or "@{" in ref:
                raise _bad(line_no, "the ref is not a plain branch, tag or commit name")
            cfg.repos[label] = Repo(label, _abs_path(path, line_no, "the repo path"), ref)
        elif directive == "verifier":
            if len(args) < 1:
                raise _bad(line_no, "verifier takes an id")
            vid, rest = args[0], args[1:]
            if not _LABEL.match(vid) or vid in cfg.verifiers:
                raise _bad(line_no, "a verifier id must be a new lowercase label")
            kv = _pairs(rest, ("image", "wall", "protect"), line_no, repeatable=("protect",))
            if "image" not in kv or not _IMAGE.match(kv["image"][0]):
                raise _bad(line_no, "the image must be pinned: name@sha256:<64 lowercase hex>")
            wall = _int_in(kv["wall"][0], 1, 3600, line_no, "wall") if "wall" in kv else 60
            protect = kv.get("protect", [])
            for glob in protect:
                if not _GLOB.match(glob) or glob.startswith("/") or ".." in glob.split("/"):
                    raise _bad(line_no, "a protect glob must be a relative pattern")
            try:
                argv = shlex.split(cmd)
            except ValueError:
                raise _bad(line_no, "the command has an unbalanced quote") from None
            if not argv or len(argv) > 32 or any(len(a) > 256 for a in argv):
                raise _bad(line_no, "the command must be 1 to 32 words")
            cfg.verifiers[vid] = Verifier(vid, kv["image"][0], wall, argv, cmd, list(protect))
        elif directive == "profile":
            if len(args) < 2:
                raise _bad(line_no, "profile takes LABEL VERIFIER")
            label, vid, rest = args[0], args[1], args[2:]
            kv = _pairs(rest, ("turns", "loop_wall", "total_wall", "require_red_baseline"), line_no)
            if (label, vid) in cfg.profiles:
                raise _bad(line_no, "a profile appears twice")
            p = Profile(label, vid)
            if "turns" in kv:
                p.turns = _int_in(kv["turns"][0], 1, 100, line_no, "turns")
            if "loop_wall" in kv:
                p.loop_wall = _int_in(kv["loop_wall"][0], 1, 3600, line_no, "loop_wall")
            if "total_wall" in kv:
                p.total_wall = _int_in(kv["total_wall"][0], 2, 7200, line_no, "total_wall")
            if p.total_wall <= p.loop_wall:
                raise _bad(line_no, "total_wall must be larger than loop_wall")
            if "require_red_baseline" in kv:
                word = kv["require_red_baseline"][0]
                if word not in ("true", "false"):
                    raise _bad(line_no, "require_red_baseline is true or false")
                p.require_red_baseline = word == "true"
            cfg.profiles[(label, vid)] = p
        else:
            raise _bad(line_no, "an unknown directive")
    for (label, vid) in cfg.profiles:
        if label not in cfg.repos or vid not in cfg.verifiers:
            raise ConfigError("a profile names a repo or a verifier that is not defined")
    if len(cfg.profiles) > MAX_PROFILES:
        raise ConfigError(f"at most {MAX_PROFILES} profiles")
    return cfg


def load_profiles(path):
    """Read profiles.conf: a plain file (no link), owned by the runner user or root, not writable by group or
    other, so no submitter, model or verifier can change what the runner will run."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise ConfigError("profiles.conf cannot be opened (missing, or a link)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError("profiles.conf is not a plain file")
        if st.st_mode & 0o022:
            raise ConfigError("profiles.conf must not be writable by group or other")
        if st.st_uid not in (0, os.getuid()):
            raise ConfigError("profiles.conf must be owned by the runner user or root")
        if st.st_size > MAX_CONFIG_BYTES:
            raise ConfigError("profiles.conf is too large")
        data = os.read(fd, MAX_CONFIG_BYTES + 1)
    finally:
        os.close(fd)
    try:
        return parse_profiles(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise ConfigError("profiles.conf is not UTF-8") from None


# ------------------------------------------------------------------------------------------ task requests
@dataclass
class Request:
    task_id: str
    label: str
    verifier: str
    prompt: str
    submitted_at: str
    via: str


def is_task_id(value, core_form=False):
    """`t-YYYYMMDDTHHMMSSZ-<6 hex>` (the form Core reads in a receipt) or, unless `core_form`, the closed
    `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` for bookkeeping."""
    if type(value) is not str:
        return False
    return bool((_ID if core_form else _LOOSE_ID).match(value) or (not core_form and _ID.match(value)))


@contextlib.contextmanager
def spool_lock(spool_dir, wait=None):
    """The short producer/consumer lock of the spool (F2): one exclusive `flock` on `spool.lock`, held only for a
    duplicate check, the count of waiting requests and one rename or link, never across model execution. A holder
    that dies releases it. Gives up with `TimeoutError` (an `OSError`) rather than wait forever."""
    wait = SPOOL_LOCK_WAIT_S if wait is None else wait
    fd = os.open(os.path.join(spool_dir, SPOOL_LOCK_NAME), os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("the spool lock is busy") from None
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)


def task_in_spool(spool_dir, task_id):
    """The spool directory that already holds `task_id` (also under a collision suffix), or None. Call it with
    the spool lock held so a state move cannot slip between two listings."""
    for sub in SPOOL_DIRS:
        for name in os.listdir(os.path.join(spool_dir, sub)):
            if name == task_id + ".json" or (name.startswith(task_id + ".") and name.endswith(".json")):
                return sub
    return None


def pending_count(spool_dir):
    return sum(1 for n in os.listdir(os.path.join(spool_dir, "pending")) if REQUEST_NAME.match(n))


def _no_dupes(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise RequestError("a key appears twice")
        seen[key] = value
    return seen


def _no_float(_text):
    raise RequestError("a number must be an integer")


def _no_constant(_name):
    raise RequestError("NaN and Infinity are not allowed")


def parse_request_bytes(raw):
    if len(raw) > MAX_REQUEST_BYTES:
        raise RequestError("the request is larger than 8 KiB")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes, parse_float=_no_float, parse_constant=_no_constant)
    except RequestError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise RequestError("the request is not valid JSON") from None
    if type(obj) is not dict:
        raise RequestError("the request is not a JSON object")
    return obj


def _prompt_ok(prompt):
    if type(prompt) is not str or not prompt.strip() or len(prompt) > MAX_PROMPT_CHARS:
        return False
    try:
        prompt.encode("utf-8")
    except UnicodeEncodeError:
        return False
    for ch in prompt:
        if ch in "\n\t":
            continue
        if unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in ("Zl", "Zp"):
            return False
    return True


def validate_request(obj, config):
    """The closed `task-request-v1`. No field is ever a command, a path, an image or a limit."""
    if type(obj) is not dict:
        raise RequestError("the request is not a JSON object")
    common = {"schema", "task_id", "prompt", "submitted_at", "via"}
    keys = set(obj)
    if keys == common | {"profile"}:
        prof = obj["profile"]
        if type(prof) is not str or prof.count("/") != 1:
            raise RequestError("profile must be <label>/<verifier>")
        label, verifier = prof.split("/")
    elif keys == common | {"workdir_label", "verifier_id"}:
        label, verifier = obj["workdir_label"], obj["verifier_id"]
    else:
        raise RequestError("the request has a missing key, an unknown key, or both profile forms")
    if obj["schema"] != REQUEST_SCHEMA:
        raise RequestError("the schema is not task-request-v1")
    if type(label) is not str or type(verifier) is not str or (label, verifier) not in config.profiles:
        raise RequestError("the profile is not in the allow-list")
    if not is_task_id(obj["task_id"]):
        raise RequestError("the task id is not in the closed alphabet")
    if not _prompt_ok(obj["prompt"]):
        raise RequestError("the prompt is empty, over 4,000 characters, or holds a control character")
    try:
        epoch(obj["submitted_at"])
    except ValueError:
        raise RequestError("submitted_at is not a real UTC time") from None
    if obj["via"] not in VIA_WORDS:
        raise RequestError("via is not a known word")
    return Request(obj["task_id"], label, verifier, obj["prompt"], obj["submitted_at"], obj["via"])


# ------------------------------------------------------------------------------------------ the kernel's secret scan (port)
# A faithful Python port of `shared/kernel/src/secrets.rs` and the personal shapes of Core's
# `domains/foundation-observe/src/task.rs` (`scrub_gate`). The runner scrubs with these, then checks its own
# result with the same gate Core applies, so a line Core would refuse can never be written.
_WORD_END = frozenset("\"'<>(){}[],;\\=?&:")
_PIECE_END = "/@#|"
_LONG_NAMES = ("password", "passwd", "secret", "token", "apikey", "credential", "credentials")
_SHORT_NAMES = ("pass", "pwd", "key", "auth", "authorization", "cookie")
_EXAMPLE_IPS = ("127.0.0.1", "0.0.0.0", "192.168." + "1.10")
_SPLIT_FOR_SCAN = re.compile(r"[\s\"'<>(){}\[\],;\\=?&:/#@|]")


def _ends_a_word(c):
    return c.isspace() or c in _WORD_END


def _is_ascii_alnum(c):
    return ("0" <= c <= "9") or ("a" <= c <= "z") or ("A" <= c <= "Z")


def _is_name_char(c):
    return _is_ascii_alnum(c) or c == "_"


def classify_secret_token(t):
    n = len(t.encode("utf-8"))

    def tail_ok(prefix, minimum):
        return n >= minimum and t.startswith(prefix) and all(_is_ascii_alnum(c) or c in "_-" for c in t[len(prefix):])

    if n == 20 and t.startswith("AKIA") and all(("A" <= c <= "Z") or ("0" <= c <= "9") for c in t[4:]):
        return "an AWS access key"
    if tail_ok("sk-ant-", 24) or tail_ok("sk-", 20):
        return "an API key"
    if tail_ok("github_pat_", 22) or tail_ok("ghp_", 20) or tail_ok("gho_", 20) or tail_ok("ghs_", 20):
        return "a GitHub token"
    if t.startswith(("xoxb-", "xoxp-", "xoxa-")) and n >= 24:
        return "a Slack token"
    if t.startswith(("sk_live_", "rk_live_")) and n >= 20:
        return "a Stripe key"
    if n == 39 and t.startswith("AIza"):
        return "a Google API key"
    if t.startswith("eyJ"):
        parts = t.split(".")
        if len(parts) == 3 and all(len(p) >= 8 and all(_is_ascii_alnum(c) or c in "-_=" for c in p) for p in parts):
            return "a token (JWT)"
    return None


def scan_outbound_secret(text):
    if "PRIVATE KEY-----" in text:
        return "a private key"
    for token in _SPLIT_FOR_SCAN.split(text):
        found = classify_secret_token(token)
        if found:
            return found
    return None


def _names_a_secret(name):
    return any(name.endswith(w) for w in _LONG_NAMES) or any(
        name == w or any(name.endswith(sep + w) for sep in "_-.") for w in _SHORT_NAMES)


def _hide_link_credentials(line):
    if "://" not in line or "@" not in line:
        return line
    out, rest = [], line
    while True:
        at = rest.find("://")
        if at < 0:
            break
        out.append(rest[: at + 3])
        after = rest[at + 3:]
        end = len(after)
        for i, c in enumerate(after):
            if c.isspace() or c in "/?#\"'<>":
                end = i
                break
        authority = after[:end]
        user_ends = authority.rfind("@")
        if user_ends >= 0:
            out.append("[redacted]")
            out.append(authority[user_ends:])
        else:
            out.append(authority)
        rest = after[end:]
    out.append(rest)
    return "".join(out)


def _runs_of(line):
    runs, start, word = [], 0, None
    for i, c in enumerate(line):
        is_word = not _ends_a_word(c)
        if word != is_word:
            if word is not None:
                runs.append((word, line[start:i]))
            start, word = i, is_word
    if word is not None:
        runs.append((word, line[start:]))
    return runs


def _scrub_pieces(word):
    out, piece = [], []

    def flush():
        p = "".join(piece)
        key = p.rstrip(".!`")
        if classify_secret_token(key):
            out.append("[redacted]")
            out.append(p[len(key):])
        else:
            out.append(p)
        piece.clear()

    for c in word:
        if c in _PIECE_END:
            flush()
            out.append(c)
            continue
        piece.append(c)
    flush()
    return "".join(out)


def _scrub_line_rs(line):
    runs = _runs_of(line)
    out, hide, skip = [], None, False  # hide: None, 1 (the next word), or a quote character
    for i, (is_word, run) in enumerate(runs):
        if skip:
            skip = False
            continue
        if isinstance(hide, str):
            if not is_word and hide in run:
                out.append(run[run.find(hide):])
                hide = None
            continue
        if not is_word:
            out.append(run)
            continue
        lower = run.lower()
        if lower in ("bearer", "basic") or (lower == "token" and hide is not None):
            out.append(run)
            hide = 1
            continue
        if hide is not None:
            out.append("[redacted]")
            hide = None
            continue
        given = runs[i + 1][1] if i + 1 < len(runs) else ""
        gives = (("=" in given) or (":" in given)) and all(c in "=: \"'" for c in given) \
            and '""' not in given and "''" not in given
        if not gives or not _names_a_secret(lower):
            out.append(_scrub_pieces(run))
            continue
        out.append(run)
        if given[-1:] in ('"', "'"):
            out.append(given)
            out.append("[redacted]")
            hide, skip = given[-1], True
        else:
            hide = 1
    return "".join(out)


def scrub_secrets(text):
    """`endora_kernel::secrets::scrub_secrets`: a value given to a secret's name, `Bearer`/`Basic` words, link
    credentials, credential shapes, and a private key's whole block (a block cut short hides the rest)."""
    out, in_a_key = [], False
    parts = text.split("\n")
    lines = [p + "\n" for p in parts[:-1]] + ([parts[-1]] if parts[-1] else [])
    for line in lines:
        begins = "-----BEGIN" in line and "PRIVATE KEY" in line
        ends = "-----END" in line and "PRIVATE KEY" in line
        if not in_a_key and not begins:
            out.append(_scrub_line_rs(_hide_link_credentials(line)))
            continue
        if not in_a_key:
            out.append("[redacted: a private key]\n")
        in_a_key = not ends
    return "".join(out)


def secret_in(text):
    return scan_outbound_secret(text) or ("a secret" if scrub_secrets(text) != text else None)


def _has_home_path(line):
    for marker in ("/home/", "/Users/"):
        start = 0
        while True:
            at = line.find(marker, start)
            if at < 0:
                break
            nxt = line[at + len(marker): at + len(marker) + 1]
            if nxt and (_is_ascii_alnum(nxt) or nxt in "_.-"):
                return True
            start = at + 1
    return False


def _has_personal_email(line):
    for at, ch in enumerate(line):
        if ch != "@":
            continue
        local = 0
        for c in reversed(line[:at]):
            if _is_name_char(c) or c in ".+-":
                local += 1
            else:
                break
        domain = []
        for c in line[at + 1:]:
            if _is_name_char(c) or c in ".-":
                domain.append(c)
            else:
                break
        domain = "".join(domain).rstrip(".")
        first, dot, rest = domain.partition(".")
        shaped = bool(dot) and bool(first) and all(_is_name_char(c) or c == "-" for c in first) and bool(rest)
        if local > 0 and shaped and domain not in ("example.com", "example.org"):
            return True
    return False


def _has_other_ip(line):
    n, i = len(line), 0
    digit = lambda c: "0" <= c <= "9"  # noqa: E731
    while i < n:
        if not (digit(line[i]) and (i == 0 or not _is_name_char(line[i - 1]))):
            i += 1
            continue
        j, groups = i, 0
        while True:
            frm = j
            while j < n and digit(line[j]) and j - frm < 3:
                j += 1
            if j == frm:
                break
            groups += 1
            if groups == 4 or j >= n or line[j] != ".":
                break
            j += 1
        if groups == 4 and (j >= n or not _is_name_char(line[j])) and line[i:j] not in _EXAMPLE_IPS:
            return True
        while i < n and (digit(line[i]) or line[i] == "."):
            i += 1
        i = max(i, j)
    return False


def _has_slack_r(line):
    start = 0
    while True:
        at = line.find("xoxr-", start)
        if at < 0:
            return False
        tail = line[at + 5:]
        count = 0
        for c in tail:
            if _is_ascii_alnum(c) or c == "-":
                count += 1
            else:
                break
        if count >= 10:
            return True
        start = at + 1


def core_gate(line):
    """Core's `scrub_gate`: why `line` would refuse a receipt as unscrubbed, or None when it is clean."""
    if secret_in(line):
        return "a secret"
    if _has_slack_r(line):
        return "a token"
    if _has_home_path(line):
        return "a home-directory path"
    if _has_personal_email(line):
        return "an email address"
    if _has_other_ip(line):
        return "an IP address"
    return None


# ------------------------------------------------------------------------------------------ the runner's scrubber
_REGEX_SHAPES = (
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\b(?:bearer|basic)\s+\S+", re.I),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_=-]{8,}\.[A-Za-z0-9_=-]{8,}\.[A-Za-z0-9_=-]{4,}"),
    re.compile(r"/(?:home|Users)/[A-Za-z0-9_.-]+"),
    re.compile(r"[A-Za-z]:\\Users\\[^\\\s]+", re.I),
)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_IPV4 = re.compile(r"(?<![A-Za-z0-9_])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![A-Za-z0-9_])")


def _is_key_line(line):
    return ("PRIVATE KEY" in line and ("-----BEGIN" in line or "-----END" in line)) or "PRIVATE KEY-----" in line


def _regex_scrub(line):
    for rx in _REGEX_SHAPES:
        line = rx.sub("[redacted]", line)
    line = _EMAIL.sub(lambda m: m.group(0) if m.group(0).lower().endswith(("@example.com", "@example.org")) else "[redacted]", line)
    return _IPV4.sub(lambda m: m.group(0) if m.group(0) in _EXAMPLE_IPS else "[redacted]", line)


def _kernel_scrub(line):
    return scrub_secrets(line)


def _finish(line):
    line = "".join(c if 0x20 <= ord(c) <= 0x7E else "?" for c in line)[:MAX_LINE_CHARS]
    if core_gate(line) or core_gate("out| " + line):
        return "[redacted]"
    return line


def scrub_line(line):
    """One output line, made safe for a receipt: credential shapes, `Bearer`/`Basic` words, key-value forms,
    private keys, home paths, non-example e-mail and IPv4 hidden; every character outside printable ASCII
    becomes `?`; cut at 160. The result is then run through Core's own gate: a line Core would still refuse
    is replaced whole, so a runner bug can never write a receipt Core refuses."""
    if _is_key_line(line):
        return "[redacted]"
    return _finish(_kernel_scrub(_regex_scrub(line)))


def scrub_lines(lines):
    """`scrub_line` over a list, with the private-key state a block needs: every line from a `BEGIN ... PRIVATE
    KEY` line to its `END` (or to the end, when it is cut short) is hidden."""
    out, in_a_key = [], False
    for line in lines:
        begins = "-----BEGIN" in line and "PRIVATE KEY" in line
        ends = "-----END" in line and "PRIVATE KEY" in line
        if in_a_key or begins:
            out.append("[redacted]")
            in_a_key = not ends
            continue
        out.append(scrub_line(line))
    return out


def excerpt_from_text(text):
    """The last 40 lines (of at most 160 characters) of a verifier's output, scrubbed: the tail is where a
    failure is."""
    lines = re.split(r"\r\n|\r|\n", text)
    scrubbed = scrub_lines(lines)
    while scrubbed and scrubbed[-1] == "":
        scrubbed.pop()
    return scrubbed[-MAX_EXCERPT_LINES:]


# ------------------------------------------------------------------------------------------ receipt: canonical form, table, checks
def canonical_sha(obj):
    """`sha256:` of the canonical JSON of every key but `receipt_sha256`: sorted keys, compact, ASCII."""
    body = {k: v for k, v in obj.items() if k != "receipt_sha256"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(text.encode("ascii")).hexdigest()


def seal(obj):
    out = dict(obj)
    out["receipt_sha256"] = canonical_sha(out)
    return out


def legal_combo(status, stop, recheck, guard_ok):
    """The one legal-combination table (B3): 240 combinations, 27 legal. Mirrors Core's `legal`."""
    if status not in STATUSES or stop not in STOPS or recheck not in RECHECKS:
        return False
    if (status == "guard_stop") != (stop == "guard_stop"):
        return False
    if status == "verified":
        return bool(guard_ok) and recheck == "passed" and stop in LOOP_STOPS + ("api_error",)
    if status == "failed":
        loop_failure = stop in LOOP_STOPS and recheck in ("failed", "skipped")
        recheck_failure = stop == "api_error" and recheck == "failed"
        return bool(guard_ok) and (loop_failure or recheck_failure)
    if status == "unavailable":
        return stop in INFRA_STOPS and recheck == "skipped"
    return (not guard_ok) and recheck == "skipped"


def _int(obj, key, lo, hi):
    v = obj[key]
    if type(v) is not int or not lo <= v <= hi:
        raise ReceiptError("value", f"{key} must be an integer {lo} to {hi}")
    return v


def _word(obj, key, words):
    v = obj[key]
    if type(v) is not str or v not in words:
        raise ReceiptError("value", f"{key} is not one of the closed words")
    return v


def _pattern(obj, key, rx):
    v = obj[key]
    if type(v) is not str or not rx.match(v):
        raise ReceiptError("value", f"{key} has the wrong shape")
    return v


def _time(obj, key):
    try:
        return epoch(obj[key])
    except ValueError:
        raise ReceiptError("value", f"{key} is not a valid UTC timestamp") from None


def check_receipt(obj):
    """What Core's `parse_receipt` enforces, run on the runner's own receipt before it is written (and by
    `task_status --verify`): closed keys, closed words, shapes, bounds, scrub gate, legal table, hash."""
    if type(obj) is not dict:
        raise ReceiptError("not_object")
    if set(obj) - set(KEYS):
        raise ReceiptError("unknown_key", "a key that is not a receipt key")
    missing = set(KEYS) - set(obj)
    if missing:
        raise ReceiptError("missing_key", sorted(missing)[0])
    if obj["schema"] != SCHEMA:
        raise ReceiptError("schema", "not task-receipt-v1")
    _pattern(obj, "task_id", _ID)
    sub, fin = _time(obj, "submitted_at"), _time(obj, "finished_at")
    if obj["model"] != MODEL:
        raise ReceiptError("value", "model is not the closed word")
    status = _word(obj, "status", STATUSES)
    _int(obj, "exit_code", 0, 2)
    _pattern(obj, "verifier_id", _LABEL)
    _pattern(obj, "workdir_label", _LABEL)
    stop = _word(obj, "stop_reason", STOPS)
    recheck = _word(obj, "patch_recheck", RECHECKS)
    if type(obj["mac_guard_ok"]) is not bool:
        raise ReceiptError("value", "mac_guard_ok must be a boolean")
    _int(obj, "edits", 0, MAX_EDITS)
    elapsed = _int(obj, "elapsed_ms", 0, MAX_ELAPSED_MS)
    diff_bytes = _int(obj, "diff_bytes", 0, MAX_DIFF_BYTES)
    for key in ("diff_sha256", "offload_sha256", "receipt_sha256"):
        _pattern(obj, key, _DIGEST)
    lines = obj["verifier_output_excerpt"]
    if type(lines) is not list or len(lines) > MAX_EXCERPT_LINES:
        raise ReceiptError("value", "verifier_output_excerpt must be a list of at most 40 lines")
    for line in lines:
        if type(line) is not str or len(line) > MAX_LINE_CHARS or not all(0x20 <= ord(c) <= 0x7E for c in line):
            raise ReceiptError("value", "an excerpt line is not printable ASCII of at most 160 characters")
        if core_gate(line):
            raise ReceiptError("unscrubbed", "an excerpt line still holds a secret-shaped or personal-shaped value")
    if obj["exit_code"] != EXIT_FOR[status]:
        raise ReceiptError("inconsistent", "exit_code does not match status")
    if not legal_combo(status, stop, recheck, obj["mac_guard_ok"]):
        raise ReceiptError("inconsistent", "status, stop reason, patch recheck and guard are not a legal combination")
    if (diff_bytes == 0) != (obj["diff_sha256"] == EMPTY_SHA):
        raise ReceiptError("inconsistent", "an empty diff and the empty digest go together")
    if fin < sub:
        raise ReceiptError("inconsistent", "finished before it was submitted")
    if elapsed > (fin - sub) * 1000 + 1000:
        raise ReceiptError("inconsistent", "ran longer than the time between submission and finish")
    if canonical_sha(obj) != obj["receipt_sha256"]:
        raise ReceiptError("hash_mismatch")
    return obj


def build_receipt(*, task_id, submitted_at, finished_at, status, stop_reason, patch_recheck, mac_guard_ok, edits,
                  elapsed_ms, diff_bytes, diff_sha256, output, offload_sha256, verifier_id, workdir_label):
    """The exact 19-key `task-receipt-v1`: closed words, hashes, counts and scrubbed excerpt lines only. No
    `finish_summary`, no `detail`, no diff text (Q4). Clamps what the legal table bounds (finish never before
    submit, elapsed within the span, edits and diff size in range) and refuses an illegal combination."""
    sub = epoch(submitted_at)
    fin = max(epoch(finished_at), sub)
    elapsed = max(0, min(int(elapsed_ms), MAX_ELAPSED_MS, (fin - sub) * 1000 + 1000))
    lines = scrub_lines(list(output))[-MAX_EXCERPT_LINES:]
    receipt = {
        "schema": SCHEMA, "task_id": task_id, "submitted_at": submitted_at, "finished_at": utc_string(fin),
        "model": MODEL, "exit_code": EXIT_FOR.get(status, 2), "status": status, "verifier_id": verifier_id,
        "workdir_label": workdir_label, "stop_reason": stop_reason, "patch_recheck": patch_recheck,
        "mac_guard_ok": bool(mac_guard_ok), "edits": max(0, min(int(edits), MAX_EDITS)), "elapsed_ms": elapsed,
        "diff_bytes": max(0, min(int(diff_bytes), MAX_DIFF_BYTES)), "diff_sha256": diff_sha256,
        "verifier_output_excerpt": lines, "offload_sha256": offload_sha256,
    }
    sealed = seal(receipt)
    check_receipt(sealed)
    return sealed


def write_atomic(path, data, mode=0o644):
    """`path.tmp`, fsync, atomic rename, fsync of the directory: a reader never sees a torn file."""
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def receipt_bytes(receipt):
    return (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode("ascii")


# ------------------------------------------------------------------------------------------ local_offload result
_OFFLOAD_EXIT = {"VERIFIED": 0, "FAILED": 1, "UNAVAILABLE": 2, "GUARD_STOP": 2}


def _offload_no_dupes(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate key")
        seen[key] = value
    return seen


def parse_offload_json(raw):
    """Strict read of `local_offload`'s receipt bytes, or None."""
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_offload_no_dupes, parse_constant=lambda _n: 1 / 0)
    except (UnicodeDecodeError, ValueError, ZeroDivisionError, RecursionError):
        return None


def normalize_offload(obj, proc_exit):
    """A `local_offload/1` receipt as the classifier needs it, or None when it is not one (a missing,
    unparseable, mis-schemed or self-contradicting receipt is `internal_error`, never a pass). The process exit
    code must agree with the receipt: a `--help` style exit 0 with no receipt can never be a pass. The guard's
    state is derived from its sample log: enabled, at least one sample, none tripped."""
    if type(obj) is not dict or obj.get("schema") != "local_offload/1":
        return None
    status, stop = obj.get("status"), obj.get("stop_reason")
    if type(status) is not str or status not in _OFFLOAD_EXIT or type(stop) is not str:
        return None
    code = obj.get("exit_code")
    if type(code) is not int or code != _OFFLOAD_EXIT[status] or type(proc_exit) is not int or proc_exit != code:
        return None
    edits = obj.get("edits")
    if type(edits) is not int or edits < 0:
        return None
    enabled, log, verified = obj.get("mac_guard_enabled"), obj.get("mac_guard"), obj.get("verified")
    if type(enabled) is not bool or type(log) is not list or type(verified) is not bool:
        return None
    if any(type(g) is not dict for g in log):
        return None
    final = obj.get("final_verifier")
    final_ok = type(final) is dict and final.get("exit") == 0 and final.get("timed_out") is False and type(final.get("exit")) is int
    guard_ok = bool(enabled and log and all(g.get("ok") is True for g in log))
    return {
        "status": status, "stop_reason": stop, "verified": bool(verified and final_ok), "edits": min(edits, MAX_EDITS),
        "mac_guard_enabled": enabled, "mac_guard_ok": guard_ok,
        "output_tail": final.get("output_tail") if type(final) is dict and type(final.get("output_tail")) is str else "",
    }


def classify(offload, recheck):
    """`(status, exit_code, stop_reason, mac_guard_ok)` from a normalised `local_offload` result and the runner's
    patch recheck. Hardened (B6, Q11): a result the legal table cannot carry (a VERIFIED run that reports an
    infrastructure stop, a guard that was off or never sampled or tripped) is never passed through; a mid-run
    outage with a failing verifier is `unavailable`; anything not recognised is `unavailable`/`internal_error`."""
    broke = ("unavailable", 2, "internal_error", True)
    if not isinstance(offload, dict):
        return broke
    stop = offload.get("stop_reason")
    if stop not in STOPS:
        return broke
    if offload.get("status") == "GUARD_STOP" or stop == "guard_stop":
        return ("guard_stop", 2, "guard_stop", False)
    if offload.get("mac_guard_enabled") is not True or offload.get("mac_guard_ok") is not True:
        if offload.get("status") == "UNAVAILABLE" and stop in INFRA_STOPS:
            return ("unavailable", 2, stop, offload.get("mac_guard_ok") is True)
        return broke
    if offload.get("status") == "UNAVAILABLE":
        return ("unavailable", 2, stop if stop in INFRA_STOPS else "internal_error", True)
    if offload.get("status") == "VERIFIED" and offload.get("verified") is True:
        if stop not in LOOP_STOPS + ("api_error",):
            return broke
        if recheck == "passed":
            return ("verified", 0, stop, True)
        if recheck == "failed":
            return ("failed", 1, stop, True)
        return broke
    if offload.get("status") == "FAILED":
        if stop in INFRA_STOPS:
            return ("unavailable", 2, stop, True)
        return ("failed", 1, stop, True)
    return broke


# ------------------------------------------------------------------------------------------ unified diffs
_PATH_OK = re.compile(r"\A[A-Za-z0-9._/@+=,~-]+\Z")
NO_NEWLINE_MARKER = "\\ No newline at end of file"
_HUNK = re.compile(r"\A@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@")
_MODE = re.compile(r"\A[0-7]{6}\Z")
_EXT = re.compile(r"\A(old mode|new mode|deleted file mode|new file mode) ([0-7]{6})\Z")
_INDEX = re.compile(r"\Aindex [0-9a-f]{4,64}\.\.[0-9a-f]{4,64}(?: ([0-7]{6}))?\Z")
_SIM = re.compile(r"\A(?:dis)?similarity index [0-9]{1,3}%\Z")
_MOVE = re.compile(r"\A(rename|copy) (from|to) (\S+)\Z")


def _check_mode(mode):
    if mode in ("100644", "100755"):
        return
    if mode == "120000":
        raise PatchRefused("symlink_mode")
    if mode == "160000":
        raise PatchRefused("gitlink_mode")
    raise PatchRefused("mode")


def _split_path(token):
    if not _PATH_OK.match(token):
        raise PatchRefused("path_chars")
    return token


def parse_patch(data):
    """Every file a unified diff touches, parsed hunk-aware (a content line that looks like a header is just
    content) and strictly: an unknown header line, a hunk whose counts do not match, or trailing text is
    `malformed`. Modes other than 100644 and 100755 are refused as they are read."""
    if b"\0" in data:
        raise PatchRefused("malformed")
    lines = data.decode("latin-1").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    elif lines:
        raise PatchRefused("malformed")
    files, i, n = [], 0, len(lines)
    while i < n:
        head = lines[i]
        if not head.startswith("diff --git "):
            raise PatchRefused("malformed")
        tokens = head[len("diff --git "):].split(" ")
        if len(tokens) != 2:
            raise PatchRefused("path_chars")
        for tok in tokens:
            _split_path(tok)
        if not tokens[0].startswith("a/") or not tokens[1].startswith("b/"):
            raise PatchRefused("malformed")
        entry = {"a": tokens[0][2:], "b": tokens[1][2:], "extra": []}
        i += 1
        new_file = deleted = False
        while i < n and not lines[i].startswith(("--- ", "@@", "diff --git ", "GIT binary patch", "Binary files ")):
            ext = lines[i]
            m = _EXT.match(ext)
            if m:
                _check_mode(m.group(2))
                new_file |= m.group(1) == "new file mode"
                deleted |= m.group(1) == "deleted file mode"
            elif _INDEX.match(ext):
                mm = _INDEX.match(ext)
                if mm.group(1):
                    _check_mode(mm.group(1))
            elif _SIM.match(ext):
                pass
            elif _MOVE.match(ext):
                entry["extra"].append(_split_path(_MOVE.match(ext).group(3)))
            else:
                raise PatchRefused("malformed")
            i += 1
        if i < n and lines[i].startswith(("GIT binary patch", "Binary files ")):
            raise PatchRefused("binary")
        if i < n and lines[i].startswith("--- "):
            old = lines[i][4:]
            if i + 1 >= n or not lines[i + 1].startswith("+++ "):
                raise PatchRefused("malformed")
            new = lines[i + 1][4:]
            if old == "/dev/null":
                if not new_file:
                    raise PatchRefused("malformed")
            elif _split_path(old) != "a/" + entry["a"]:
                raise PatchRefused("malformed")
            if new == "/dev/null":
                if not deleted:
                    raise PatchRefused("malformed")
            elif _split_path(new) != "b/" + entry["b"]:
                raise PatchRefused("malformed")
            i += 2
            if i >= n or not lines[i].startswith("@@"):
                raise PatchRefused("malformed")
            while i < n and lines[i].startswith("@@"):
                m = _HUNK.match(lines[i])
                if not m:
                    raise PatchRefused("malformed")
                rem_old = int(m.group(1)) if m.group(1) is not None else 1
                rem_new = int(m.group(2)) if m.group(2) is not None else 1
                i += 1
                prev = None  # the tag of the body line just read, until a marker or the next body line
                while True:
                    if i < n and lines[i].startswith("\\"):
                        # Git's own marker, written straight after the last line of a side that lacks its
                        # newline: it may sit before the added lines. It is not a line, so no count moves.
                        if lines[i] != NO_NEWLINE_MARKER or prev is None:
                            raise PatchRefused("malformed")
                        if (prev in (" ", "-") and rem_old != 0) or (prev in (" ", "+") and rem_new != 0):
                            raise PatchRefused("malformed")
                        prev = None
                        i += 1
                        continue
                    if rem_old <= 0 and rem_new <= 0:
                        break
                    if i >= n:
                        raise PatchRefused("malformed")
                    tag = lines[i][:1]
                    if tag == " ":
                        rem_old, rem_new = rem_old - 1, rem_new - 1
                    elif tag == "-":
                        rem_old -= 1
                    elif tag == "+":
                        rem_new -= 1
                    else:
                        raise PatchRefused("malformed")
                    if rem_old < 0 or rem_new < 0:
                        raise PatchRefused("malformed")
                    prev = tag
                    i += 1
        elif i < n and lines[i].startswith("@@"):
            raise PatchRefused("malformed")
        files.append(entry)
    return files


def _path_safety(path):
    if path.startswith("/"):
        raise PatchRefused("path_absolute")
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise PatchRefused("path_dotdot")
    if any(p.lower() == ".git" for p in parts):
        raise PatchRefused("path_git")


def validate_patch(data, protect):
    """Refuse, before `git apply`, a patch that is too big, malformed, binary, symlink or gitlink moded, reaches
    outside the tree or into `.git/`, touches a `protect` glob (by path or by name) or a Python import-hijack
    file. Returns the paths it touches. An empty patch touches nothing."""
    if len(data) > MAX_PATCH_BYTES:
        raise PatchRefused("too_large")
    paths = []
    for entry in parse_patch(data):
        for path in [entry["a"], entry["b"]] + entry["extra"]:
            if path not in paths:
                paths.append(path)
    for path in paths:
        _path_safety(path)
    for path in paths:
        base = path.rsplit("/", 1)[-1]
        for glob in protect:
            if fnmatch.fnmatchcase(path, glob) or fnmatch.fnmatchcase(base, glob):
                raise PatchRefused("protected")
    for path in paths:
        base = path.rsplit("/", 1)[-1].lower()
        if any(fnmatch.fnmatchcase(base, g) for g in HIJACK_GLOBS):
            raise PatchRefused("hijack")
    return sorted(set(paths), key=paths.index)


def normalize_no_index_diff(raw, base_name, tree_name):
    """`git diff --no-index -- base tree` writes `a/base/<path>` and `b/tree/<path>`; make them `a/<path>` and
    `b/<path>` so `git apply` works on a fresh copy of the same tree. Only header lines outside a hunk are
    touched (the leading root is removed once), so a content line is never rewritten."""
    out, rem_old, rem_new = [], 0, 0
    # git names a deleted file under `a/<base>/` on both sides and an added one under `b/<tree>/` on both,
    # so either root may follow either letter; the first path component after the letter is always a root.
    roots = (base_name, tree_name)

    def fix(token):
        for side in ("a", "b"):
            for root in roots:
                prefix = f"{side}/{root}/"
                if token.startswith(prefix):
                    return side + "/" + token[len(prefix):]
        return token

    for line in raw.decode("latin-1").split("\n"):
        if rem_old > 0 or rem_new > 0:
            tag = line[:1]
            if tag == " ":
                rem_old, rem_new = rem_old - 1, rem_new - 1
            elif tag == "-":
                rem_old -= 1
            elif tag == "+":
                rem_new -= 1
            out.append(line)
            continue
        m = _HUNK.match(line)
        if m:
            rem_old = int(m.group(1)) if m.group(1) is not None else 1
            rem_new = int(m.group(2)) if m.group(2) is not None else 1
            out.append(line)
            continue
        if line.startswith("diff --git "):
            line = "diff --git " + " ".join(fix(t) for t in line[len("diff --git "):].split(" "))
        elif line.startswith(("--- ", "+++ ")):
            line = line[:4] + fix(line[4:])
        elif line.startswith("Binary files "):
            m2 = re.match(r"\ABinary files (\S+) and (\S+) differ\Z", line)
            if m2:
                line = f"Binary files {fix(m2.group(1))} and {fix(m2.group(2))} differ"
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            head, _, tail = line.rpartition(" ")
            for root in (base_name + "/", tree_name + "/"):
                if tail.startswith(root):
                    tail = tail[len(root):]
                    break
            line = head + " " + tail
        out.append(line)
    return "\n".join(out).encode("latin-1")


# ------------------------------------------------------------------------------------------ trees
def check_plain_tree(root, max_files=COPY_MAX_FILES, max_bytes=COPY_MAX_BYTES):
    """B4: a tree the runner may mount or diff holds only directories and regular files (an `lstat` walk that
    never follows a link), no `.git`, and stays within the caps. Returns (files, bytes)."""
    try:
        st = os.lstat(root)
    except OSError:
        raise TreeRefused("special_file", "the root cannot be read") from None
    if not stat.S_ISDIR(st.st_mode):
        raise TreeRefused("special_file", "the root is not a plain directory")
    files = total = dirs = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            if name == ".git":
                raise TreeRefused("git_dir", "a .git entry")
            try:
                mode = os.lstat(os.path.join(dirpath, name)).st_mode
            except OSError:
                raise TreeRefused("special_file", "an entry cannot be read") from None
            if stat.S_ISDIR(mode):
                dirs += 1
                if dirs > max_files:
                    raise TreeRefused("too_many_files", "directories")
            elif stat.S_ISREG(mode):
                files += 1
                total += os.lstat(os.path.join(dirpath, name)).st_size
                if files > max_files:
                    raise TreeRefused("too_many_files", f"more than {max_files}")
                if total > max_bytes:
                    raise TreeRefused("too_big", f"more than {max_bytes} bytes")
            else:
                raise TreeRefused("special_file", "a link or a special file")
    return files, total
