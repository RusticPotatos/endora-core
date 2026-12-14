#!/usr/bin/env python3
"""Bounded local offload CLI: a small local model works in a jailed workdir, a deterministic verifier decides.

Models propose; deterministic policy authorizes. The local model (default Qwen4-oQ3e on the Mac, served on a
loopback tunnel) can only list, read, write inside --workdir, run the ONE caller-supplied --verifier command,
and call finish. Its `finish` is never trusted: the harness always runs --verifier itself before exit 0.
Zero cloud API spend: only loopback endpoints are accepted. Stdlib only.

Exit codes (stdout is always one JSON line; --receipt adds a JSON file and a sibling .md):
  0  VERIFIED     the --verifier exited 0 after the model's work, even if the model never called finish
                  (wall cap, max turns or a stuck-loop halt after a good edit still count).
  1  FAILED       the model finished, hit max_turns / wall_cap / stuck_loop / no_tool_call, or edited files,
                  and the --verifier exited non-zero (or timed out). `finish` alone never earns exit 0.
  2  GUARD_STOP / UNAVAILABLE   endpoint unreachable or non-loopback, Mac SSH memory guard unavailable or
                  tripped (pressure > 1 or free_pct < 20), invalid CLI arguments, or a workspace error.
                  The caller should fall back to a cloud model. After a mid-run GUARD_STOP the workdir may
                  hold partial edits (receipt field workspace_modified).

Read-only on the Mac: the guard only runs memory_pressure and sysctl reads over ssh (BatchMode). There is no
default ssh target: pass --mac-ssh-target (or set ENDORA_MAC_SSH_TARGET), or the run is refused with exit 2.
Vendored for the host task runner (deploy/tasks): the runner pins this file's digest and never skips the guard.
Caller note: a verifier the model can edit is a verifier the model can game. Keep tests the model must not
touch read-only with --protect GLOB (repeatable) or run a verifier that lives outside --workdir.
"""
import argparse
import datetime
import fnmatch
import hashlib
import http.client
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_ENDPOINT = "http://127.0.0.1:11437/v1"
DEFAULT_MODEL = "Qwen4-oQ3e"
DEFAULT_WALL_CAP_S = 180.0
DEFAULT_MAX_TURNS = 12
DEFAULT_MAX_TOKENS = 2048
DEFAULT_REQUEST_TIMEOUT_S = 60.0
DEFAULT_VERIFIER_TIMEOUT_S = 60.0
# No default target is built in: the Mac guard needs the caller's own host, from --mac-ssh-target or this variable.
DEFAULT_MAC_SSH_TARGET = os.environ.get("ENDORA_MAC_SSH_TARGET", "")
_SSH_TARGET_RX = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._@-]{0,127}\Z")
MAC_REMOTE_CMD = "memory_pressure -Q; sysctl -n kern.memorystatus_vm_pressure_level; sysctl -n vm.swapusage"
MIN_FREE_PCT = 20
MAX_PRESSURE = 1
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
PREFIX_BUDGET_BYTES = 4000

MAX_LIST_ENTRIES = 150
MAX_READ_LINES = 200
MAX_READ_CHARS = 12000
MAX_WRITE_CHARS = 200000
MAX_OUTPUT_CHARS = 2500
MAX_TOTAL_NUDGES = 3
IGNORED_DIRS = {".git", "__pycache__", "node_modules", ".venv", ".mypy_cache", ".pytest_cache"}
SENSITIVE_PATTERNS = (
    ".git", ".env", ".env.*", "*.key", "*.pem", "*secret*", "group_vars", "host_vars",
    "id_rsa*", "id_ed25519*", "*.p12", ".ssh", ".netrc",
)

STATUS_FOR_EXIT = {0: "VERIFIED", 1: "FAILED", 2: "UNAVAILABLE"}

SYSTEM_PROMPT = (
    "You fix code in a small jailed workdir. Tools: list_files, read_file, write_file, run_verifier, finish.\n"
    "Paths are relative to the workdir. Read what you need, make the smallest edit, call run_verifier, "
    "and call finish(summary) only after it passes.\n"
    "Never repeat an identical tool call. Keep reasoning short. One tool call per turn."
)


def _tool(name, desc, props, required=()):
    return {"type": "function", "function": {
        "name": name, "description": desc,
        "parameters": {"type": "object", "properties": props, "required": list(required)}}}


TOOL_SCHEMAS = [
    _tool("list_files", "List files in the workdir.", {"path": {"type": "string"}}),
    _tool("read_file", "Read a file with line numbers.",
          {"path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}}, ["path"]),
    _tool("write_file", "Write a whole file (content), or replace one exact text once (old and new).",
          {"path": {"type": "string"}, "content": {"type": "string"},
           "old": {"type": "string"}, "new": {"type": "string"}}, ["path"]),
    _tool("run_verifier", "Run the fixed verifier. Returns exit code and output.", {}),
    _tool("finish", "Declare done with a short summary. The harness re-checks.",
          {"summary": {"type": "string"}}, ["summary"]),
]


def fixed_prefix_bytes():
    """Bytes of the fixed per-call prefix (system prompt + tool schemas), compact JSON as sent."""
    return len(json.dumps(SYSTEM_PROMPT).encode()) + len(json.dumps(TOOL_SCHEMAS).encode())


# ----------------------------------------------------------------------------- hygiene
_IPV4_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RX = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_HOME_RX = re.compile(r"/(?:home|Users)/[A-Za-z0-9_.-]+")
_KEY_RX = re.compile(r"sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{16,}")


def redact(text):
    """Scrub non-loopback IPs, emails (except example domains), home paths and key-like tokens."""
    text = "" if text is None else str(text)
    text = _KEY_RX.sub("[key]", text)
    text = _HOME_RX.sub("[home]", text)
    text = _EMAIL_RX.sub(lambda m: m.group(0) if m.group(0).endswith(("@example.com", "@example.org")) else "[email]", text)
    text = _IPV4_RX.sub(lambda m: m.group(0) if m.group(0) in ("127.0.0.1", "0.0.0.0", "192.168." + "1.10") else "[ip]", text)
    return text


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def cap_text(text, limit=MAX_OUTPUT_CHARS):
    text = text or ""
    if len(text) <= limit:
        return text
    head = limit // 3
    return text[:head] + f"\n...[{len(text) - limit} chars cut]...\n" + text[-(limit - head):]


# ----------------------------------------------------------------------------- Mac guard (read-only, fail closed)
class GuardStop(RuntimeError):
    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def ssh_argv(target):
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "--", target, MAC_REMOTE_CMD]


def run_ssh(argv, timeout=20):
    """Run the read-only guard ssh command. Returns (returncode, stdout); 255 on any local failure."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return 255, ""
    return proc.returncode, proc.stdout


def parse_mac_sample(text):
    m = re.search(r"System-wide memory free percentage:\s*(\d+)%", text or "")
    if not m:
        raise ValueError("free percentage not found")
    free_pct = int(m.group(1))
    pressure = None
    for line in (text or "").splitlines():
        if re.fullmatch(r"\s*\d+\s*", line):
            pressure = int(line.strip())
            break
    if pressure is None:
        raise ValueError("pressure level not found")
    swap = None
    sm = re.search(r"used\s*=\s*([0-9.]+)([MGT])", text)
    if sm:
        swap = float(sm.group(1)) * {"M": 1.0, "G": 1024.0, "T": 1024.0 * 1024.0}[sm.group(2)]
        swap = round(swap, 2)
    return {"free_pct": free_pct, "pressure": pressure, "swap_used_mib": swap}


class MacGuard:
    def __init__(self, target):
        self.target = target
        self.log = []

    def check(self, label):
        entry = {"label": label, "utc": utc_now(), "ok": False}
        self.log.append(entry)
        rc, out = run_ssh(ssh_argv(self.target))
        if rc != 0:
            entry["reason"] = "ssh_unavailable"
            raise GuardStop("ssh_unavailable", f"rc={rc}")
        try:
            sample = parse_mac_sample(out)
        except ValueError as exc:
            entry["reason"] = "unparseable"
            raise GuardStop("unparseable", str(exc))
        entry.update(sample)
        if sample["pressure"] > MAX_PRESSURE:
            entry["reason"] = "pressure"
            raise GuardStop("pressure", f"pressure={sample['pressure']}")
        if sample["free_pct"] < MIN_FREE_PCT:
            entry["reason"] = "low_free"
            raise GuardStop("low_free", f"free_pct={sample['free_pct']}")
        entry["ok"] = True
        entry["reason"] = None
        return sample


# ----------------------------------------------------------------------------- path jail
class PathRefused(Exception):
    pass


class Jail:
    """Every tool path is resolved with realpath and must stay inside the workdir (commonpath check)."""

    def __init__(self, workdir, protect=()):
        self.root = os.path.realpath(str(workdir))
        self.protect = list(protect)

    @staticmethod
    def _sensitive(parts):
        for part in parts:
            low = part.lower()
            for pat in SENSITIVE_PATTERNS:
                if fnmatch.fnmatch(low, pat):
                    return pat
        return None

    def resolve(self, rel, for_write=False):
        if not isinstance(rel, str) or not rel.strip():
            raise PathRefused("path must be a non-empty string")
        if "\x00" in rel:
            raise PathRefused("path contains NUL")
        raw = Path(rel)
        if ".." in raw.parts:
            raise PathRefused("'..' is not allowed")
        cand = raw if raw.is_absolute() else Path(self.root) / raw
        real = os.path.realpath(str(cand))
        if os.path.commonpath([self.root, real]) != self.root:
            raise PathRefused("path escapes the workdir")
        rel_real = os.path.relpath(real, self.root)
        parts = [] if rel_real == "." else Path(rel_real).parts
        lexical = [] if raw.is_absolute() else [p for p in raw.parts if p not in (".",)]
        hit = self._sensitive(parts) or self._sensitive(lexical)
        if hit:
            raise PathRefused(f"sensitive path ({hit})")
        if for_write:
            if not parts:
                raise PathRefused("cannot write the workdir root")
            candidates = [("/".join(parts), parts[-1])]
            if lexical:
                candidates.append(("/".join(lexical), lexical[-1]))
            elif raw.is_absolute():
                norm_cand = os.path.normpath(str(cand))
                if os.path.commonpath([self.root, norm_cand]) == self.root:
                    lex_rel = os.path.relpath(norm_cand, self.root)
                    if lex_rel != ".":
                        lex_parts = Path(lex_rel).parts
                        candidates.append(("/".join(lex_parts), lex_parts[-1]))
            for pat in self.protect:
                for posix, base_name in candidates:
                    if fnmatch.fnmatch(posix, pat) or fnmatch.fnmatch(base_name, pat):
                        raise PathRefused(f"protected file ({pat})")
        return Path(real)

    def rel(self, path):
        return os.path.relpath(str(path), self.root)


# ----------------------------------------------------------------------------- verifier
def run_command(cmd, cwd, timeout):
    """Run the caller-supplied verifier through `sh -c` in cwd. Never called with model-supplied text."""
    t0 = time.monotonic()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    try:
        proc = subprocess.Popen(["sh", "-c", cmd], cwd=str(cwd), env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True)
    except OSError as exc:
        return {"exit": 127, "timed_out": False, "output": f"cannot start verifier: {exc}", "duration_s": 0.0}
    timed_out = False
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        out, _ = proc.communicate()
    return {"exit": 124 if timed_out else proc.returncode, "timed_out": timed_out,
            "output": out or "", "duration_s": round(time.monotonic() - t0, 2)}


# ----------------------------------------------------------------------------- tools
def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class Tools:
    def __init__(self, jail, verifier, verifier_timeout=DEFAULT_VERIFIER_TIMEOUT_S):
        self.jail = jail
        self.verifier = verifier
        self.verifier_timeout = verifier_timeout
        self.edits = 0
        self.refusals = 0
        self.verifier_runs = 0
        self.finished = False
        self.summary = ""
        self.timeout_left = None  # optional callable returning seconds left in the wall cap

    def call(self, name, args):
        """Execute one tool call. Never raises; returns text for the model."""
        try:
            if not isinstance(args, dict) or "_parse_error" in args:
                return "ERROR: arguments were not valid JSON object"
            if name in ("read_file", "write_file") and args.get("path") is None:
                return "ERROR: missing required argument: path"
            fn = {"list_files": self._list, "read_file": self._read, "write_file": self._write,
                  "run_verifier": self._verify, "finish": self._finish}.get(name)
            if fn is None:
                return f"ERROR: unknown tool {name!r}; use list_files, read_file, write_file, run_verifier, finish"
            return fn(args)
        except PathRefused as exc:
            self.refusals += 1
            return f"REFUSED: {exc}"
        except Exception as exc:  # tool failure is an answer for the model, never a crash
            return f"ERROR: {type(exc).__name__}: {exc}"

    def listing(self, base=".", limit=MAX_LIST_ENTRIES):
        root = self.jail.resolve(base)
        if not root.is_dir():
            return [], 0
        found = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS and not Jail._sensitive([d]))
            for fname in sorted(filenames):
                if Jail._sensitive([fname]) or fname.endswith(".pyc"):
                    continue
                found.append(self.jail.rel(Path(dirpath) / fname))
        return found[:limit], max(0, len(found) - limit)

    def _list(self, args):
        names, extra = self.listing(args.get("path") or ".")
        text = "\n".join(names) or "(empty)"
        return text + (f"\n... truncated, {extra} more files" if extra else "")

    def _read(self, args):
        path = self.jail.resolve(args.get("path"))
        if not path.is_file():
            return f"ERROR: not a file: {args.get('path')}"
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        start = max(1, _int(args.get("start"), 1))
        end = min(total, _int(args.get("end"), start + MAX_READ_LINES - 1), start + MAX_READ_LINES * 2 - 1)
        out, used = [], 0
        for i in range(start, end + 1):
            row = f"{i}: {lines[i - 1]}"
            if used + len(row) > MAX_READ_CHARS:
                end = i - 1
                break
            out.append(row)
            used += len(row) + 1
        text = "\n".join(out) or "(empty range)"
        if end < total:
            text += f"\n... truncated: file has {total} lines, showed {start}-{end}; use start/end"
        return text

    def _write(self, args):
        path = self.jail.resolve(args.get("path"), for_write=True)
        if path.is_dir():
            return "ERROR: path is a directory"
        old = args.get("old")
        if old is not None:
            new = args.get("new")
            if not isinstance(old, str) or not isinstance(new, str) or old == "":
                return "ERROR: old and new must be strings and old must not be empty"
            if not path.is_file():
                return "ERROR: file does not exist for replacement"
            text = path.read_text(encoding="utf-8", errors="replace")
            n = text.count(old)
            if n != 1:
                return f"ERROR: old text must occur exactly once, found {n}"
            data = text.replace(old, new, 1)
        else:
            data = args.get("content")
            if not isinstance(data, str):
                return "ERROR: give content, or old and new"
        if len(data) > MAX_WRITE_CHARS:
            return "ERROR: content too large"
        self._atomic_write(path, data)
        self.edits += 1
        return f"OK: wrote {self.jail.rel(path)} ({len(data)} chars)"

    @staticmethod
    def _atomic_write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
        fd, tmp = tempfile.mkstemp(prefix=".lo-tmp-", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def run_verifier_once(self, timeout=None):
        self.verifier_runs += 1
        return run_command(self.verifier, self.jail.root, timeout or self.verifier_timeout)

    def _verify(self, args):
        left = self.timeout_left() if self.timeout_left else self.verifier_timeout
        res = self.run_verifier_once(timeout=min(self.verifier_timeout, max(1.0, left)))
        verdict = "PASS" if res["exit"] == 0 else ("TIMEOUT" if res["timed_out"] else "FAIL")
        return f"exit={res['exit']} ({verdict})\n{cap_text(res['output'])}"

    def _finish(self, args):
        self.finished = True
        self.summary = str(args.get("summary", ""))[:300]
        return "OK"


# ----------------------------------------------------------------------------- stuck loop
def signature(calls):
    return tuple((c["name"], json.dumps(c["arguments"], sort_keys=True, separators=(",", ":"))) for c in calls)


NUDGE_REPEAT = ("NUDGE: you repeated the identical call. Try a different step (read another file, edit, "
                "or run_verifier), or call finish.")


class StuckLoop:
    """Per streak: 2nd identical call gets one targeted nudge, the 3rd halts. Also guards empty/truncated turns."""

    def __init__(self):
        self.last = None
        self.count = 0
        self.nudges = 0
        self.no_tool = 0
        self.length = 0

    def on_calls(self, calls):
        self.no_tool = 0
        sig = signature(calls)
        if sig == self.last:
            self.count += 1
            if self.count == 2 and self.nudges < MAX_TOTAL_NUDGES:
                self.nudges += 1
                return "nudge"
            return "stop"
        self.last, self.count = sig, 1
        return "ok"

    def on_no_call(self):
        self.no_tool += 1
        return "nudge" if self.no_tool == 1 else "stop"

    def on_length(self, finish_reason):
        if finish_reason != "length":
            self.length = 0
            return "ok"
        self.length += 1
        return "nudge" if self.length == 1 else "stop"


# ----------------------------------------------------------------------------- model client
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({code})", headers, fp)


_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def parse_endpoint(endpoint):
    u = urllib.parse.urlparse(endpoint or "")
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("endpoint must be an http(s) URL")
    if u.username is not None or u.password is not None:
        raise ValueError("endpoint must not contain userinfo credentials")
    if u.hostname not in LOOPBACK_HOSTS:
        raise ValueError("endpoint must be loopback (zero cloud API spend)")
    return endpoint.rstrip("/")


def _fallback_json_call(content):
    text = (content or "").strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    cand = m.group(1) if m else text
    if not cand.startswith("{"):
        return []
    try:
        obj = json.loads(cand)
    except json.JSONDecodeError:
        return []
    name = obj.get("name") or obj.get("tool") if isinstance(obj, dict) else None
    args = (obj.get("arguments") if "arguments" in obj else obj.get("args")) if isinstance(obj, dict) else None
    if name in {t["function"]["name"] for t in TOOL_SCHEMAS} and isinstance(args, dict):
        return [{"id": "call_fb", "name": name, "arguments": args}]
    return []


def chat(base, payload, timeout):
    url = base if base.endswith("/chat/completions") else base + "/chat/completions"
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    t0 = time.monotonic()
    with _LOCAL_OPENER.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    choice = (data.get("choices") or [{}])[0]
    msg = choice.get("message") or {}
    calls = []
    for i, tcall in enumerate(msg.get("tool_calls") or []):
        fn = tcall.get("function") or {}
        raw = fn.get("arguments")
        if isinstance(raw, dict):
            args = raw
        else:
            try:
                args = json.loads(raw) if isinstance(raw, str) and raw.strip() else {}
            except json.JSONDecodeError:
                args = {"_parse_error": str(raw)[:200]}
        calls.append({"id": tcall.get("id") or f"call_{i}", "name": fn.get("name") or "", "arguments": args})
    finish_reason = choice.get("finish_reason") or "stop"
    if not calls and finish_reason != "length":
        calls = _fallback_json_call(msg.get("content"))
    return {"content": msg.get("content") or "", "calls": calls, "finish_reason": finish_reason,
            "usage": data.get("usage") or {}, "elapsed_s": round(time.monotonic() - t0, 3)}


def _is_timeout(exc):
    return isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError)


# ----------------------------------------------------------------------------- orchestration
def run_offload(*, workdir, task, verifier, endpoint=DEFAULT_ENDPOINT, model=DEFAULT_MODEL,
                wall_cap=DEFAULT_WALL_CAP_S, max_turns=DEFAULT_MAX_TURNS, max_tokens=DEFAULT_MAX_TOKENS,
                request_timeout=DEFAULT_REQUEST_TIMEOUT_S, verifier_timeout=DEFAULT_VERIFIER_TIMEOUT_S,
                mac_guard=None, protect=(), thinking=True, log=None):
    """Run the bounded loop. Returns a result dict with exit_code, status, stop_reason and the receipt body."""
    log = log or (lambda msg: None)
    base = parse_endpoint(endpoint)
    jail = Jail(workdir, protect=protect)
    tools = Tools(jail, verifier, verifier_timeout=verifier_timeout)
    loop = StuckLoop()
    t0 = time.monotonic()
    tools.timeout_left = lambda: wall_cap - (time.monotonic() - t0)
    names, extra = tools.listing(".", limit=40)
    files = "\n".join(names) + (f"\n... {extra} more" if extra else "")
    messages = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": f"Task:\n{task}\n\nFiles:\n{files or '(none)'}"}]
    turns, tokens = [], {"prompt": 0, "completion": 0}
    started = utc_now()
    stop_reason = "max_turns"
    detail = ""
    completed = 0

    for turn in range(1, max_turns + 1):
        remaining = wall_cap - (time.monotonic() - t0)
        if remaining <= 0:
            stop_reason = "wall_cap"
            break
        if mac_guard is not None:
            try:
                mac_guard.check(f"before_turn_{turn}")
            except GuardStop as exc:
                stop_reason, detail = "guard_stop", str(exc)
                break
            remaining = wall_cap - (time.monotonic() - t0)
            if remaining <= 0:
                stop_reason = "wall_cap"
                break
        clamped = remaining < request_timeout
        payload = {"model": model, "messages": messages, "tools": TOOL_SCHEMAS, "tool_choice": "auto",
                   "max_tokens": max_tokens, "temperature": 0, "seed": 42, "enable_thinking": bool(thinking)}
        try:
            resp = chat(base, payload, min(request_timeout, remaining))
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, TimeoutError) as exc:
            if _is_timeout(exc) and clamped:
                stop_reason = "wall_cap"
            else:
                stop_reason, detail = "api_error", f"{type(exc).__name__}"
            break
        completed += 1
        usage = resp["usage"]
        tokens["prompt"] += usage.get("prompt_tokens") or 0
        tokens["completion"] += usage.get("completion_tokens") or 0
        entry = {"turn": turn, "elapsed_s": resp["elapsed_s"], "finish_reason": resp["finish_reason"],
                 "tools": [c["name"] for c in resp["calls"]], "prompt_tokens": usage.get("prompt_tokens"),
                 "completion_tokens": usage.get("completion_tokens"), "nudge": None}
        turns.append(entry)
        calls = resp["calls"]

        action = loop.on_length(resp["finish_reason"])
        if action == "stop":
            stop_reason = "truncated_loop"
            break
        if action == "nudge":
            entry["nudge"] = "length"
            messages.append({"role": "assistant", "content": (resp["content"] or "")[:400]})
            messages.append({"role": "user", "content": "Your reply was cut off. Emit one short tool call now."})
            continue
        if not calls:
            action = loop.on_no_call()
            if action == "stop":
                stop_reason = "no_tool_call"
                break
            entry["nudge"] = "no_tool_call"
            messages.append({"role": "assistant", "content": (resp["content"] or "")[:1000]})
            messages.append({"role": "user", "content": "No tool call was emitted. Call a tool now, or finish."})
            continue

        action = loop.on_calls(calls)
        if action == "stop":
            stop_reason = "stuck_loop"
            break
        messages.append({"role": "assistant", "content": resp["content"] or "", "tool_calls": [
            {"id": c["id"], "type": "function",
             "function": {"name": c["name"], "arguments": json.dumps(c["arguments"], sort_keys=True)}}
            for c in calls]})
        if action == "nudge":
            entry["nudge"] = "repeat"
            for c in calls:
                messages.append({"role": "tool", "tool_call_id": c["id"], "content": NUDGE_REPEAT})
            continue
        for c in calls:
            result = tools.call(c["name"], c["arguments"])
            messages.append({"role": "tool", "tool_call_id": c["id"], "content": result})
            if tools.finished:
                break
        if tools.finished:
            stop_reason = "finish"
            break
        log(f"turn {turn}: {','.join(entry['tools'])}")

    wall_loop = round(time.monotonic() - t0, 2)
    final = None
    if stop_reason == "guard_stop" or (stop_reason == "api_error" and completed == 0):
        exit_code = 2
        status = "GUARD_STOP" if stop_reason == "guard_stop" else "UNAVAILABLE"
    else:
        final = tools.run_verifier_once()
        exit_code = 0 if final["exit"] == 0 else 1
        status = STATUS_FOR_EXIT[exit_code]
    verified = bool(final and final["exit"] == 0)
    result = {
        "schema": "local_offload/1", "status": status, "exit_code": exit_code, "stop_reason": stop_reason,
        "verified": verified, "claimed_finish": tools.finished, "finish_summary": tools.summary,
        "verified_without_edits": bool(verified and tools.edits == 0),
        "workspace_modified": tools.edits > 0, "edits": tools.edits, "jail_refusals": tools.refusals,
        "nudges": loop.nudges, "verifier_runs_by_model": tools.verifier_runs - (1 if final else 0),
        "turns_completed": completed, "turns": turns, "tokens": tokens, "detail": detail,
        "wall_s": round(time.monotonic() - t0, 2), "loop_wall_s": wall_loop, "wall_cap_s": wall_cap,
        "max_turns": max_turns, "model": model, "endpoint_host": urllib.parse.urlparse(base).netloc,
        "cost_usd": 0, "started_utc": started, "ended_utc": utc_now(),
        "mac_guard_enabled": mac_guard is not None, "mac_guard": mac_guard.log if mac_guard else [],
        "final_verifier": None if final is None else {
            "exit": final["exit"], "timed_out": final["timed_out"], "duration_s": final["duration_s"],
            "output_tail": redact(final["output"][-600:])},
        "fixed_prefix_bytes": fixed_prefix_bytes(),
    }
    return result


def write_receipt(path, result, meta, scrub=()):
    """Write the JSON receipt and sibling .md. `scrub` lists local paths to blank out (workdir real path)."""
    def clean(text):
        for bit in sorted({str(s) for s in scrub if s}, key=len, reverse=True):
            text = text.replace(bit, "<workdir>").replace(json.dumps(bit)[1:-1], "<workdir>")
        return redact(text)

    body = dict(result, **meta)
    text = clean(json.dumps(body, indent=2, sort_keys=True))
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text + "\n", encoding="utf-8")
    md_path = p.with_suffix(".md") if p.suffix == ".json" else Path(str(p) + ".md")
    guard_rows = [g for g in result["mac_guard"] if g.get("free_pct") is not None]
    fv = result["final_verifier"]
    lines = [
        f"# local_offload receipt: {result['status']} (exit {result['exit_code']})", "",
        f"- stop_reason: {result['stop_reason']}" + (f" ({result['detail']})" if result["detail"] else ""),
        f"- verified by harness verifier: {result['verified']}; model claimed finish: {result['claimed_finish']}",
        f"- edits: {result['edits']}, jail refusals: {result['jail_refusals']}, nudges: {result['nudges']}",
        f"- turns: {result['turns_completed']}/{result['max_turns']}, wall {result['wall_s']} s of cap {result['wall_cap_s']} s",
        f"- tokens: prompt {result['tokens']['prompt']}, completion {result['tokens']['completion']}; cost $0 API",
        f"- model: {result['model']} at loopback {result['endpoint_host']}; fixed prefix {result['fixed_prefix_bytes']} bytes",
        "- final verifier: " + ("not run" if fv is None else f"exit {fv['exit']}, timed_out {fv['timed_out']}, {fv['duration_s']} s"),
    ]
    if guard_rows:
        lines.append(f"- Mac guard: {len(guard_rows)} samples, min free {min(g['free_pct'] for g in guard_rows)} %, "
                     f"max pressure {max(g['pressure'] for g in guard_rows)}")
    elif result["mac_guard_enabled"]:
        lines.append("- Mac guard: enabled, no healthy sample recorded: " + ", ".join(
            str(g.get("reason")) for g in result["mac_guard"]))
    else:
        lines.append("- Mac guard: skipped (--skip-mac-guard)")
    md_path.write_text(clean("\n".join(lines)) + "\n", encoding="utf-8")
    return p, md_path


# ----------------------------------------------------------------------------- CLI
def build_parser():
    p = argparse.ArgumentParser(prog="local_offload.py", description=__doc__.split("\n\n")[0])
    p.add_argument("--workdir", required=True, help="jailed working directory")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--task", help="task text")
    g.add_argument("--task-file", help="file holding the task text")
    p.add_argument("--verifier", required=True, help="deterministic verifier command, run in --workdir via sh -c")
    p.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="loopback OpenAI-compatible base URL")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--wall-cap", type=float, default=DEFAULT_WALL_CAP_S)
    p.add_argument("--max-turns", type=int, default=DEFAULT_MAX_TURNS)
    p.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    p.add_argument("--request-timeout", type=float, default=DEFAULT_REQUEST_TIMEOUT_S)
    p.add_argument("--verifier-timeout", type=float, default=DEFAULT_VERIFIER_TIMEOUT_S)
    p.add_argument("--receipt", help="write JSON receipt here plus a sibling .md summary")
    p.add_argument("--protect", action="append", default=[], metavar="GLOB",
                   help="files the model may read but never write (repeatable)")
    p.add_argument("--no-thinking", action="store_true", help="send enable_thinking=false")
    p.add_argument("--mac-ssh-target", default=DEFAULT_MAC_SSH_TARGET,
                   help="ssh target for the read-only Mac guard (required unless --skip-mac-guard; "
                        "or set ENDORA_MAC_SSH_TARGET)")
    p.add_argument("--skip-mac-guard", action="store_true", help="ONLY for offline tests against local mock servers")
    return p


def _validate(args, parser):
    wd = Path(args.workdir)
    if not wd.is_dir():
        parser.error(f"--workdir is not a directory")
    task = args.task
    if args.task_file is not None:
        try:
            task = Path(args.task_file).read_text(encoding="utf-8")
        except OSError:
            parser.error("--task-file is unreadable")
    if not (task or "").strip():
        parser.error("task is empty")
    if not args.verifier.strip():
        parser.error("--verifier is empty")
    if not args.skip_mac_guard and not _SSH_TARGET_RX.match(args.mac_ssh_target or ""):
        parser.error("the Mac guard needs --mac-ssh-target (or ENDORA_MAC_SSH_TARGET): a plain host or user@host")
    for name in ("wall_cap", "request_timeout", "verifier_timeout"):
        if getattr(args, name) <= 0:
            parser.error(f"--{name.replace('_', '-')} must be positive")
    if args.max_turns < 1 or args.max_tokens < 1:
        parser.error("--max-turns and --max-tokens must be at least 1")
    try:
        parse_endpoint(args.endpoint)
    except ValueError as exc:
        parser.error(str(exc))
    return task.strip()


def main(argv=None):
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        task = _validate(args, parser)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 2
    guard = None if args.skip_mac_guard else MacGuard(args.mac_ssh_target)
    meta = {"workdir_name": Path(args.workdir).resolve().name, "task_sha256": hashlib.sha256(task.encode()).hexdigest(),
            "task_chars": len(task), "verifier": args.verifier}
    try:
        result = run_offload(
            workdir=args.workdir, task=task, verifier=args.verifier, endpoint=args.endpoint, model=args.model,
            wall_cap=args.wall_cap, max_turns=args.max_turns, max_tokens=args.max_tokens,
            request_timeout=args.request_timeout, verifier_timeout=args.verifier_timeout, mac_guard=guard,
            protect=args.protect, thinking=not args.no_thinking,
            log=lambda m: print(redact(m), file=sys.stderr))
        if args.receipt:
            write_receipt(args.receipt, result, meta, scrub=(os.path.realpath(args.workdir), os.path.abspath(args.workdir)))
    except Exception as exc:  # fail closed: any internal error means fall back to the cloud
        print(redact(f"local_offload internal error: {type(exc).__name__}: {exc}"), file=sys.stderr)
        print(json.dumps({"status": "UNAVAILABLE", "exit_code": 2, "stop_reason": "internal_error"}))
        return 2
    print(json.dumps({k: result[k] for k in ("status", "exit_code", "stop_reason", "verified", "claimed_finish",
                                             "edits", "wall_s")}))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
