#!/usr/bin/env python3
"""Drift check for this repository (work #329; the certified work #310 contract rules, gate form).

    python3 scripts/check-drift.py [--root DIR] [--base REV]

Prints one line per finding and ends with "drift check: PASS" (exit 0) or "drift check: DRIFT" (exit 1). Any
usage, input or git problem is one fixed line on stderr ("error: CODE"), nothing on stdout, exit 2. Arguments
and paths are never echoed in an error. Standard library only; reads only; never writes bytecode.

Single-tree checks, on the working tree under --root (default: this checkout). They need no git and no build,
so they also run in an archive or tarball without .git:
  DEAD_ARCH_PATH              a backticked *.rs or *.sh path in a current (non-LEGACY) doc is not in the tree
                              (scripts/check-docs.sh rule 3, ported)
  STABILITY_COUNT_DRIFT       README.md does not carry exactly one "N FROZEN, M EXPERIMENTAL" claim, or that
                              claim is not the count of the docs/foundation/STABILITY.md table
  RAW_MODE_PORTABILITY        a rustix Mode::from_raw_mode/from_bits*/from call gets an argument that is not
                              provably RawMode (u32 on Linux, u16 on macOS: the #322 beneath.rs bug), including
                              a re-assignment after the cast (`let mut bits = m as RawMode; bits = m;`)
  SECRETS_STRUCTURE_INVALID   shared/kernel/src/secrets.rs is missing, has no structured-key rule, or does not
                              define SECRET_WORDS, SECRET_ENDINGS, LONG and SHORT exactly once each, all non-empty
  CONTRACT_EXTRACTION_FAILED  a file a check needs is missing or unreadable (a missing piece is a finding)

Cross-ref checks, against a base commit: --base REV, else origin/main when --root is the top of a git checkout
that has it. With neither (an archive, a shallow CI checkout) they are reported as not run and the single-tree
checks still decide. A --base that cannot be read is an error, never a skip.
  SECRETS_MONOTONICITY_REGRESSION  an array of the secrets vocabulary lost a word (each array on its own: they
                              overlap, so a union would hide a removal); the layout went from arrays4 to anything
                              else (always refused); a probe pin in the kernel tests was removed; or the key
                              splitter changed while a monotonicity probe key is not pinned
  REFERENCE_NOT_PINNABLE      the base's secrets vocabulary cannot be read in a known layout

scripts/test-check-drift.py holds this script to all of that, with planted broken inputs.
"""
import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import hashlib  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402

EXIT_PASS, EXIT_DRIFT, EXIT_ERROR = 0, 1, 2
MARKER_PASS = "drift check: PASS"
MARKER_DRIFT = "drift check: DRIFT"
MAX_FILE_BYTES = 16 * 1024 * 1024
OPTIONS = ("--root", "--base")

SECRETS_RS = "shared/kernel/src/secrets.rs"
STABILITY_MD = "docs/foundation/STABILITY.md"
README_MD = "README.md"
SKIP_DIRS = frozenset({".git", "target", "node_modules"})

# The #322 rebase probes: a change to the key splitter must keep every one of these pinned in the kernel tests.
MONOTONICITY_MUST_BE_SECRET = (
    "API_KEYs", "SSH_KEYs", "TLS_KEYs", "DB_SECRETs", "USER_COOKIEs", "TOKENs_extra",
    "PASSWORDs_list", "SESSIONId_extra", "SESSIONId_v2", "PASSword_extra", "CREDENTIALs_map",
)
MONOTONICITY_MUST_NOT_BE_SECRET = ("IDs", "URLs", "API_URLs", "HTTPs")
SPLITTER_FNS = ("names_a_secret_key", "names_a_secret_name", "words_name_a_secret", "ends_in_secret",
                "key_words", "camel_words")
VOCAB_ARRAYS = ("SECRET_WORDS", "SECRET_ENDINGS", "LONG", "SHORT")
# "arrays4" (current): each of the four names is defined once. "legacy_local_arrays" (before the #322 fix): the
# free-text rule and the key rule each had their own fn-local LONG and SHORT, keyed here by order of appearance.
LEGACY_ARRAYS = ("LONG#1", "LONG#2", "SHORT#1", "SHORT#2")
SECRETS_LAYOUTS = {"arrays4": VOCAB_ARRAYS, "legacy_local_arrays": LEGACY_ARRAYS}
# legacy_local_arrays -> arrays4 is the one historical upgrade; each legacy array must stay inside the array(s)
# that took over its role. Any other change of layout is a downgrade and is refused.
LEGACY_UPGRADE_ROLES = (
    (("LONG#1",), ("LONG",)),
    (("SHORT#1",), ("SHORT",)),
    (("LONG#2", "SHORT#2"), ("SECRET_WORDS", "SECRET_ENDINGS")),
)


class ToolError(Exception):
    """A fixed error code; never carries input text."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _f(code, rule, **detail):
    return {"code": code, "rule": rule, "detail": detail}


def sha256_text(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------- sources
def _read_regular(path):
    """The bytes of a regular file, never through a leaf symlink, never waiting on a FIFO or device."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ToolError("INPUT_INVALID")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        raise ToolError("IO_ERROR")
    finally:
        os.close(fd)


class FsTree:
    """The working tree under root: regular files only, symlinks never followed (a symlinked file is absent)."""

    def __init__(self, root):
        if (not isinstance(root, str) or not root or os.path.islink(root.rstrip(os.sep) or root)
                or not os.path.isdir(root)):  # `link/` is the directory it points to, so the slash is trimmed first
            raise ToolError("IO_ERROR")
        self.root = os.path.realpath(root)
        self._files = None
        self._file_set = None
        self._cache = {}

    def files(self):
        if self._files is None:
            out = []
            for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS
                                     and not os.path.islink(os.path.join(dirpath, d)))
                rel_dir = os.path.relpath(dirpath, self.root)
                for name in filenames:
                    full = os.path.join(dirpath, name)
                    if os.path.islink(full) or not os.path.isfile(full):
                        continue
                    out.append(name if rel_dir == "." else rel_dir.replace(os.sep, "/") + "/" + name)
            self._files = sorted(out)
            self._file_set = set(self._files)
        return self._files

    def read_bytes(self, rel):
        if rel in self._cache:
            return self._cache[rel]
        self.files()
        data = _read_regular(os.path.join(self.root, *rel.split("/"))) if rel in self._file_set else None
        self._cache[rel] = data
        return data


def _git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat"})
    return env


def _git(repo, args, data=None):
    """git output, or None when git is missing or fails (the caller decides whether that is an error)."""
    try:
        p = subprocess.run(["git", "-C", repo, "--no-optional-locks"] + args, input=data, capture_output=True,
                           env=_git_env(), timeout=300)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def git_toplevel_is(root):
    """True only when root is itself the top of a git working tree (an enclosing repository never counts).
    A symlinked .git would hand git (and every ref and blob read after it) to a repository outside root: refused.
    A .git directory, and the .git file of a linked worktree or submodule, are not symlinks and stay allowed."""
    if os.path.islink(os.path.join(root, ".git")):
        raise ToolError("IO_ERROR")
    out = _git(root, ["rev-parse", "--show-toplevel"])
    if out is None:
        return False
    top = out.decode("utf-8", "surrogateescape").strip()
    return bool(top) and os.path.realpath(top) == os.path.realpath(root)


def resolve_commit(root, rev):
    if not re.fullmatch(r"[A-Za-z0-9._/^~@{}-]{1,200}", rev) or rev.startswith("-"):
        return None
    out = _git(root, ["rev-parse", "--verify", "--quiet", rev + "^{commit}"])
    if out is None:
        return None
    full = out.decode("ascii", "replace").strip()
    return full if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", full) else None


class GitTree:
    """One commit, read with plumbing only (ls-tree, cat-file); nothing is fetched, checked out or written."""

    def __init__(self, repo, commit):
        self.repo = repo
        self.commit = commit
        self.commit12 = commit[:12]
        out = _git(repo, ["ls-tree", "-r", "-z", "--full-tree", commit])
        if out is None:
            raise ToolError("GIT_ERROR")
        entries = {}
        for item in out.decode("utf-8", "surrogateescape").split("\0"):
            meta, _, path = item.partition("\t")
            parts = meta.split()
            if len(parts) == 3 and parts[1] == "blob" and parts[0] != "120000":
                entries[path] = parts[2]
        self._entries = entries
        self._cache = {}

    def files(self):
        return sorted(self._entries)

    def read_bytes(self, rel):
        sha = self._entries.get(rel)
        if sha is None:
            return None
        if sha not in self._cache:
            out = _git(self.repo, ["cat-file", "blob", sha])
            if out is None:
                raise ToolError("GIT_ERROR")
            if len(out) > MAX_FILE_BYTES:
                raise ToolError("INPUT_INVALID")
            self._cache[sha] = out
        return self._cache[sha]


def read_text(tree, rel):
    data = tree.read_bytes(rel)
    return None if data is None else data.decode("utf-8", "replace")


def dir_set(files):
    dirs = set()
    for f in files:
        parts = f.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:i]))
    return dirs


# ---------------------------------------------------------------------------- Rust text helpers
def _string_literals(text):
    return re.findall(r'"((?:[^"\\\n]|\\.)*)"', text)


def _fn_body(text, name):
    m = re.search(r"\bfn\s+%s\s*[(<]" % re.escape(name), text)
    if not m:
        return None
    start = text.find("{", m.end())
    if start < 0:
        return None
    depth, i, in_str = 0, start, False
    while i < len(text):
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "'" and i + 2 < len(text) and text[i + 2] == "'":
            i += 3
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():i + 1]
        i += 1
    return None


def _normalize_code(text):
    return re.sub(r"\s+", " ", strip_rust_comments(text)).strip()


# ---------------------------------------------------------------------------- stability (check-docs.sh rule 4)
def count_stability(text):
    frozen = exper = 0
    for line in text.split("\n"):
        if not line.startswith("| "):
            continue
        cols = line.split("|")
        if len(cols) < 3:
            continue
        rating = cols[2].lstrip(" ")
        if rating.startswith("FROZEN"):
            frozen += 1
        elif rating.startswith("EXPERIMENTAL"):
            exper += 1
    return frozen, exper


def extract_stability(tree):
    stab, readme = read_text(tree, STABILITY_MD), read_text(tree, README_MD)
    if stab is None or readme is None:
        return None
    frozen, exper = count_stability(stab)
    claim = "%d FROZEN, %d EXPERIMENTAL" % (frozen, exper)
    claimed = re.findall(r"\d+ FROZEN, \d+ EXPERIMENTAL", readme)
    # Exactly one claim, and it must be the counted one: a second (stale) claim fails closed.
    return {"frozen": frozen, "experimental": exper, "claim": claim, "readme_agrees": claimed == [claim],
            "readme_claims": sorted(set(claimed))}


# ---------------------------------------------------------------------------- cited paths (check-docs.sh rule 3)
_LABELS_CURRENT = re.compile(r"^Status: (CURRENT|EXPERIMENTAL|UNSUPPORTED|PLANNED)( |$)")
_IGNORE_CITED = frozenset({"test.sh", "agent.sh"})
_CITED_RE = re.compile(r"^[A-Za-z0-9_./-]+\.(rs|sh)$")


def _status_line(rel, text):
    """check-docs.sh status_line: the line that must carry the Status label."""
    lines = text.split("\n")
    first = lines[0] if lines else ""
    if rel == "docs/standards.md" or re.match(r"docs/(plans|drafts)/.*\.md$", rel):
        if re.match(r"docs/(plans|drafts)/[^/]+/.+", rel):
            return first
        if first.startswith("# "):
            for line in lines[1:]:
                if line.strip():
                    return line
            return ""
    return first


def doc_citations(tree, files):
    """(doc, cited word) pairs over the current-status docs, as check-docs.sh rule 3 reads them."""
    md = [f for f in files if f.endswith(".md")]
    scope = [f for f in md if re.match(r"(README\.md|AGENTS\.md|CONTRIBUTING\.md|docs/|examples/|deploy/)", f)
             and not f.startswith("docs/adr/")]
    current = []
    for f in scope:
        text = read_text(tree, f)
        if text is not None and _LABELS_CURRENT.match(_status_line(f, text)):
            current.append(f)
    pairs = []
    for f in current:
        text = read_text(tree, f)
        fence = False
        words = set()
        for line in text.split("\n"):
            if line.startswith("```"):
                fence = not fence
                continue
            if fence:
                continue
            for span in re.findall(r"`[^`]*`", line):
                for w in span.replace("`", "").split(" "):
                    w = re.sub(r'^[("]*', "", w)
                    w = re.sub(r'[.,;:)"]*$', "", w)
                    if _CITED_RE.match(w):
                        words.add(w)
        for w in sorted(words):
            pairs.append((f, w))
    return current, pairs


def dead_citations(files, pairs):
    file_set = set(files)
    exist = file_set | dir_set(files)
    src = [f for f in files if f.endswith((".rs", ".sh"))]
    names = {f.rsplit("/", 1)[-1] for f in src}
    dead = []
    for doc, w in pairs:
        if w in _IGNORE_CITED:
            continue
        if "/" in w:
            rel = os.path.normpath(os.path.join(os.path.dirname(doc), w)).replace(os.sep, "/")
            if w in exist or rel in exist or any(s.endswith("/" + w) for s in src):
                continue
        elif w in names:
            continue
        dead.append({"doc": doc, "path": w})
    return dead


# ---------------------------------------------------------------------------- rustix raw-mode portability
#
# Only files that mention `rustix` or `RawMode` outside comments and strings are scanned, and inside them only
# calls on rustix's `Mode` (bare `Mode`, a `Mode as Alias` import, or a path ending in `::Mode`); a file with its
# own `Mode` type and no rustix import keeps that name to itself. Comments (`//`, nested `/* */`) and string,
# raw-string and char literals are blanked first. An argument is proven only when it is an integer literal, a
# DIRECT `... as RawMode` cast of the whole expression, or a name whose LATEST binding in the enclosing fn is
# typed `RawMode` or initialised by such a cast, with every later re-assignment also proven; failing that, a
# module-level `const`/`static` typed `RawMode`. A binder the scan cannot read after the last readable one fails
# closed. Known limits (a false positive, never a miss, or documented): a `{ }` block that shadows the name and
# ends before the call still counts; a write through an alias (`*r = mode`) is not followed.
_RAW_CALLS = "from_raw_mode|from_bits_truncate|from_bits_retain|from_bits|from"
_RAW_CALL = re.compile(r"(?<![A-Za-z0-9_])(?P<q>(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*)(?P<n>[A-Za-z_][A-Za-z0-9_]*)"
                       r"\s*::\s*(?P<c>%s)\s*\(" % _RAW_CALLS)
_RAWMODE_TYPE = r"(?:(?:rustix::)?fs::)?RawMode"
_CHAR_LIT = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'", re.S)
_RAW_STR = re.compile(r'[bc]?r(#*)"')
_INT_TYPE = re.compile(r"[iu](?:8|16|32|64|128|size)")


def _rust_segments(text):
    """The one Rust lexer: text cut into (kind, segment) pieces that join back to text. Kinds: line (a // comment,
    its newline excluded), block (a /* */ comment, nesting counted; unterminated runs to the end), raw (a raw,
    byte-raw or C-raw string), str (a "..." literal), str_open (one never closed: the rest of the text), char
    (a char or byte literal; a lifetime is not one) and code (one other character)."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            yield "line", text[i:j]
            i = j
        elif text.startswith("/*", i):
            depth, j = 0, i
            while j < n:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                    if depth == 0:
                        break
                else:
                    j += 1
            yield "block", text[i:j]
            i = j
        elif c in "rbc" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")) and _RAW_STR.match(text, i):
            m = _RAW_STR.match(text, i)
            close = '"' + m.group(1)
            j = text.find(close, m.end())
            j = n if j < 0 else j + len(close)
            yield "raw", text[i:j]
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:  # unterminated: the rest of the file is the literal
                yield "str_open", text[i:]
                i = n
            else:
                yield "str", text[i:j + 1]
                i = j + 1
        elif c == "'" and _CHAR_LIT.match(text, i):
            m = _CHAR_LIT.match(text, i)
            yield "char", m.group(0)
            i = m.end()
        else:
            yield "code", c
            i += 1


def _blank(seg):
    return re.sub(r"[^\n]", " ", seg)


def mask_rust(text):
    """Blank comments and the contents of string/char literals; newlines and length are kept."""
    out = []
    for kind, seg in _rust_segments(text):
        if kind in ("line", "block", "raw"):
            out.append(_blank(seg))
        elif kind == "str":
            out.append('"' + _blank(seg[1:-1]) + '"')
        elif kind == "str_open":
            out.append('"' + _blank(seg[1:]))
        elif kind == "char":
            out.append("'" + _blank(seg[1:-1]) + "'")
        else:
            out.append(seg)
    return "".join(out)


def strip_rust_comments(text):
    """Remove // and (nested) /* */ comments, keeping every newline (so line numbers hold) and every string, raw
    string, byte string and char literal whole. A block comment leaves one space, as it separates tokens."""
    out = []
    for kind, seg in _rust_segments(text):
        if kind == "line":
            continue
        out.append(" " + "\n" * seg.count("\n") if kind == "block" else seg)
    return "".join(out)


def _match_close(code, open_idx, pair="()"):
    depth = 0
    for i in range(open_idx, len(code)):
        if code[i] == pair[0]:
            depth += 1
        elif code[i] == pair[1]:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _call_arg(code, open_paren):
    end = _match_close(code, open_paren)
    return None if end < 0 else code[open_paren + 1:end]


def _strip_outer_parens(a):
    a = a.strip()
    while a.startswith("(") and a.endswith(")") and _match_close(a, 0) == len(a) - 1:
        a = a[1:-1].strip()
    return a


def _depth0(expr):
    """The text of expr with everything inside (), [] and {} removed, and turbofish `::<..>` too."""
    out, depth, i = [], 0, 0
    while i < len(expr):
        c = expr[i]
        if expr.startswith("::<", i):
            j, d = i + 2, 0
            while j < len(expr):
                if expr[j] == "<":
                    d += 1
                elif expr[j] == ">":
                    d -= 1
                    if d == 0:
                        break
                j += 1
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0:
            out.append(c)
        i += 1
    return "".join(out)


def _is_rawmode_cast(expr):
    """True when expr is a direct `<operand> as RawMode` (cast of the whole expression)."""
    a = _strip_outer_parens(expr)
    m = re.search(r"\bas\s+%s$" % _RAWMODE_TYPE, a)
    if not m or not a[:m.start()].strip():
        return False
    operand = _depth0(a[:m.start()]).strip()
    operand = re.sub(r"^[-!*&\s]+", "", operand)
    return re.search(r"[-+*/%&|^<>=]", operand) is None


def _type_status(t):
    t = " ".join(t.split())
    if re.fullmatch(_RAWMODE_TYPE, t):
        return True, "rawmode_binding"
    if _INT_TYPE.fullmatch(t):
        return False, "fixed_width_integer"
    return False, "unproven_width"


def _init_status(expr):
    e = expr.strip()
    if _is_rawmode_cast(e) or re.fullmatch(r"0o[0-7_]+|\d[\d_]*", e):
        return True, "rawmode_binding"
    return False, "unproven_width"


def _binding_events(scope, ident):
    """(position, ok, reason, is_assignment) for every binder or re-assignment of ident in scope."""
    i = re.escape(ident)
    word = re.compile(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % i)
    events = []
    brace = scope.find("{")
    sig = scope if brace < 0 else scope[:brace]
    for m in re.finditer(r"(?<![A-Za-z0-9_.])%s\s*:\s*(?!:)([^,)=;{}|]+)" % i, sig):
        ok, why = _type_status(m.group(1))
        events.append((m.start(), ok, why, False))
    simple = re.compile(r"(?:mut\s+)?%s\s*(?::\s*(.+?))?\s*$" % i, re.S)
    for m in re.finditer(r"\blet\s+([^=;]*)(=(?!=)|;)", scope):
        pat = m.group(1)
        if not word.search(pat):
            continue
        s = simple.fullmatch(pat.strip()) if pat.strip() else None
        if s is None:
            events.append((m.start(), False, "ambiguous_binding", False))
        elif s.group(1):
            ok, why = _type_status(s.group(1))
            events.append((m.start(), ok, why, False))
        elif m.group(2) == ";":
            events.append((m.start(), False, "unproven_width", False))
        else:
            end = scope.find(";", m.end())
            ok, why = _init_status(scope[m.end():len(scope) if end < 0 else end])
            events.append((m.start(), ok, why, False))
    for m in re.finditer(r"(?<![A-Za-z0-9_.])%s\s*=(?![=>])" % i, scope):
        if re.search(r"\blet\s+(?:mut\s+)?$", scope[:m.start()]):
            continue  # the `let` itself, handled above
        end = scope.find(";", m.end())
        ok, why = _init_status(scope[m.end():len(scope) if end < 0 else end])
        events.append((m.start(), ok, "rawmode_binding" if ok else "reassigned_" + why, True))
    for m in re.finditer(r"[(\[]([^()\[\];{}=]*)[)\]]\s*=(?![=>])", scope):
        seg = max(scope.rfind(d, 0, m.start()) for d in ("{", "}", ";"))
        if word.search(m.group(1)) and not re.search(r"\blet\b", scope[seg + 1:m.start()]):
            events.append((m.start(), False, "reassigned_ambiguous_binding", True))  # destructuring assignment
    for m in re.finditer(r"\bfor\s+([^{;]*?)\s+in\b", scope):
        if word.search(m.group(1)):
            events.append((m.start(), False, "ambiguous_binding", False))
    for m in re.finditer(r"\|([^|{};]*)\|", scope):
        if word.search(m.group(1)):
            events.append((m.start(), False, "ambiguous_binding", False))
    for m in re.finditer(r"=>", scope):
        start = max(scope.rfind(d, 0, m.start()) for d in ("{", "}", ";", "=>"))
        if word.search(scope[start + 1:m.start()]):
            events.append((m.start(), False, "ambiguous_binding", False))
    return sorted(events)


def _ident_status(code, scope, ident):
    events = _binding_events(scope, ident)
    if events:
        # The latest binder fixes the binding's type; every re-assignment after it must keep that type.
        first = max((n for n, e in enumerate(events) if not e[3]), default=0)
        for _pos, ok, why, _assign in events[first:]:
            if not ok:
                return ok, why
        return events[-1][1], events[-1][2]
    m = re.search(r"\b(?:const|static)\s+(?:mut\s+)?%s\s*:\s*([^=;]+?)\s*=" % re.escape(ident), code)
    if m:
        ok, why = _type_status(m.group(1))
        return ok, "rawmode_const" if ok else why
    return False, "unproven_width"


def _rustix_mode_names(code):
    """(local names bound to rustix's Mode, True when a `use rustix` brings in Mode or a glob)."""
    names, imported = set(), False
    for m in re.finditer(r"\buse\s+(?:::)?rustix\b([^;]*);", code):
        tree = m.group(1)
        if "*" in tree:
            imported = True
            names.add("Mode")
        for a in re.finditer(r"(?<![A-Za-z0-9_])Mode\b(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?", tree):
            imported = True
            names.add(a.group(1) or "Mode")
    return names, imported


def scan_raw_mode_text(path, text):
    code = mask_rust(text)
    if not re.search(r"(?<![A-Za-z0-9_])(?:rustix|RawMode)(?![A-Za-z0-9_])", code):
        return []
    names, imported = _rustix_mode_names(code)
    local_mode = re.search(r"\b(?:enum|struct|union|type|trait)\s+Mode\b", code) is not None
    if imported or not local_mode:
        names.add("Mode")
    calls = []
    for m in _RAW_CALL.finditer(code):
        n, qualified = m.group("n"), bool(m.group("q").strip())
        if n == "Mode" and qualified:
            first = m.group("q").split("::")[0].strip()
            if local_mode and not imported and first in ("self", "super", "crate"):
                continue
        elif n not in names:
            continue
        paren = m.end() - 1
        arg = _call_arg(code, paren)
        line = code.count("\n", 0, m.start("n")) + 1
        ok, reason = False, "unproven_width"
        if arg is None:
            reason = "unparsed"
        else:
            a = _strip_outer_parens(arg)
            if re.fullmatch(r"0o[0-7_]+|\d[\d_]*", a):
                ok, reason = True, "literal"
            elif _is_rawmode_cast(a):
                ok, reason = True, "cast_to_rawmode"
            elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a):
                starts = [x.start() for x in re.finditer(r"\bfn\s+[A-Za-z_]", code[:m.start()])]
                scope = code[starts[-1] if starts else 0:m.start()]
                ok, reason = _ident_status(code, scope, a)
        calls.append({"file": path, "line": line, "call": m.group("c"), "ok": ok, "reason": reason})
    return calls


def scan_raw_mode(tree, files):
    hits = []
    for f in files:
        if not f.endswith(".rs"):
            continue
        data = tree.read_bytes(f)
        if data is None or (b"rustix" not in data and b"RawMode" not in data):
            continue
        hits.extend(scan_raw_mode_text(f, data.decode("utf-8", "replace")))
    hits.sort(key=lambda c: (c["file"], c["line"], c["call"]))
    return hits


# ---------------------------------------------------------------------------- secrets vocabulary
def _kernel_probe_files(tree, files):
    out = []
    for f in files:
        if f.startswith("shared/kernel/tests/") and f.endswith(".rs"):
            t = read_text(tree, f)
            if t and ("names_a_secret_key" in t or "names_a_secret_name" in t):
                out.append((f, t))
    return out


def extract_secrets(tree, files):
    """The secrets piece, {"present": False} before the structured-key rule existed, or None when the file is
    missing or its arrays are in no known layout (both fail closed at the caller)."""
    text = read_text(tree, SECRETS_RS)
    if text is None:
        return None
    code = strip_rust_comments(text)
    head = code.split("#[cfg(test)]", 1)[0]
    defs = {}
    for name in VOCAB_ARRAYS:
        defs[name] = [_string_literals(m.group(1)) for m in
                      re.finditer(r"\bconst\s+%s\s*:\s*\[[^\]]*\]\s*=\s*\[(.*?)\];" % name, head, re.S)]
    bodies = []
    for fn in SPLITTER_FNS:
        b = _fn_body(head, fn)
        if b is not None:
            bodies.append(fn + ":" + _normalize_code(b))
    if not any(b.startswith("names_a_secret_key:") for b in bodies):
        return {"present": False}
    counts = {name: len(v) for name, v in defs.items()}
    if all(c == 1 for c in counts.values()):
        layout = "arrays4"
        by_array = {name: sorted(set(defs[name][0])) for name in VOCAB_ARRAYS}
    elif counts == {"SECRET_WORDS": 0, "SECRET_ENDINGS": 0, "LONG": 2, "SHORT": 2}:
        layout = "legacy_local_arrays"
        by_array = {"%s#%d" % (name, i + 1): sorted(set(defs[name][i])) for name in ("LONG", "SHORT") for i in range(2)}
    else:
        return {"present": True, "layout": None, "counts": counts}
    literals = set()
    probe_texts = _kernel_probe_files(tree, files)
    test_mod = code.split("#[cfg(test)]", 1)[1] if "#[cfg(test)]" in code else ""
    for _f, t in probe_texts + [("secrets.rs#test", test_mod)]:
        for lit in _string_literals(strip_rust_comments(t)):
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", lit):
                literals.add(lit)
    manifest = {
        "must_be_secret": [{"key": k, "pinned": k in literals} for k in MONOTONICITY_MUST_BE_SECRET],
        "must_not_be_secret": [{"key": k, "pinned": k in literals} for k in MONOTONICITY_MUST_NOT_BE_SECRET],
    }
    return {
        "present": True,
        "layout": layout,
        "counts": counts,
        "vocabulary_by_array": by_array,
        "splitter_digest": sha256_text("\n".join(sorted(bodies))),
        "probe_literals": sorted(literals),
        "probe_manifest": manifest,
    }


def secrets_structure(sec):
    """Single-tree rule: the current tree must hold the arrays4 layout with four non-empty arrays."""
    if sec is None:
        return [_f("SECRETS_STRUCTURE_INVALID", "secrets_structure", reason="missing", file=SECRETS_RS)]
    if not sec["present"]:
        return [_f("SECRETS_STRUCTURE_INVALID", "secrets_structure", reason="key_rule_missing", file=SECRETS_RS)]
    if sec["layout"] is None:
        return [_f("SECRETS_STRUCTURE_INVALID", "secrets_structure", reason="array_count", counts=sec["counts"])]
    if sec["layout"] != "arrays4":
        return [_f("SECRETS_STRUCTURE_INVALID", "secrets_structure", reason="layout_not_arrays4",
                   layout=sec["layout"])]
    empty = [a for a in VOCAB_ARRAYS if not sec["vocabulary_by_array"][a]]
    if empty:
        return [_f("SECRETS_STRUCTURE_INVALID", "secrets_structure", reason="array_empty", arrays=empty)]
    return []


def _pinnable(sec):
    return isinstance(sec, dict) and (not sec["present"] or sec["layout"] in SECRETS_LAYOUTS)


def secrets_monotonicity(ref, cand):
    """Cross-ref rule: the candidate's vocabulary, probe pins and splitter against the base (work #310 r_secrets)."""
    if not _pinnable(ref):
        return [_f("REFERENCE_NOT_PINNABLE", "reference", reason="secrets_vocabulary_unreadable")]
    if not ref["present"]:
        return []  # the structured-key rule postdates the base: nothing to compare
    if cand is None or not cand["present"]:
        return [_f("SECRETS_MONOTONICITY_REGRESSION", "secrets", reason="structured_key_rule_removed")]
    if cand["layout"] is None:
        return []  # unreadable candidate arrays: already SECRETS_STRUCTURE_INVALID, nothing comparable
    out = []
    by_ref, by_cand = ref["vocabulary_by_array"], cand["vocabulary_by_array"]
    if ref["layout"] == cand["layout"]:
        for array in SECRETS_LAYOUTS[ref["layout"]]:  # each array on its own: a union hides a removal
            lost = sorted(set(by_ref[array]) - set(by_cand[array]))
            if lost:
                out.append(_f("SECRETS_MONOTONICITY_REGRESSION", "secrets", reason="vocabulary_shrank", array=array,
                              removed=lost))
    elif ref["layout"] == "legacy_local_arrays" and cand["layout"] == "arrays4":
        for legacy, new in LEGACY_UPGRADE_ROLES:
            lost = sorted({w for a in legacy for w in by_ref[a]} - {w for a in new for w in by_cand[a]})
            if lost:
                out.append(_f("SECRETS_MONOTONICITY_REGRESSION", "secrets", reason="vocabulary_shrank",
                              array="|".join(new), reference_array="|".join(legacy), removed=lost))
    else:
        out.append(_f("SECRETS_MONOTONICITY_REGRESSION", "secrets", reason="layout_downgraded",
                      reference_layout=ref["layout"], candidate_layout=cand["layout"]))
    lost_pins = sorted(set(ref["probe_literals"]) - set(cand["probe_literals"]))
    if lost_pins:
        out.append(_f("SECRETS_MONOTONICITY_REGRESSION", "secrets", reason="probe_pins_removed", removed=lost_pins))
    if ref["splitter_digest"] != cand["splitter_digest"]:
        lit = set(cand["probe_literals"])
        man = ref["probe_manifest"]
        unpinned = sorted(p["key"] for p in man["must_be_secret"] + man["must_not_be_secret"] if p["key"] not in lit)
        if unpinned:
            out.append(_f("SECRETS_MONOTONICITY_REGRESSION", "secrets", reason="splitter_changed_without_probe_pins",
                          unpinned=unpinned))
    return out


# ---------------------------------------------------------------------------- the check
def check_tree(root, base_rev=None):
    """The report for the working tree under root. base_rev: an explicit base (an error when unreadable), else
    origin/main when root is a git checkout that has it, else no cross-ref. Raises ToolError."""
    tree = FsTree(root)
    files = tree.files()
    findings = []
    is_git = git_toplevel_is(tree.root)
    base_label, base_commit = None, None
    if base_rev is not None:
        commit = resolve_commit(tree.root, base_rev) if is_git else None
        if commit is None:
            raise ToolError("GIT_ERROR")
        base_label, base_commit = "--base", commit
    elif is_git:
        commit = resolve_commit(tree.root, "origin/main")
        if commit is not None:
            base_label, base_commit = "origin/main", commit

    current, pairs = doc_citations(tree, files)
    findings += [_f("DEAD_ARCH_PATH", "dead_paths", doc=d["doc"], path=d["path"]) for d in dead_citations(files, pairs)]

    stability = extract_stability(tree)
    if stability is None:
        findings.append(_f("CONTRACT_EXTRACTION_FAILED", "extraction", piece="stability"))
    elif not stability["readme_agrees"]:
        findings.append(_f("STABILITY_COUNT_DRIFT", "stability_count", counted=stability["claim"],
                           readme_claims=stability["readme_claims"]))

    calls = scan_raw_mode(tree, files)
    findings += [_f("RAW_MODE_PORTABILITY", "raw_mode", file=c["file"], line=c["line"], call=c["call"],
                    reason=c["reason"]) for c in calls if not c["ok"]]

    secrets = extract_secrets(tree, files)
    findings += secrets_structure(secrets)
    if base_commit is not None:
        base = GitTree(tree.root, base_commit)
        findings += secrets_monotonicity(extract_secrets(base, base.files()), secrets)

    findings.sort(key=lambda f: (f["code"], sorted((k, str(v)) for k, v in f["detail"].items())))
    return {
        "verdict": "DRIFT" if findings else "PASS",
        "mode": "git" if is_git else "archive",
        "base": {"label": base_label, "commit12": base_commit[:12] if base_commit else None},
        "findings": findings,
        "summary": {
            "docs_current": len(current),
            "cited": len(pairs),
            "stability": stability["claim"] if stability else None,
            "raw_mode_calls": len(calls),
            "secrets_layout": secrets.get("layout") if secrets and secrets["present"] else None,
            "secrets_words": {a: len(w) for a, w in sorted(secrets["vocabulary_by_array"].items())}
            if secrets and secrets.get("vocabulary_by_array") else None,
        },
    }


def render(report):
    s, b = report["summary"], report["base"]
    if b["label"] is None:
        base = "base: none (cross-ref checks not run: no --base and no origin/main; single-tree checks only)"
    else:
        base = "base: %s %s (secrets monotonicity checked)" % (b["label"], b["commit12"])
    words = s["secrets_words"]
    lines = [
        "check-drift: mode %s, %s" % (report["mode"], base),
        "check-drift: %d current docs, %d cited paths; README claim %s; %d rustix Mode call(s); secrets layout %s%s"
        % (s["docs_current"], s["cited"], s["stability"] or "unread", s["raw_mode_calls"], s["secrets_layout"] or "unread",
           "" if not words else " (" + ", ".join("%s %d" % (a, n) for a, n in words.items()) + ")"),
    ]
    for f in report["findings"]:
        detail = " ".join("%s=%s" % (k, ",".join(v) if isinstance(v, list) else v)
                          for k, v in sorted(f["detail"].items()) if not isinstance(v, dict))
        lines.append("FAIL %s %s" % (f["code"], detail))
    if report["verdict"] == "PASS":
        lines.append(MARKER_PASS)
    else:
        lines.append("%s (%d finding(s))" % (MARKER_DRIFT, len(report["findings"])))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------- CLI
def write_error(code):
    sys.stderr.write("error: %s\n" % code)


class SafeArgumentParser(argparse.ArgumentParser):
    """argparse that never echoes argv: every usage problem is one fixed line and exit 2; no abbreviations."""

    def __init__(self, *args, **kwargs):
        kwargs["allow_abbrev"] = False
        kwargs["add_help"] = False
        super().__init__(*args, **kwargs)

    def error(self, message):
        raise SystemExit(EXIT_ERROR)

    def exit(self, status=0, message=None):
        raise SystemExit(EXIT_ERROR)


def _duplicate_option(argv):
    for opt in OPTIONS:
        if sum(1 for a in argv if a == opt or a.startswith(opt + "=")) > 1:
            return True
    return False


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = SafeArgumentParser(prog="check-drift.py")
    parser.add_argument("--root", metavar="DIR")
    parser.add_argument("--base", metavar="REV")
    try:
        if _duplicate_option(argv):
            raise SystemExit(EXIT_ERROR)
        args = parser.parse_args(argv)
        if (args.root is not None and args.root == "") or (args.base is not None and args.base == ""):
            raise SystemExit(EXIT_ERROR)
    except SystemExit:
        write_error("USAGE_ERROR")
        return EXIT_ERROR
    root = args.root if args.root is not None else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        report = check_tree(root, base_rev=args.base)
    except ToolError as e:
        write_error(e.code)
        return EXIT_ERROR
    except Exception:
        write_error("INTERNAL_ERROR")
        return EXIT_ERROR
    sys.stdout.write(render(report))
    return EXIT_PASS if report["verdict"] == "PASS" else EXIT_DRIFT


if __name__ == "__main__":
    sys.exit(main())
