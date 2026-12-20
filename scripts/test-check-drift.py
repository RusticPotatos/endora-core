#!/usr/bin/env python3
"""Self-test for scripts/check-drift.py (work #329).

Every check must fail closed on a planted broken input, and a clean tree must pass: a synthetic tree, the same
tree as a git repository with an origin/main, the same tree as an archive without .git, and this checkout.

    python3 scripts/test-check-drift.py      prints "check-drift tests passed" and exits 0, else exits 1

Standard library only. Writes only under a temporary directory and never writes bytecode. git is used to build
the throwaway repositories (with the global and system git config switched off); nothing is fetched.
"""
import sys

sys.dont_write_bytecode = True

import contextlib  # noqa: E402
import importlib.util  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SUT = os.path.join(HERE, "check-drift.py")
CHECKOUT = os.path.dirname(HERE)
MARKER = "drift check: PASS"


def _load():
    spec = importlib.util.spec_from_file_location("check_drift", SUT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cd = _load()

# ---------------------------------------------------------------------------- a small, clean endora-core shape
MUST = ("API_KEYs", "SSH_KEYs", "TLS_KEYs", "DB_SECRETs", "USER_COOKIEs", "TOKENs_extra", "PASSWORDs_list",
        "SESSIONId_extra", "SESSIONId_v2", "PASSword_extra", "CREDENTIALs_map")
MUST_NOT = ("IDs", "URLs", "API_URLs", "HTTPs")


def _rs_list(words):
    return ", ".join('"%s"' % w for w in words)


def secrets_arrays4(long=("password", "secret"), short=("pass", "pwd"), words=("token", "password", "credential"),
                    endings=("key", "cookie"), drop_secret_words=False):
    words_line = "" if drop_secret_words else "const SECRET_WORDS: [&str; %d] = [%s];\n" % (len(words), _rs_list(words))
    words_use = "false" if drop_secret_words else "SECRET_WORDS.iter().any(|w| lower.contains(w))"
    return (
        "//! Secret-name rules (synthetic fixture).\n"
        "pub fn names_a_secret_name(name: &str) -> bool {\n"
        "    const LONG: [&str; %d] = [%s];\n"
        "    const SHORT: [&str; %d] = [%s];\n"
        "    words_name_a_secret(name, &LONG, &SHORT)\n"
        "}\n\n"
        "fn words_name_a_secret(name: &str, long: &[&str], short: &[&str]) -> bool {\n"
        "    let lower = name.to_ascii_lowercase();\n"
        "    long.iter().any(|w| lower.contains(w)) || short.iter().any(|w| lower == *w)\n"
        "}\n\n"
        "%s"
        "const SECRET_ENDINGS: [&str; %d] = [%s];\n\n"
        "pub fn names_a_secret_key(key: &str) -> bool {\n"
        "    let lower = key.to_ascii_lowercase();\n"
        "    %s || SECRET_ENDINGS.iter().any(|w| lower.ends_with(w))\n"
        "}\n\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn a_key_is_a_secret() {\n"
        "        assert!(super::names_a_secret_key(\"API_KEYs\"));\n"
        "    }\n"
        "}\n"
    ) % (len(long), _rs_list(long), len(short), _rs_list(short), words_line, len(endings), _rs_list(endings),
         words_use)


def secrets_legacy(long1=("password", "secret"), short1=("pass", "pwd"), long2=("token", "password", "credential"),
                   short2=("key", "cookie")):
    """The pre-#322 layout: each rule has its own fn-local LONG and SHORT, no SECRET_WORDS or SECRET_ENDINGS."""
    return (
        "pub fn names_a_secret_name(name: &str) -> bool {\n"
        "    const LONG: [&str; %d] = [%s];\n"
        "    const SHORT: [&str; %d] = [%s];\n"
        "    words_name_a_secret(name, &LONG, &SHORT)\n"
        "}\n\n"
        "fn words_name_a_secret(name: &str, long: &[&str], short: &[&str]) -> bool {\n"
        "    long.iter().any(|w| name.contains(w)) || short.contains(&name)\n"
        "}\n\n"
        "pub fn names_a_secret_key(key: &str) -> bool {\n"
        "    const LONG: [&str; %d] = [%s];\n"
        "    const SHORT: [&str; %d] = [%s];\n"
        "    words_name_a_secret(key, &LONG, &SHORT)\n"
        "}\n"
    ) % (len(long1), _rs_list(long1), len(short1), _rs_list(short1), len(long2), _rs_list(long2), len(short2),
         _rs_list(short2))


def probes(must=MUST, must_not=MUST_NOT):
    return (
        "use endora_kernel::secrets::names_a_secret_key;\n\n"
        "const MUST: [&str; %d] = [%s];\n"
        "const MUST_NOT: [&str; %d] = [%s];\n\n"
        "#[test]\n"
        "fn the_probe_keys_keep_their_answers() {\n"
        "    for k in MUST {\n        assert!(names_a_secret_key(k), \"{k}\");\n    }\n"
        "    for k in MUST_NOT {\n        assert!(!names_a_secret_key(k), \"{k}\");\n    }\n"
        "}\n"
    ) % (len(must), _rs_list(must), len(must_not), _rs_list(must_not))


BENEATH_OK = (
    "use rustix::fs::{Mode, RawMode};\n\n"
    "// A comment that names Mode::from_raw_mode(mode) is never a call.\n"
    "pub fn open_mode(mode: u32) -> Mode {\n"
    "    let note = \"Mode::from_raw_mode(mode)\";\n"
    "    let _ = note;\n"
    "    let bits = (mode & 0o7777) as RawMode;\n"
    "    Mode::from_raw_mode(bits)\n"
    "}\n"
)
BENEATH_U32 = (
    "use rustix::fs::Mode;\n\n"
    "pub fn open_mode(mode: u32) -> Mode {\n"
    "    Mode::from_raw_mode(mode)\n"
    "}\n"
)
BENEATH_REASSIGNED = (
    "use rustix::fs::{Mode, RawMode};\n\n"
    "pub fn open_mode(mode: u32) -> Mode {\n"
    "    let mut bits = (mode & 0o7777) as RawMode;\n"
    "    bits = mode;\n"
    "    Mode::from_raw_mode(bits)\n"
    "}\n"
)
# A file with its own Mode type and no rustix import keeps the name to itself (the terminal client's shape).
TERMINAL_MODE = (
    "pub enum Mode {\n    Plain,\n    Raw,\n}\n\n"
    "pub fn pick(x: u8) -> Mode {\n    Mode::from(x)\n}\n\n"
    "// RawMode is only named here, in a comment.\n"
    "impl From<u8> for Mode {\n    fn from(x: u8) -> Self {\n        if x == 0 { Mode::Plain } else { Mode::Raw }\n    }\n}\n"
)

STABILITY = (
    "Status: CURRENT\n\n"
    "| Interface | Rating |\n"
    "|---|---|\n"
    "| Core::open | FROZEN |\n"
    "| Core::observe | EXPERIMENTAL |\n"
    "| Core::export | EXPERIMENTAL (since 0.2) |\n"
)
README = "Status: CURRENT · interfaces rated in docs/foundation/STABILITY.md (1 FROZEN, 2 EXPERIMENTAL)\n\n# Demo\n"
GUIDE = (
    "Status: CURRENT\n\n"
    "# Guide\n\n"
    "The open path is `domains/foundation/src/infrastructure/beneath.rs`; the smoke run is `scripts/smoke.sh`.\n"
    "A job's own `test.sh` is an example, not a file here.\n\n"
    "```\n`not/cited/inside/a/fence.rs`\n```\n"
)
LEGACY_DOC = "Status: LEGACY\n\nOld text cites `gone/away.rs`, which is fine in a LEGACY doc.\n"


def clean_files():
    return {
        "README.md": README,
        "docs/foundation/STABILITY.md": STABILITY,
        "docs/guide.md": GUIDE,
        "docs/old.md": LEGACY_DOC,
        "domains/foundation/src/infrastructure/beneath.rs": BENEATH_OK,
        "clients/terminal/src/mode.rs": TERMINAL_MODE,
        "scripts/smoke.sh": "#!/bin/sh\necho ok\n",
        "shared/kernel/src/secrets.rs": secrets_arrays4(),
        "shared/kernel/tests/secret_probes.rs": probes(),
    }


def write_tree(root, files):
    for rel, text in files.items():
        path = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


def _git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "John Doe",
                "GIT_AUTHOR_EMAIL": "john@example.com", "GIT_COMMITTER_NAME": "John Doe",
                "GIT_COMMITTER_EMAIL": "john@example.com", "LC_ALL": "C"})
    return env


def git(root, *args):
    p = subprocess.run(["git", "-C", root] + list(args), capture_output=True, env=_git_env(), timeout=60)
    if p.returncode != 0:
        raise AssertionError("git %s failed" % args[0])
    return p.stdout.decode("utf-8", "replace").strip()


def make_repo(root, files, origin_main=True):
    write_tree(root, files)
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    if origin_main:
        git(root, "update-ref", "refs/remotes/origin/main", "HEAD")


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cd.main(argv)
    return code, out.getvalue(), err.getvalue()


def run_cli(argv, timeout=60):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run([sys.executable, "-B", SUT] + argv, capture_output=True, env=env, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def codes(report):
    return sorted({f["code"] for f in report["findings"]})


def reasons(report, code):
    return sorted({f["detail"].get("reason") for f in report["findings"] if f["code"] == code})


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="check-drift-test.")
        self.tmp = os.path.realpath(self._tmp.name)
        self.root = os.path.join(self.tmp, "core")
        os.makedirs(self.root)

    def tearDown(self):
        self._tmp.cleanup()

    def tree(self, **changes):
        files = clean_files()
        for rel, text in changes.items():
            rel = re.sub(r"_(md|rs|sh)$", r".\1", rel.replace("__", "/"))
            if text is None:
                files.pop(rel, None)
            else:
                files[rel] = text
        write_tree(self.root, files)
        return self.root

    def drift(self, root=None, base=None, expect=()):
        report = cd.check_tree(root or self.root, base_rev=base)
        self.assertEqual(report["verdict"], "DRIFT", report)
        for code in expect:
            self.assertIn(code, codes(report), report)
        return report

    def clean(self, root=None, base=None):
        report = cd.check_tree(root or self.root, base_rev=base)
        self.assertEqual(report["verdict"], "PASS", report)
        self.assertEqual(report["findings"], [])
        return report


# ---------------------------------------------------------------------------- single-tree checks
class CleanTree(Base):
    def test_a_clean_archive_tree_passes_and_prints_the_marker(self):
        self.tree()
        code, out, err = run_main(["--root", self.root])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn(MARKER, out)
        self.assertIn("base: none", out)

    def test_the_summary_counts_what_was_read(self):
        report = self.clean(self.tree())
        s = report["summary"]
        self.assertEqual(s["stability"], "1 FROZEN, 2 EXPERIMENTAL")
        self.assertEqual(s["raw_mode_calls"], 1)
        self.assertEqual(s["secrets_layout"], "arrays4")
        self.assertGreaterEqual(s["cited"], 2)


class DeadDocPaths(Base):
    def test_a_dead_path_in_a_current_doc_fails(self):
        self.tree(docs__guide_md=GUIDE + "\nSee `domains/foundation/src/domain/responsibility.rs`.\n")
        r = self.drift(expect=["DEAD_ARCH_PATH"])
        dead = [f["detail"] for f in r["findings"] if f["code"] == "DEAD_ARCH_PATH"]
        self.assertEqual(dead, [{"doc": "docs/guide.md", "path": "domains/foundation/src/domain/responsibility.rs"}])

    def test_a_dead_bare_file_name_fails(self):
        self.tree(docs__guide_md=GUIDE + "\nRun `vanished.sh` first.\n")
        self.drift(expect=["DEAD_ARCH_PATH"])

    def test_a_cited_file_removed_from_the_tree_fails(self):
        self.tree(scripts__smoke_sh=None)
        self.drift(expect=["DEAD_ARCH_PATH"])


class StabilityParity(Base):
    def test_a_readme_count_that_disagrees_fails(self):
        self.tree(README_md=README.replace("2 EXPERIMENTAL", "3 EXPERIMENTAL"))
        r = self.drift(expect=["STABILITY_COUNT_DRIFT"])
        f = [x for x in r["findings"] if x["code"] == "STABILITY_COUNT_DRIFT"][0]["detail"]
        self.assertEqual(f["counted"], "1 FROZEN, 2 EXPERIMENTAL")

    def test_a_second_stale_claim_fails_even_beside_the_right_one(self):
        self.tree(README_md=README + "\nOlder text said 1 FROZEN, 1 EXPERIMENTAL.\n")
        self.drift(expect=["STABILITY_COUNT_DRIFT"])

    def test_the_same_right_claim_twice_fails_too(self):
        self.tree(README_md=README + "\nAgain: 1 FROZEN, 2 EXPERIMENTAL.\n")
        self.drift(expect=["STABILITY_COUNT_DRIFT"])

    def test_a_table_row_added_without_the_readme_fails(self):
        self.tree(docs__foundation__STABILITY_md=STABILITY + "| Core::restore | EXPERIMENTAL |\n")
        self.drift(expect=["STABILITY_COUNT_DRIFT"])

    def test_a_missing_stability_file_fails_closed(self):
        self.tree(docs__foundation__STABILITY_md=None)
        r = self.drift(expect=["CONTRACT_EXTRACTION_FAILED"])
        self.assertIn("stability", [f["detail"].get("piece") for f in r["findings"]])


class RawModePortability(Base):
    def test_a_u32_argument_is_the_322_macos_bug(self):
        self.tree(domains__foundation__src__infrastructure__beneath_rs=BENEATH_U32)
        r = self.drift(expect=["RAW_MODE_PORTABILITY"])
        f = [x["detail"] for x in r["findings"] if x["code"] == "RAW_MODE_PORTABILITY"]
        self.assertEqual(f, [{"file": "domains/foundation/src/infrastructure/beneath.rs", "line": 4,
                              "call": "from_raw_mode", "reason": "fixed_width_integer"}])

    def test_a_mutable_reassignment_after_the_cast_fails(self):
        self.tree(domains__foundation__src__infrastructure__beneath_rs=BENEATH_REASSIGNED)
        r = self.drift(expect=["RAW_MODE_PORTABILITY"])
        self.assertEqual(reasons(r, "RAW_MODE_PORTABILITY"), ["reassigned_unproven_width"])

    def test_a_cast_wrapped_in_a_call_is_not_proven(self):
        self.tree(domains__foundation__src__infrastructure__beneath_rs=BENEATH_OK.replace(
            "Mode::from_raw_mode(bits)", "Mode::from_raw_mode(widen(bits as RawMode))"))
        self.drift(expect=["RAW_MODE_PORTABILITY"])

    def test_a_shadowing_u32_binding_wins_over_the_earlier_cast(self):
        self.tree(domains__foundation__src__infrastructure__beneath_rs=BENEATH_OK.replace(
            "    Mode::from_raw_mode(bits)", "    let bits: u32 = mode;\n    Mode::from_raw_mode(bits)"))
        self.drift(expect=["RAW_MODE_PORTABILITY"])

    def test_the_bug_is_found_in_any_rs_file_not_only_beneath(self):
        self.tree(app__foundation__src__extra_rs=BENEATH_U32)
        self.drift(expect=["RAW_MODE_PORTABILITY"])

    def test_comments_strings_and_a_foreign_mode_type_stay_clean(self):
        report = self.clean(self.tree())
        self.assertEqual(report["summary"]["raw_mode_calls"], 1)


class SecretsStructure(Base):
    def test_a_dropped_secret_words_array_fails(self):
        self.tree(shared__kernel__src__secrets_rs=secrets_arrays4(drop_secret_words=True))
        r = self.drift(expect=["SECRETS_STRUCTURE_INVALID"])
        self.assertEqual(reasons(r, "SECRETS_STRUCTURE_INVALID"), ["array_count"])

    def test_an_empty_array_fails(self):
        for kw in ("long", "short", "words", "endings"):
            with self.subTest(array=kw):
                self.tree(shared__kernel__src__secrets_rs=secrets_arrays4(**{kw: ()}))
                r = self.drift(expect=["SECRETS_STRUCTURE_INVALID"])
                self.assertEqual(reasons(r, "SECRETS_STRUCTURE_INVALID"), ["array_empty"])

    def test_the_legacy_layout_is_refused_on_its_own(self):
        self.tree(shared__kernel__src__secrets_rs=secrets_legacy())
        r = self.drift(expect=["SECRETS_STRUCTURE_INVALID"])
        self.assertEqual(reasons(r, "SECRETS_STRUCTURE_INVALID"), ["layout_not_arrays4"])

    def test_a_missing_secrets_file_fails_closed(self):
        self.tree(shared__kernel__src__secrets_rs=None)
        self.drift(expect=["SECRETS_STRUCTURE_INVALID"])

    def test_a_removed_key_rule_fails_closed(self):
        self.tree(shared__kernel__src__secrets_rs=secrets_arrays4().replace("names_a_secret_key", "names_a_key"))
        self.drift(expect=["SECRETS_STRUCTURE_INVALID"])

    def test_an_array_defined_twice_fails(self):
        self.tree(shared__kernel__src__secrets_rs=secrets_arrays4().replace(
            "const SECRET_ENDINGS", "const SECRET_WORDS: [&str; 1] = [\"x\"];\nconst SECRET_ENDINGS"))
        self.drift(expect=["SECRETS_STRUCTURE_INVALID"])


# ---------------------------------------------------------------------------- cross-ref against a base commit
class CrossRef(Base):
    def test_a_clean_repository_compares_against_origin_main(self):
        make_repo(self.root, clean_files())
        code, out, err = run_main(["--root", self.root])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("base: origin/main", out)
        self.assertIn(MARKER, out)

    def test_a_word_removed_from_one_array_is_caught_through_origin_main(self):
        make_repo(self.root, clean_files())
        write_tree(self.root, {"shared/kernel/src/secrets.rs": secrets_arrays4(short=("pass",))})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION"])
        f = [x["detail"] for x in r["findings"] if x["code"] == "SECRETS_MONOTONICITY_REGRESSION"]
        self.assertEqual(f, [{"reason": "vocabulary_shrank", "array": "SHORT", "removed": ["pwd"]}])
        self.assertEqual(r["base"]["label"], "origin/main")

    def test_a_word_moved_to_an_overlapping_array_is_still_caught(self):
        make_repo(self.root, clean_files())
        # "password" stays in LONG, so a flat union would hide that SECRET_WORDS lost it.
        write_tree(self.root, {"shared/kernel/src/secrets.rs": secrets_arrays4(words=("token", "credential"))})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION"])
        self.assertEqual([f["detail"].get("array") for f in r["findings"]], ["SECRET_WORDS"])

    def test_a_downgrade_to_the_legacy_layout_fails_unconditionally(self):
        make_repo(self.root, clean_files())
        write_tree(self.root, {"shared/kernel/src/secrets.rs": secrets_legacy()})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION", "SECRETS_STRUCTURE_INVALID"])
        self.assertIn("layout_downgraded", reasons(r, "SECRETS_MONOTONICITY_REGRESSION"))
        down = [f["detail"] for f in r["findings"] if f["detail"].get("reason") == "layout_downgraded"][0]
        self.assertEqual((down["reference_layout"], down["candidate_layout"]), ("arrays4", "legacy_local_arrays"))

    def test_a_removed_probe_pin_is_caught(self):
        make_repo(self.root, clean_files())
        write_tree(self.root, {"shared/kernel/tests/secret_probes.rs": probes(must=MUST[:1] + MUST[2:])})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION"])
        self.assertEqual(reasons(r, "SECRETS_MONOTONICITY_REGRESSION"), ["probe_pins_removed"])

    def test_an_explicit_base_is_used_and_an_unknown_one_is_an_error(self):
        make_repo(self.root, clean_files(), origin_main=False)
        write_tree(self.root, {"shared/kernel/src/secrets.rs": secrets_arrays4(long=("password",))})
        r = self.drift(base="HEAD", expect=["SECRETS_MONOTONICITY_REGRESSION"])
        self.assertEqual(r["base"]["label"], "--base")
        code, out, err = run_main(["--root", self.root, "--base", "no-such-ref"])
        self.assertEqual((code, out, err), (2, "", "error: GIT_ERROR\n"))

    def test_the_legacy_to_arrays4_upgrade_is_compared_role_by_role(self):
        make_repo(self.root, dict(clean_files(), **{"shared/kernel/src/secrets.rs": secrets_legacy()}))
        write_tree(self.root, {"shared/kernel/src/secrets.rs": secrets_arrays4()})
        self.clean()
        write_tree(self.root, {"shared/kernel/src/secrets.rs": secrets_arrays4(long=("password",))})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION"])
        f = [x["detail"] for x in r["findings"] if x["code"] == "SECRETS_MONOTONICITY_REGRESSION"][0]
        self.assertEqual((f["array"], f["reference_array"], f["removed"]), ("LONG", "LONG#1", ["secret"]))

    def test_a_repository_without_origin_main_runs_the_single_tree_checks(self):
        make_repo(self.root, clean_files(), origin_main=False)
        report = self.clean()
        self.assertIsNone(report["base"]["label"])
        write_tree(self.root, {"README.md": README.replace("1 FROZEN", "2 FROZEN")})
        self.drift(expect=["STABILITY_COUNT_DRIFT"])

    def test_an_unpinnable_base_fails_closed(self):
        unreadable = secrets_arrays4().replace("#[cfg(test)]", "const LONG: [&str; 1] = [\"x\"];\n\n#[cfg(test)]")
        make_repo(self.root, dict(clean_files(), **{"shared/kernel/src/secrets.rs": unreadable}))
        write_tree(self.root, {"shared/kernel/src/secrets.rs": secrets_arrays4()})
        self.drift(expect=["REFERENCE_NOT_PINNABLE"])


# ---------------------------------------------------------------------------- block comments are not code (B1)
def _swap(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


class StripRustComments(unittest.TestCase):
    """The one comment stripper behind the secrets extraction: // and nested /* */ go, literals stay."""

    def strip(self, text):
        return cd.strip_rust_comments(text)

    def test_line_and_block_comments_go_and_every_newline_stays(self):
        text = "keep1 // gone1\nkeep2 /* gone2\ngone3 */ keep3\n/// gone4\n//! gone5\n/** gone6 */ keep4\n"
        out = self.strip(text)
        for gone in ("gone1", "gone2", "gone3", "gone4", "gone5", "gone6"):
            self.assertNotIn(gone, out)
        for kept in ("keep1", "keep2", "keep3", "keep4"):
            self.assertIn(kept, out)
        self.assertEqual(out.count("\n"), text.count("\n"))

    def test_a_block_comment_nests_and_a_line_comment_inside_it_does_not_end_it(self):
        out = self.strip("keep1 /* gone1 /* gone2 */ gone3 // gone4 */ keep2 /* gone5 // gone6\n gone7 */ keep3")
        self.assertEqual(re.sub(r"\s+", " ", out).strip(), "keep1 keep2 keep3")

    def test_a_block_comment_opener_inside_a_line_comment_opens_nothing(self):
        out = self.strip("keep1 // gone1 /* gone2\nkeep2\nkeep3 */ keep4")
        self.assertIn("keep2", out)
        self.assertIn("keep3", out)

    def test_string_literals_are_left_whole(self):
        text = 'let a = "// keep1 /* keep2 */"; let b = "\\"/* keep3"; /* gone1 */ let c = "keep4";'
        out = self.strip(text)
        self.assertIn('"// keep1 /* keep2 */"', out)
        self.assertIn('"\\"/* keep3"', out)
        self.assertIn('"keep4"', out)
        self.assertNotIn("gone1", out)

    def test_raw_and_byte_strings_are_left_whole(self):
        text = ('let a = r#"/* keep1 "q" */"#; /* gone1 */ let b = br##"// keep2 "#"##; let c = b"/* keep3";'
                ' let d = r"// keep4"; // gone2\n')
        out = self.strip(text)
        for kept in ('r#"/* keep1 "q" */"#', 'br##"// keep2 "#"##', 'b"/* keep3"', 'r"// keep4"'):
            self.assertIn(kept, out)
        for gone in ("gone1", "gone2"):
            self.assertNotIn(gone, out)

    def test_a_char_literal_never_opens_a_string_and_a_lifetime_is_not_a_char(self):
        text = "let q = '\"'; /* gone1 */ let s = \"keep1\"; let e = '\\''; /* gone2 */\nfn f<'a>(x: &'a str) -> &'a str { x } // gone3\n"
        out = self.strip(text)
        self.assertIn('"keep1"', out)
        self.assertIn("'\"'", out)
        self.assertIn("fn f<'a>(x: &'a str) -> &'a str { x }", out)
        for gone in ("gone1", "gone2", "gone3"):
            self.assertNotIn(gone, out)

    def test_an_unterminated_block_comment_runs_to_the_end_and_an_unterminated_string_too(self):
        self.assertEqual(self.strip("keep1 /* gone1 \"gone2\"").strip(), "keep1")
        self.assertEqual(self.strip('keep1 "open /* kept2'), 'keep1 "open /* kept2')

    def test_the_masker_still_blanks_what_the_shared_lexer_splits(self):
        text = 'a /* b */ "c /* d */" r#"e // f"# \'g\' // h\n'
        masked = cd.mask_rust(text)
        self.assertEqual(len(masked), len(text))
        self.assertEqual(masked.count("\n"), 1)
        self.assertNotIn("b", masked.replace("a", ""))  # comment and literal contents are blanked, shape kept
        self.assertEqual(masked.split("\n")[0].replace(" ", ""), 'a""\'\'')


class BlockComments(Base):
    """B1 (REVIEW-NEON-R329): a word or probe pin inside a /* */ comment is not a word or a pin."""

    WORDS = '"token", "password", "credential"'

    def secrets_with(self, words_literal):
        return _swap(secrets_arrays4(), self.WORDS, words_literal)

    def test_repro1_a_block_commented_word_is_a_removed_word(self):
        make_repo(self.root, clean_files())
        write_tree(self.root, {"shared/kernel/src/secrets.rs":
                               self.secrets_with('"token", /* "password", */ "credential"')})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION"])
        f = [x["detail"] for x in r["findings"] if x["code"] == "SECRETS_MONOTONICITY_REGRESSION"]
        self.assertEqual(f, [{"reason": "vocabulary_shrank", "array": "SECRET_WORDS", "removed": ["password"]}])
        code, out, err = run_main(["--root", self.root])
        self.assertEqual((code, err), (1, ""))
        self.assertNotIn(MARKER, out)

    def test_repro2_an_array_emptied_by_a_block_comment_is_empty(self):
        for label, text in (("one line", self.secrets_with("/* %s */" % self.WORDS)),
                            ("many lines", self.secrets_with("/*\n    \"token\",\n    \"password\",\n    \"credential\",\n*/"))):
            with self.subTest(comment=label):
                self.tree(shared__kernel__src__secrets_rs=text)
                r = self.drift(expect=["SECRETS_STRUCTURE_INVALID"])
                self.assertEqual(reasons(r, "SECRETS_STRUCTURE_INVALID"), ["array_empty"])
                self.assertEqual([f["detail"]["arrays"] for f in r["findings"]], [["SECRET_WORDS"]])

    def test_repro2_in_a_repository_both_gates_close(self):
        make_repo(self.root, clean_files())
        write_tree(self.root, {"shared/kernel/src/secrets.rs": self.secrets_with("/* %s */" % self.WORDS)})
        r = self.drift(expect=["SECRETS_STRUCTURE_INVALID", "SECRETS_MONOTONICITY_REGRESSION"])
        self.assertEqual(reasons(r, "SECRETS_STRUCTURE_INVALID"), ["array_empty"])
        lost = [f["detail"]["removed"] for f in r["findings"] if f["code"] == "SECRETS_MONOTONICITY_REGRESSION"]
        self.assertEqual(lost, [["credential", "password", "token"]])

    def test_repro3_a_block_commented_probe_pin_is_a_removed_pin(self):
        make_repo(self.root, clean_files())
        write_tree(self.root, {"shared/kernel/tests/secret_probes.rs":
                               _swap(probes(), '"SSH_KEYs", ', '/* "SSH_KEYs", */ ')})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION"])
        f = [x["detail"] for x in r["findings"] if x["code"] == "SECRETS_MONOTONICITY_REGRESSION"]
        self.assertEqual(f, [{"reason": "probe_pins_removed", "removed": ["SSH_KEYs"]}])

    def test_a_whole_probe_table_block_commented_removes_its_pins(self):
        make_repo(self.root, clean_files())
        table = _rs_list(MUST)
        write_tree(self.root, {"shared/kernel/tests/secret_probes.rs": _swap(probes(), table, "/* %s */" % table)})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION"])
        removed = [f["detail"]["removed"] for f in r["findings"] if f["detail"].get("reason") == "probe_pins_removed"]
        self.assertEqual(len(removed), 1)
        self.assertIn("SSH_KEYs", removed[0])

    def test_a_block_commented_pin_in_the_secrets_test_module_is_not_a_pin_either(self):
        make_repo(self.root, clean_files())
        write_tree(self.root, {"shared/kernel/tests/secret_probes.rs": probes(must=MUST[1:]),
                               "shared/kernel/src/secrets.rs": _swap(
                                   secrets_arrays4(), 'names_a_secret_key("API_KEYs")',
                                   '/* names_a_secret_key("API_KEYs") */ true')})
        r = self.drift(expect=["SECRETS_MONOTONICITY_REGRESSION"])
        self.assertEqual(reasons(r, "SECRETS_MONOTONICITY_REGRESSION"), ["probe_pins_removed"])

    def test_comment_syntax_inside_a_string_or_a_line_comment_is_not_a_block_comment(self):
        words = '"token", "/*", "password", "credential"'
        text = _swap(secrets_arrays4(), self.WORDS, words)
        text = text.replace("pub fn names_a_secret_key", "// a line comment that opens /* nothing\npub fn names_a_secret_key")
        text += "/* a real comment, closed here */\n"
        self.tree(shared__kernel__src__secrets_rs=text)
        report = self.clean()
        self.assertEqual(report["findings"], [])

    def test_a_block_comment_in_a_splitter_changes_nothing_in_its_digest(self):
        plain = os.path.join(self.tmp, "plain")
        noted = os.path.join(self.tmp, "noted")
        write_tree(plain, clean_files())
        write_tree(noted, dict(clean_files(), **{"shared/kernel/src/secrets.rs": _swap(
            secrets_arrays4(), "    let lower = key.to_ascii_lowercase();\n",
            "    /* a note with a } and a { in it */\n    let lower = key.to_ascii_lowercase(); /* and one more */\n")}))
        digests = []
        for root in (plain, noted):
            tree = cd.FsTree(root)
            digests.append(cd.extract_secrets(tree, tree.files())["splitter_digest"])
        self.assertEqual(digests[0], digests[1])


# ---------------------------------------------------------------------------- archive-safe mode (#310 N4)
class ArchiveMode(Base):
    def test_an_archive_copy_without_git_passes_and_still_enforces(self):
        make_repo(self.root, clean_files())
        archive = os.path.join(self.tmp, "archive")
        shutil.copytree(self.root, archive, ignore=shutil.ignore_patterns(".git"))
        self.assertFalse(os.path.exists(os.path.join(archive, ".git")))
        code, out, err = run_main(["--root", archive])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("base: none", out)
        self.assertIn(MARKER, out)
        write_tree(archive, {"domains/foundation/src/infrastructure/beneath.rs": BENEATH_U32,
                             "docs/guide.md": GUIDE + "\n`gone.rs`\n",
                             "README.md": README + "\n9 FROZEN, 9 EXPERIMENTAL\n",
                             "shared/kernel/src/secrets.rs": secrets_arrays4(drop_secret_words=True)})
        code, out, err = run_main(["--root", archive])
        self.assertEqual((code, err), (1, ""))
        self.assertNotIn(MARKER, out)
        r = self.drift(archive, expect=["RAW_MODE_PORTABILITY", "DEAD_ARCH_PATH", "STABILITY_COUNT_DRIFT",
                                        "SECRETS_STRUCTURE_INVALID"])
        self.assertNotIn("SECRETS_MONOTONICITY_REGRESSION", codes(r))

    def test_an_archive_inside_another_repository_never_reads_that_repository(self):
        make_repo(self.tmp, {"unrelated.txt": "x\n"})
        inner = os.path.join(self.tmp, "nested")
        write_tree(inner, clean_files())
        report = self.clean(inner)
        self.assertIsNone(report["base"]["label"])
        code, out, err = run_main(["--root", inner, "--base", "HEAD"])
        self.assertEqual((code, out, err), (2, "", "error: GIT_ERROR\n"))

    def test_a_base_asked_for_in_an_archive_is_an_error_not_a_skip(self):
        self.tree()
        code, out, err = run_main(["--root", self.root, "--base", "origin/main"])
        self.assertEqual((code, out, err), (2, "", "error: GIT_ERROR\n"))


# ---------------------------------------------------------------------------- a symlinked .git is never followed (B2)
class DotGit(Base):
    def external(self, files=None):
        ext = os.path.join(self.tmp, "external")
        make_repo(ext, clean_files() if files is None else files)
        return ext

    def victim(self, **words):
        victim = os.path.join(self.tmp, "victim")
        write_tree(victim, dict(clean_files(), **{"shared/kernel/src/secrets.rs": secrets_arrays4(**words)}))
        return victim

    def test_repro_a_symlinked_dot_git_is_an_io_error_for_both_the_default_and_an_explicit_base(self):
        ext = self.external()
        victim = self.victim()
        os.symlink(os.path.join(ext, ".git"), os.path.join(victim, ".git"))
        for argv in (["--root", victim], ["--root", victim, "--base", "HEAD"], ["--root", victim, "--base", "origin/main"]):
            with self.subTest(argv=argv[2:]):
                self.assertEqual(run_main(argv), (2, "", "error: IO_ERROR\n"))
                self.assertEqual(run_cli(argv)[0::2], (2, "error: IO_ERROR\n"))

    def test_repro_a_trimmed_vocabulary_cannot_hide_behind_a_foreign_older_origin_main(self):
        older = secrets_arrays4().replace("names_a_secret_key", "names_a_key")  # predates the structured-key rule
        ext = self.external(dict(clean_files(), **{"shared/kernel/src/secrets.rs": older}))
        victim = self.victim(words=("token", "credential"))  # "password" dropped from SECRET_WORDS
        self.assertEqual(cd.check_tree(victim)["verdict"], "PASS")  # the archive-mode rules alone cannot see it
        os.symlink(os.path.join(ext, ".git"), os.path.join(victim, ".git"))
        self.assertEqual(run_main(["--root", victim]), (2, "", "error: IO_ERROR\n"))

    def test_a_dangling_or_file_valued_dot_git_symlink_is_refused_too(self):
        victim = self.victim()
        gitlink = os.path.join(victim, ".git")
        target = os.path.join(self.tmp, "target.txt")
        write_tree(self.tmp, {"target.txt": "gitdir: nowhere\n"})
        for label, dest in (("dangling", os.path.join(self.tmp, "no-such-dir")), ("file", target)):
            with self.subTest(target=label):
                os.symlink(dest, gitlink)
                try:
                    self.assertEqual(run_main(["--root", victim]), (2, "", "error: IO_ERROR\n"))
                finally:
                    os.unlink(gitlink)

    def test_a_real_dot_git_directory_and_a_linked_worktree_dot_git_file_still_run_in_git_mode(self):
        make_repo(self.root, clean_files())
        self.assertTrue(os.path.isdir(os.path.join(self.root, ".git")))
        wt = os.path.join(self.tmp, "wt")
        git(self.root, "worktree", "add", "-q", "-b", "wt-branch", wt)
        self.assertTrue(os.path.isfile(os.path.join(wt, ".git")))
        self.assertFalse(os.path.islink(os.path.join(wt, ".git")))
        for root in (self.root, wt):
            with self.subTest(root=os.path.basename(root)):
                code, out, err = run_main(["--root", root])
                self.assertEqual((code, err), (0, ""), out)
                self.assertIn("mode git", out)
                self.assertIn("base: origin/main", out)
                self.assertIn(MARKER, out)

    def test_an_archive_without_dot_git_is_still_archive_mode(self):
        self.tree()
        code, out, err = run_main(["--root", self.root])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("mode archive", out)


# ---------------------------------------------------------------------------- inputs and CLI hygiene
class Inputs(Base):
    def test_a_fifo_is_never_waited_on(self):
        self.tree(docs__foundation__STABILITY_md=None)
        os.makedirs(os.path.join(self.root, "docs", "foundation"), exist_ok=True)
        os.mkfifo(os.path.join(self.root, "docs", "foundation", "STABILITY.md"))
        code, out, err = run_cli(["--root", self.root], timeout=30)
        self.assertEqual(code, 1, err)
        self.assertIn("CONTRACT_EXTRACTION_FAILED", out)
        self.assertNotIn(MARKER, out)

    def test_a_symlinked_file_reads_as_absent(self):
        self.tree(README_md=None)
        outside = os.path.join(self.tmp, "README.md")
        write_tree(self.tmp, {"README.md": README})
        os.symlink(outside, os.path.join(self.root, "README.md"))
        self.drift(expect=["CONTRACT_EXTRACTION_FAILED"])

    def test_a_symlinked_or_missing_root_is_an_io_error(self):
        self.tree()
        link = os.path.join(self.tmp, "link")
        os.symlink(self.root, link)
        for root in (link, os.path.join(self.tmp, "missing"), os.path.join(self.root, "README.md")):
            with self.subTest(root=os.path.basename(root)):
                self.assertEqual(run_main(["--root", root]), (2, "", "error: IO_ERROR\n"))

    def test_a_trailing_slash_does_not_hide_a_symlinked_root(self):
        self.tree()
        link = os.path.join(self.tmp, "link")
        os.symlink(self.root, link)
        for root in (link, link + "/", link + "//", link + "///"):
            with self.subTest(root=root[len(self.tmp):]):
                self.assertEqual(run_main(["--root", root]), (2, "", "error: IO_ERROR\n"))
                self.assertEqual(run_cli(["--root", root])[0::2], (2, "error: IO_ERROR\n"))

    def test_a_trailing_slash_on_a_real_root_still_works(self):
        make_repo(self.root, clean_files())
        for root in (self.root + "/", self.root + "//"):
            with self.subTest(root=root[len(self.tmp):]):
                code, out, err = run_main(["--root", root])
                self.assertEqual((code, err), (0, ""), out)
                self.assertIn("mode git", out)

    def test_an_oversized_file_is_refused_not_truncated(self):
        self.tree()
        old = cd.MAX_FILE_BYTES
        cd.MAX_FILE_BYTES = 64
        try:
            self.assertEqual(run_main(["--root", self.root]), (2, "", "error: INPUT_INVALID\n"))
        finally:
            cd.MAX_FILE_BYTES = old


class Cli(Base):
    def test_bad_flags_are_one_fixed_line_and_exit_2(self):
        self.tree()
        canary = "canary-" + os.urandom(6).hex()
        cases = [
            ["--bogus"],
            ["--roo", self.root],                      # abbreviation refused
            ["--root", ""],                            # empty string refused
            ["--root", self.root, "--base", ""],
            ["--root", self.root, "--root", self.root],  # duplicate flag refused
            ["--root=" + self.root, "--root", self.root],
            ["--base", "HEAD", "--base=HEAD", "--root", self.root],
            ["--root", self.root, canary],             # positional refused
            ["--root"],
            ["-h"],
            ["--root", self.root, "--base", "-" + canary],
        ]
        for argv in cases:
            with self.subTest(argv=argv[:2]):
                code, out, err = run_main(argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(err, ("error: USAGE_ERROR\n", "error: GIT_ERROR\n"))
                self.assertNotIn(canary, err)

    def test_the_command_line_entry_point_matches_main(self):
        self.tree(docs__guide_md=GUIDE + "\n`gone.rs`\n")
        code, out, err = run_cli(["--root", self.root])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("FAIL DEAD_ARCH_PATH", out)
        self.assertIn("drift check: DRIFT", out)
        self.assertNotIn(MARKER, out)
        self.assertEqual(run_cli(["--root", self.root, "--nope"])[0::2], (2, "error: USAGE_ERROR\n"))


# ---------------------------------------------------------------------------- this checkout
class ThisCheckout(unittest.TestCase):
    def test_this_checkout_passes(self):
        code, out, err = run_cli(["--root", CHECKOUT])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn(MARKER, out)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=1).result
    if result.wasSuccessful() and result.testsRun > 0:
        print("check-drift tests passed (%d tests)" % result.testsRun)
        sys.exit(0)
    print("check-drift tests FAILED")
    sys.exit(1)
