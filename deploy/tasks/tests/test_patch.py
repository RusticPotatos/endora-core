"""B4/B6: the unified-diff validator, the no-index diff normaliser and the plain-tree walk."""
import os
import shutil
import socket
import tempfile
import unittest

import helpers
import task_common as tc

PROTECT = ["test_*.py", "conftest.py"]


def patch(path="roster.py", old="a = 1", new="a = 2", mode_line="", old_path=None, new_path=None):
    old_path = old_path or "a/" + path
    new_path = new_path or "b/" + path
    return (f"diff --git a/{path} b/{path}\n{mode_line}index 1111111..2222222 100644\n--- {old_path}\n+++ {new_path}\n"
            f"@@ -1 +1 @@\n-{old}\n+{new}\n").encode()


def new_file(path, mode="100644", body="x = 1"):
    return (f"diff --git a/{path} b/{path}\nnew file mode {mode}\nindex 0000000..2222222\n--- /dev/null\n+++ b/{path}\n"
            f"@@ -0,0 +1 @@\n+{body}\n").encode()


class ValidPatches(unittest.TestCase):
    def test_a_plain_modification_a_new_file_and_a_deletion_pass(self):
        self.assertEqual(tc.validate_patch(patch(), PROTECT), ["roster.py"])
        self.assertEqual(tc.validate_patch(new_file("pkg/new.py"), PROTECT), ["pkg/new.py"])
        self.assertEqual(tc.validate_patch(new_file("run.sh", "100755"), PROTECT), ["run.sh"])
        gone = b"diff --git a/old.py b/old.py\ndeleted file mode 100644\nindex 1111111..0000000\n--- a/old.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x = 1\n"
        self.assertEqual(tc.validate_patch(gone, PROTECT), ["old.py"])

    def test_an_empty_patch_is_valid_and_touches_nothing(self):
        self.assertEqual(tc.validate_patch(b"", PROTECT), [])

    def test_two_files_in_one_patch(self):
        self.assertEqual(tc.validate_patch(patch("a.py") + patch("sub/b.py"), PROTECT), ["a.py", "sub/b.py"])

    def test_content_lines_that_look_like_headers_are_just_content(self):
        body = (b"diff --git a/notes.txt b/notes.txt\nindex 1111111..2222222 100644\n--- a/notes.txt\n+++ b/notes.txt\n"
                b"@@ -1,3 +1,3 @@\n-new file mode 120000\n+new file mode 120000\n context\n-GIT binary patch\n+--- /etc/passwd\n")
        self.assertEqual(tc.validate_patch(body, PROTECT), ["notes.txt"])

    def test_a_no_newline_marker_is_allowed(self):
        body = patch() + b"\\ No newline at end of file\n"
        self.assertEqual(tc.validate_patch(body, PROTECT), ["roster.py"])


NNL = "\\ No newline at end of file\n"


def one_file(path, hunks):
    return (f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n" + hunks).encode()


class NoNewlineMarker(unittest.TestCase):
    """Git writes the marker straight after the affected line, so it can sit before the added lines (F5)."""

    def ok(self, data, paths):
        self.assertEqual(tc.validate_patch(data, PROTECT), paths)

    def bad(self, data):
        with self.assertRaises(tc.PatchRefused) as cm:
            tc.validate_patch(data, PROTECT)
        self.assertEqual(cm.exception.code, "malformed")

    def test_the_old_side_alone_lacks_a_final_newline(self):
        self.ok(one_file("v.py", "@@ -1 +1 @@\n-value = 1\n" + NNL + "+value = 2\n"), ["v.py"])

    def test_the_new_side_alone_lacks_a_final_newline(self):
        self.ok(one_file("v.py", "@@ -1 +1 @@\n-value = 1\n+value = 2\n" + NNL), ["v.py"])

    def test_both_sides_lack_a_final_newline(self):
        self.ok(one_file("v.py", "@@ -1 +1 @@\n-value = 1\n" + NNL + "+value = 2\n" + NNL), ["v.py"])

    def test_a_context_line_without_a_final_newline_counts_for_both_sides(self):
        self.ok(one_file("v.py", "@@ -1,2 +1,3 @@\n+first = 0\n a = 1\n b = 2\n" + NNL), ["v.py"])
        self.ok(one_file("v.py", "@@ -1,2 +1,2 @@\n-a = 1\n+a = 9\n b = 2\n" + NNL), ["v.py"])

    def test_several_lines_before_the_marker_do_not_change_the_counts(self):
        self.ok(one_file("v.py", "@@ -1,3 +1,2 @@\n-a\n-b\n-c\n" + NNL + "+x\n+y\n"), ["v.py"])
        self.ok(one_file("v.py", "@@ -1,2 +1,3 @@\n-a\n-b\n+x\n+y\n+z\n" + NNL), ["v.py"])

    def test_adjacent_hunks_and_several_files_in_one_patch(self):
        first = one_file("a.py", "@@ -1,2 +1,2 @@\n ctx\n-old\n" + NNL + "+new\n" + "@@ -9 +9 @@\n-x\n+y\n" + NNL)
        second = one_file("b.py", "@@ -1 +1 @@\n-p\n+q\n" + NNL)
        self.ok(first + second + patch("c.py"), ["a.py", "b.py", "c.py"])

    def test_a_deleted_and_a_created_file_may_end_without_a_newline(self):
        gone = (b"diff --git a/old.py b/old.py\ndeleted file mode 100644\nindex 1111111..0000000\n--- a/old.py\n+++ /dev/null\n"
                b"@@ -1 +0,0 @@\n-x = 1\n\\ No newline at end of file\n")
        made = (b"diff --git a/n.py b/n.py\nnew file mode 100644\nindex 0000000..2222222\n--- /dev/null\n+++ b/n.py\n"
                b"@@ -0,0 +1 @@\n+x = 1\n\\ No newline at end of file\n")
        self.ok(gone + made, ["old.py", "n.py"])

    def test_any_other_backslash_line_is_still_malformed(self):
        for name, text in (("a word", "\\ evil\n"), ("a case change", "\\ no newline at end of file\n"),
                           ("trailing text", "\\ No newline at end of file extra\n"), ("bare", "\\\n"),
                           ("no space", "\\No newline at end of file\n")):
            with self.subTest(name + " mid hunk"):
                self.bad(one_file("v.py", "@@ -1 +1 @@\n-a\n" + text + "+b\n"))
            with self.subTest(name + " after the hunk"):
                self.bad(one_file("v.py", "@@ -1 +1 @@\n-a\n+b\n" + text))

    def test_a_marker_with_no_line_before_it_or_a_second_marker_is_malformed(self):
        self.bad(one_file("v.py", "@@ -1 +1 @@\n" + NNL + "-a\n+b\n"))
        self.bad(one_file("v.py", "@@ -1 +1 @@\n-a\n" + NNL + NNL + "+b\n"))
        self.bad(one_file("v.py", "@@ -1 +1 @@\n-a\n+b\n" + NNL + NNL))

    def test_a_marker_that_hides_a_missing_line_is_malformed(self):
        # the marker does not stand in for a line: `-a` then the marker leaves one `+` line still owed
        self.bad(one_file("v.py", "@@ -1 +1 @@\n-a\n" + NNL))
        # a marker after a line that is not the last of its side
        self.bad(one_file("v.py", "@@ -1,2 +1,2 @@\n-a\n" + NNL + "-b\n+x\n+y\n"))
        self.bad(one_file("v.py", "@@ -1,2 +1,2 @@\n-a\n-b\n+x\n" + NNL + "+y\n"))

    def test_the_marker_never_changes_the_counts_it_must_still_match(self):
        self.bad(one_file("v.py", "@@ -1 +1 @@\n-a\n" + NNL + "+b\n+c\n"))
        self.bad(one_file("v.py", "@@ -1,2 +1 @@\n-a\n" + NNL + "+b\n"))


class RefusedPatches(unittest.TestCase):
    def refused(self, data, code, protect=PROTECT):
        with self.assertRaises(tc.PatchRefused) as cm:
            tc.validate_patch(data, protect)
        self.assertEqual(cm.exception.code, code)

    def test_symlink_and_gitlink_modes(self):
        self.refused(new_file("link", "120000", "target"), "symlink_mode")
        self.refused(new_file("sub", "160000", "Subproject commit 0"), "gitlink_mode")
        self.refused(patch(mode_line="old mode 100644\nnew mode 120000\n"), "symlink_mode")
        self.refused(patch(mode_line="old mode 100644\nnew mode 160000\n"), "gitlink_mode")
        self.refused(patch(mode_line="old mode 120000\nnew mode 100644\n"), "symlink_mode")
        self.refused(new_file("dir", "040000"), "mode")
        self.refused(new_file("odd", "100664"), "mode")

    def test_binary_patches(self):
        self.refused(b"diff --git a/x.bin b/x.bin\nnew file mode 100644\nindex 0000000..1111111\nGIT binary patch\nliteral 3\nKcmZQz\n\n", "binary")
        self.refused(b"diff --git a/x.bin b/x.bin\nindex 1111111..2222222 100644\nBinary files a/x.bin and b/x.bin differ\n", "binary")
        self.refused(b"diff --git a/x.bin b/x.bin\nnew file mode 100644\nindex 0000000..1111111\nBinary files /dev/null and b/x.bin differ\n", "binary")

    def test_dangerous_paths(self):
        self.refused(patch("../escape.py"), "path_dotdot")
        self.refused(patch("a/../../escape.py"), "path_dotdot")
        self.refused(patch("/etc/passwd"), "path_absolute")
        self.refused(new_file("/tmp/x.py"), "path_absolute")
        self.refused(patch(".git/config"), "path_git")
        self.refused(patch("sub/.git/hooks/pre-commit"), "path_git")
        self.refused(new_file(".git/config"), "path_git")
        self.refused(patch("a//b.py"), "path_dotdot")
        self.refused(patch("./x.py"), "path_dotdot")

    def test_a_header_whose_paths_disagree_with_the_diff_line(self):
        self.refused(patch(new_path="b/other.py"), "malformed")
        self.refused(patch(old_path="a/other.py"), "malformed")
        self.refused(patch(old_path="a/roster.py", new_path="b/../x"), "malformed")

    def test_protected_globs_match_the_path_and_the_basename(self):
        self.refused(patch("test_roster.py"), "protected")
        self.refused(patch("tests/test_nested.py"), "protected")
        self.refused(new_file("conftest.py"), "protected")
        self.refused(patch("pkg/conftest.py"), "protected")
        self.refused(patch("docs/guide.md"), "protected", protect=["docs/*"])
        tc.validate_patch(patch("roster.py"), PROTECT)

    def test_deleting_or_renaming_away_a_protected_file_is_refused_too(self):
        gone = b"diff --git a/test_roster.py b/test_roster.py\ndeleted file mode 100644\nindex 1111111..0000000\n--- a/test_roster.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"
        self.refused(gone, "protected")
        ren = (b"diff --git a/test_roster.py b/other.py\nsimilarity index 100%\nrename from test_roster.py\nrename to other.py\n")
        self.refused(ren, "protected")

    def test_python_import_hijack_names_are_refused_even_without_a_protect_glob(self):
        for name in ("conftest.py", "sitecustomize.py", "usercustomize.py", "evil.pth", "pkg/sub/sitecustomize.py", "x/EVIL.PTH"):
            with self.subTest(name):
                self.refused(new_file(name), "hijack", protect=[])

    def test_unusual_path_characters_and_quoted_paths(self):
        self.refused(new_file("has space.py"), "path_chars")
        self.refused(b'diff --git "a/x\\ty.py" "b/x\\ty.py"\nnew file mode 100644\nindex 0000000..2222222\n--- /dev/null\n+++ "b/x\\ty.py"\n@@ -0,0 +1 @@\n+x\n', "path_chars")
        self.refused(new_file("caf\u00e9.py"), "path_chars")

    def test_malformed_patches(self):
        self.refused(b"hello\n", "malformed")
        self.refused(b"diff --git a/x.py b/x.py\nsurprise header\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n", "malformed")
        self.refused(b"diff --git a/x.py b/x.py\nindex 1..2 100644\n--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,2 @@\n-a\n+b\n", "malformed")
        self.refused(b"diff --git a/x.py b/x.py\nindex 1..2 100644\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\ntrailing text\n", "malformed")
        self.refused(patch() + b"\x00", "malformed")
        self.refused(b"\xff\xfe", "malformed")
        self.refused(b"diff --git a/x.py b/x.py\nindex 1..2 100644\n--- a/x.py\n@@ -1 +1 @@\n-a\n+b\n", "malformed")

    def test_the_size_cap_refuses_and_never_truncates(self):
        big = new_file("big.txt", body="x" * (tc.MAX_PATCH_BYTES + 10))
        self.refused(big, "too_large")
        edge = patch()
        self.assertLessEqual(len(edge), tc.MAX_PATCH_BYTES)
        self.assertEqual(tc.MAX_PATCH_BYTES, 256 * 1024)


class Normalising(unittest.TestCase):
    def make(self):
        root = tempfile.mkdtemp(prefix="eltr-diff-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for side in ("base", "tree"):
            os.makedirs(os.path.join(root, side, "sub"))
            for rel, text in (("roster.py", "a = 1\n"), ("sub/keep.py", "k = 1\n"), ("sub/gone.py", "g = 1\n")):
                with open(os.path.join(root, side, rel), "w") as fh:
                    fh.write(text)
        return root

    def diff(self, root):
        return helpers.git(root, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.symlinks=false",
                           "diff", "--no-index", "--no-color", "--no-ext-diff", "--no-textconv", "--", "base", "tree", check=False).stdout

    def test_modify_add_delete_normalise_to_paths_git_apply_accepts_on_a_fresh_copy(self):
        root = self.make()
        with open(os.path.join(root, "tree", "roster.py"), "w") as fh:
            fh.write("a = 2\n")
        with open(os.path.join(root, "tree", "sub", "new.py"), "w") as fh:
            fh.write("n = 1\n")
        os.remove(os.path.join(root, "tree", "sub", "gone.py"))
        raw = self.diff(root).encode()
        self.assertIn(b"a/base/roster.py", raw)
        norm = tc.normalize_no_index_diff(raw, "base", "tree")
        self.assertNotIn(b"a/base/", norm)
        self.assertNotIn(b"b/tree/", norm)
        self.assertEqual(sorted(tc.validate_patch(norm, [])), ["roster.py", "sub/gone.py", "sub/new.py"])
        fresh = os.path.join(root, "fresh")
        shutil.copytree(os.path.join(root, "base"), fresh)
        import subprocess
        proc = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.symlinks=false", "apply", "--whitespace=nowarn", "-"],
                              input=norm, cwd=fresh, capture_output=True, env=dict(os.environ, **helpers.IDENTITY))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for rel in ("roster.py", "sub/new.py"):
            with open(os.path.join(fresh, rel)) as a, open(os.path.join(root, "tree", rel)) as b:
                self.assertEqual(a.read(), b.read())
        self.assertFalse(os.path.exists(os.path.join(fresh, "sub", "gone.py")))

    def test_an_untracked_new_file_is_in_the_diff(self):
        root = self.make()
        with open(os.path.join(root, "tree", "brand_new.py"), "w") as fh:
            fh.write("z = 1\n")
        norm = tc.normalize_no_index_diff(self.diff(root).encode(), "base", "tree")
        self.assertEqual(tc.validate_patch(norm, []), ["brand_new.py"])

    def test_a_directory_named_base_inside_the_tree_is_only_stripped_once(self):
        root = self.make()
        for side in ("base", "tree"):
            os.makedirs(os.path.join(root, side, "base"))
            with open(os.path.join(root, side, "base", "x.py"), "w") as fh:
                fh.write("x = 1\n" if side == "base" else "x = 2\n")
        norm = tc.normalize_no_index_diff(self.diff(root).encode(), "base", "tree")
        self.assertEqual(tc.validate_patch(norm, []), ["base/x.py"])

    def test_content_lines_are_never_rewritten(self):
        root = self.make()
        with open(os.path.join(root, "tree", "roster.py"), "w") as fh:
            fh.write("a = 'a/base/ and b/tree/'\n")
        norm = tc.normalize_no_index_diff(self.diff(root).encode(), "base", "tree")
        self.assertIn(b"+a = 'a/base/ and b/tree/'", norm)

    def test_identical_trees_give_an_empty_diff(self):
        root = self.make()
        self.assertEqual(tc.normalize_no_index_diff(self.diff(root).encode(), "base", "tree"), b"")

    def test_a_symlink_in_the_tree_shows_up_as_a_refusable_mode(self):
        root = self.make()
        os.symlink("/etc/hostname", os.path.join(root, "tree", "lnk"))
        norm = tc.normalize_no_index_diff(self.diff(root).encode(), "base", "tree")
        with self.assertRaises(tc.PatchRefused) as cm:
            tc.validate_patch(norm, [])
        self.assertEqual(cm.exception.code, "symlink_mode")


class PlainTrees(unittest.TestCase):
    def tree(self):
        root = tempfile.mkdtemp(prefix="eltr-tree-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        os.makedirs(os.path.join(root, "sub"))
        with open(os.path.join(root, "sub", "a.py"), "w") as fh:
            fh.write("a = 1\n")
        return root

    def refused(self, root, code, **kw):
        with self.assertRaises(tc.TreeRefused) as cm:
            tc.check_plain_tree(root, **kw)
        self.assertEqual(cm.exception.code, code)

    def test_a_plain_tree_passes_and_reports_counts(self):
        files, size = tc.check_plain_tree(self.tree())
        self.assertEqual((files, size), (1, 6))

    def test_symlinks_are_refused_even_dangling_or_to_a_directory(self):
        for target in ("/etc/hostname", "/nonexistent", "/tmp", "sub"):
            root = self.tree()
            os.symlink(target, os.path.join(root, "lnk"))
            with self.subTest(target):
                self.refused(root, "special_file")

    def test_a_fifo_and_a_socket_are_refused(self):
        root = self.tree()
        os.mkfifo(os.path.join(root, "pipe"))
        self.refused(root, "special_file")
        root2 = self.tree()
        s = socket.socket(socket.AF_UNIX)
        self.addCleanup(s.close)
        s.bind(os.path.join(root2, "sock"))
        self.refused(root2, "special_file")

    def test_a_git_directory_is_refused(self):
        root = self.tree()
        os.makedirs(os.path.join(root, ".git"))
        self.refused(root, "git_dir")
        root2 = self.tree()
        os.makedirs(os.path.join(root2, "sub", ".git"))
        self.refused(root2, "git_dir")
        root3 = self.tree()
        with open(os.path.join(root3, ".git"), "w") as fh:
            fh.write("gitdir: elsewhere\n")
        self.refused(root3, "git_dir")

    def test_the_caps_on_files_and_bytes(self):
        root = self.tree()
        for i in range(10):
            with open(os.path.join(root, f"f{i}.txt"), "w") as fh:
                fh.write("x" * 10)
        self.refused(root, "too_many_files", max_files=5)
        self.refused(root, "too_big", max_bytes=50)
        tc.check_plain_tree(root, max_files=11, max_bytes=106)

    def test_the_root_itself_must_be_a_real_directory(self):
        root = self.tree()
        link = root + "-link"
        os.symlink(root, link)
        self.addCleanup(os.remove, link)
        self.refused(link, "special_file")


if __name__ == "__main__":
    unittest.main()
