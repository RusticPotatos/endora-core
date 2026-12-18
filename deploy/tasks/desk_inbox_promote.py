#!/usr/bin/env python3
"""endora-desk-inbox-promote: move owner requests from the Desk inbox into the host spool (Slice 6, EXPERIMENTAL).

The Desk (when the owner turns `owner-submit on`) can only create one kind of file: a canonical `task-request-v1`
in its own one-way inbox. This promoter, running as the runner user, is the second and independent judge of
each file there. The inbox is an untrusted submission directory: whoever can create a file in it can also keep a
descriptor, keep a hard-link alias, swap the pathname or keep writing. So an inbox inode is never linked or
renamed into the spool. Per entry, at most `--max-entries` per run:

1. pin the name with `O_PATH|O_NOFOLLOW` and refuse a non-regular or oversized entry without opening it;
2. open it `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, require the pinned inode, read it once into memory (8 KiB bound);
3. judge that snapshot: six closed keys, `via` gate, a profile from this promoter's own `--profile` list, the id
   equal to the file stem, a real time, a prompt equal to one of the two fixed templates and the exact canonical
   bytes the Desk writes;
4. write those bytes to a fresh runner-owned 0600 staging file in `spool/pending/` and fsync it;
5. under `spool.lock`: an id used anywhere (any spool state, numbered names included, or a receipt under any allowed
   profile) is a duplicate, unless the same bytes already sit there (a crash leftover: `recovered`); eight
   waiting means `left` for the next run; otherwise a no-overwrite link publishes the stage (the commit point);
6. remove the inbox name, best effort, only when it still is the inode that was read.

Every refusal is kept as a fresh 0600 copy plus a one-line note in `promoter_quarantine/`, a 0700 sibling of the
spool, never in `spool/rejected/`: the runner treats any `rejected/ID*.json` as proof that the id was used.

Exit 0 a run finished (the counts are printed as one JSON line); 2 refused to start (bad arguments or config);
1 an I/O error.
"""
import argparse
import hashlib
import json
import os
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import task_common as tc  # noqa: E402

VIA = "gate"
REQUEST_KEYS = frozenset(("schema", "profile", "task_id", "prompt", "submitted_at", "via"))
FOCUSES = ("default", "smallest_change")
QUARANTINE_NAME = "promoter_quarantine"
MAX_ENTRIES = 64
COUNTS = ("promoted", "rejected", "left", "recovered")
# The two prompt renderings the Desk binds (byte-equal to `app/desk/src/owner_request.rs`). Only the verifier id varies.
PROMPT_BASE = ("Make the named check pass in this repository copy.\nCheck id: {verifier}.\n"
               "Edit only non-test source files.\nKeep the change as small as you can.")
PROMPT_SMALLEST = "\nPrefer a one-line change if one is enough."


class Refusal(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def render_prompt(verifier, focus):
    text = PROMPT_BASE.format(verifier=verifier)
    return text + PROMPT_SMALLEST if focus == "smallest_change" else text


def request_bytes(obj):
    """The exact encoding the Desk writes: sorted keys, ASCII escapes, `, ` and `: `, one trailing newline."""
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def validate_snapshot(raw, name, profiles):
    """Judge ONE in-memory snapshot. Pure. The same bytes are then published, so what is judged is what runs.
    `profiles` is this promoter's own allow-list of `label/verifier` strings."""
    if type(raw) is not bytes or len(raw) > tc.MAX_REQUEST_BYTES:
        raise Refusal("oversize")
    try:
        obj = tc.parse_request_bytes(raw)
    except tc.RequestError:
        raise Refusal("not_json") from None
    if set(obj) != REQUEST_KEYS:
        raise Refusal("keys")
    if obj["schema"] != tc.REQUEST_SCHEMA:
        raise Refusal("schema")
    if obj["via"] != VIA:
        raise Refusal("via")
    if type(obj["profile"]) is not str or obj["profile"] not in profiles:
        raise Refusal("profile")
    if not tc.is_task_id(obj["task_id"], core_form=True) or obj["task_id"] + ".json" != name:
        raise Refusal("task_id")
    try:
        tc.epoch(obj["submitted_at"])
    except ValueError:
        raise Refusal("time") from None
    verifier = obj["profile"].split("/")[1]
    if type(obj["prompt"]) is not str or obj["prompt"] not in [render_prompt(verifier, f) for f in FOCUSES]:
        raise Refusal("prompt")
    if raw != request_bytes(obj):
        raise Refusal("not_canonical")
    return obj


def read_bounded(fd, limit):
    """At most `limit + 1` bytes, looping over short reads, so a file that grows cannot fill memory."""
    chunks, total = [], 0
    while total <= limit:
        data = os.read(fd, limit + 1 - total)
        if not data:
            break
        chunks.append(data)
        total += len(data)
    return b"".join(chunks)


class Promoter:
    """One run over the inbox. `lock_wait` bounds the wait for `spool.lock`; `max_entries` caps the entries judged
    per run (residual R5: a compromised Desk can create any number of inbox files)."""

    def __init__(self, inbox, spool, receipts, profiles, lock_wait=tc.SPOOL_LOCK_WAIT_S, quarantine=None,
                 max_entries=MAX_ENTRIES):
        self.inbox, self.spool, self.receipts = inbox, spool, receipts
        self.profiles = tuple(profiles)
        self.lock_wait = lock_wait
        self.quarantine = quarantine or os.path.join(os.path.dirname(os.path.abspath(spool)), QUARANTINE_NAME)
        self.max_entries = max_entries

    def _sp(self, sub):
        return os.path.join(self.spool, sub)

    # ---- runner-owned files
    @staticmethod
    def _write_new(path, data):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)

    def _stage(self, data):
        name = "%s%d-%s" % (tc.STAGING_PREFIX, os.getpid(), os.urandom(4).hex())
        self._write_new(os.path.join(self._sp("pending"), name), data)
        return name

    @staticmethod
    def _unlink_quiet(path):
        try:
            os.unlink(path)
        except OSError:
            pass

    @staticmethod
    def _fsync_dir(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _digest_of(path):
        """sha256 of a runner-side file by name, or None (absent, not regular, too large). Never follows a link."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > tc.MAX_REQUEST_BYTES:
                return None
            return hashlib.sha256(read_bounded(fd, tc.MAX_REQUEST_BYTES)).hexdigest()
        except OSError:
            return None
        finally:
            os.close(fd)

    # ---- the inbox (untrusted)
    @staticmethod
    def _unlink_if_same(dfd, name, pin):
        """Remove the inbox name only if it still is the pinned inode. Best effort: `stat` then `unlink` is not
        atomic against a hostile writable inbox (a replacement swapped in between can be removed); the published
        bytes are a fresh runner-owned inode either way. A directory is removed with `rmdir` (an empty one only;
        a non-empty one stays). No OS error here may abort a run: the untrusted inbox must never starve a later
        entry. True when the name is gone."""
        try:
            now = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            was = os.fstat(pin)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if (now.st_dev, now.st_ino) != (was.st_dev, was.st_ino):
            return False
        try:
            if stat.S_ISDIR(was.st_mode):
                os.rmdir(name, dir_fd=dfd)
            else:
                os.unlink(name, dir_fd=dfd)
        except FileNotFoundError:
            return True
        except OSError:  # ENOTEMPTY, EEXIST, EISDIR, EPERM, EACCES, EBUSY: leave it for a later run
            return False
        return True

    def _names(self, dfd):
        """At most `max_entries` request names (sorted), and how many more were left for a later run."""
        picked, extra = [], 0
        with os.scandir(dfd) as it:
            for entry in it:
                if not tc.REQUEST_NAME.match(entry.name):
                    continue
                if len(picked) < self.max_entries:
                    picked.append(entry.name)
                else:
                    extra += 1
        return sorted(picked), extra

    def promote(self):
        out = dict.fromkeys(COUNTS, 0)
        dfd = os.open(self.inbox, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            names, extra = self._names(dfd)
            out["left"] += extra
            for name in names:
                verdict = self._promote_one(dfd, name)
                if verdict in out:
                    out[verdict] += 1
        finally:
            os.close(dfd)
        return out

    def _promote_one(self, dfd, name):
        try:
            pin = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)  # pins the inode, opens nothing
        except OSError:
            return "gone"
        try:
            seen = os.fstat(pin)
            if not stat.S_ISREG(seen.st_mode):
                return self._refuse(dfd, name, None, "not_regular", pin)
            if seen.st_size > tc.MAX_REQUEST_BYTES:
                return self._refuse(dfd, name, None, "oversize", pin)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
            except OSError:
                return self._refuse(dfd, name, None, "changed", pin)
            try:
                opened = os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (seen.st_dev, seen.st_ino):
                    return self._refuse(dfd, name, None, "changed", pin)
                raw = read_bounded(fd, tc.MAX_REQUEST_BYTES)  # the one read: everything below uses these bytes
            finally:
                os.close(fd)
            if len(raw) > tc.MAX_REQUEST_BYTES:
                return self._refuse(dfd, name, None, "oversize", pin)
            try:
                obj = validate_snapshot(raw, name, self.profiles)
            except Refusal as exc:
                return self._refuse(dfd, name, raw, exc.reason, pin)
            return self._publish(dfd, name, raw, obj, pin)
        finally:
            os.close(pin)

    # ---- refusals (promoter-private, never in the runner's history)
    def _already_quarantined(self, marker):
        """True when a quarantine note already carries this exact marker line (one stuck inode, noted once)."""
        try:
            names = [n for n in os.listdir(self.quarantine) if n.endswith(".note")]
        except OSError:
            return False
        for n in names:
            try:
                fd = os.open(os.path.join(self.quarantine, n), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    continue
                if marker in read_bounded(fd, 4096).decode("ascii", "replace").split("\n"):
                    return True
            except OSError:
                continue
            finally:
                os.close(fd)
        return False

    def _quarantine_locked(self, name, raw, reason, marker=None):
        """A fresh promoter-owned copy of what was read (empty when nothing was read) plus a one-line note. Call it
        with the spool lock held. Never `spool/rejected`: a refusal there would make the runner reject a legitimate
        pending task of the same id. A `marker` (an unremovable directory's device and inode) is noted once: the
        same stuck inode on a later run adds no copy. Returns False when it wrote nothing for that reason."""
        os.makedirs(self.quarantine, mode=0o700, exist_ok=True)
        os.chmod(self.quarantine, 0o700)
        if marker is not None and self._already_quarantined(marker):
            return False
        stem = name[: -len(".json")]
        dest, n = stem + ".json", 0
        while os.path.lexists(os.path.join(self.quarantine, dest)):
            n += 1
            dest = "%s.%d.json" % (stem, n)
        self._write_new(os.path.join(self.quarantine, dest), raw or b"")
        fd = os.open(os.path.join(self.quarantine, dest[: -len(".json")] + ".note"),
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.write(fd, ("promoter: " + reason + "\n" + (marker + "\n" if marker else "")).encode("ascii"))
        finally:
            os.close(fd)
        return True

    def _refuse(self, dfd, name, raw, reason, pin):
        marker = None
        try:
            seen = os.fstat(pin)
            if stat.S_ISDIR(seen.st_mode):
                marker = "dir_inode=%d:%d" % (seen.st_dev, seen.st_ino)
        except OSError:
            pass
        try:
            with tc.spool_lock(self.spool, self.lock_wait):
                wrote = self._quarantine_locked(name, raw, reason, marker)
        except TimeoutError:
            return "left"
        gone = self._unlink_if_same(dfd, name, pin)
        return "left" if (not wrote and not gone) else "rejected"

    # ---- the spool (trusted)
    def _same_as_spooled(self, tid, digest):
        return any(self._digest_of(os.path.join(self._sp(sub), tid + ".json")) == digest for sub in tc.SPOOL_DIRS)

    def _receipt_anywhere(self, tid):
        """A receipt for this id under ANY allowed profile makes the id used for every profile."""
        for profile in self.profiles:
            label, verifier = profile.split("/")
            if os.path.lexists(os.path.join(self.receipts, label, verifier, tid + ".json")):
                return True
        return False

    def _decide(self, obj, raw):
        tid = obj["task_id"]
        if tc.task_in_spool(self.spool, tid) is not None or self._receipt_anywhere(tid):
            return "recovered" if self._same_as_spooled(tid, hashlib.sha256(raw).hexdigest()) else "duplicate"
        if tc.pending_count(self.spool) >= tc.MAX_PENDING:  # the runner's own count, authoritative here
            return "full"
        return "publish"

    def _publish(self, dfd, name, raw, obj, pin):
        tid = obj["task_id"]
        pending = self._sp("pending")
        stage = None
        try:
            stage = self._stage(raw)
            try:
                with tc.spool_lock(self.spool, self.lock_wait):
                    verdict = self._decide(obj, raw)
                    if verdict == "duplicate":
                        self._quarantine_locked(name, raw, "duplicate")
                    elif verdict == "publish":
                        os.link(os.path.join(pending, stage), os.path.join(pending, tid + ".json"))  # the commit point
                        self._unlink_quiet(os.path.join(pending, stage))
                        stage = None
                        self._fsync_dir(pending)
            except TimeoutError:
                return "left"
            if verdict != "full":
                self._unlink_if_same(dfd, name, pin)
            return {"publish": "promoted", "recovered": "recovered", "duplicate": "rejected", "full": "left"}[verdict]
        finally:
            if stage is not None:
                self._unlink_quiet(os.path.join(pending, stage))


def _refuse(message):
    print(f"desk_inbox_promote: {message}", file=sys.stderr)
    return 2


def main(argv=None):
    p = argparse.ArgumentParser(prog="desk_inbox_promote.py")
    p.add_argument("--config", required=True)
    p.add_argument("--inbox", required=True, help="the Desk inbox directory (absolute)")
    p.add_argument("--profile", action="append", required=True, help="LABEL/VERIFIER; repeat for more")
    p.add_argument("--max-entries", type=int, default=MAX_ENTRIES, help="entries judged per run (1 to 1024)")
    try:
        args = p.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code not in (0, None) else 0
    try:
        cfg = tc.load_profiles(args.config).require_state()
    except tc.ConfigError as exc:
        return _refuse(str(exc))
    if not cfg.receipts:
        return _refuse("the config has no receipts line")
    if not os.path.isabs(args.inbox):
        return _refuse("the inbox must be an absolute path")
    if not 1 <= args.max_entries <= 1024:
        return _refuse("--max-entries must be 1 to 1024")
    for profile in args.profile:
        if profile.count("/") != 1 or tuple(profile.split("/")) not in cfg.profiles:
            return _refuse("a --profile is not LABEL/VERIFIER from profiles.conf")
    try:
        st = os.lstat(args.inbox)
    except OSError:
        return _refuse("the inbox cannot be found")
    if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o002:
        return _refuse("the inbox must be a directory (not a link) that others cannot write")
    spool = os.path.join(cfg.state, "spool")
    try:
        for sub in tc.SPOOL_DIRS:
            os.makedirs(os.path.join(spool, sub), mode=0o750, exist_ok=True)
        out = Promoter(args.inbox, spool, cfg.receipts, sorted(set(args.profile)), max_entries=args.max_entries).promote()
    except OSError as exc:
        print(f"desk_inbox_promote: cannot read the inbox or write the spool ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
