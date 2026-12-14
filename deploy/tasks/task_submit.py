#!/usr/bin/env python3
"""endora-task-submit: write one validated `task-request-v1` into the host spool (Slice 3a, EXPERIMENTAL).

Validates the profile and the prompt against the owner's `profiles.conf`, writes the complete request (at most
8 KiB, mode 0640) to a staging file in `spool/pending/` that the runner ignores, fsyncs it, then under the short
spool lock refuses a duplicate task id or a ninth pending request and publishes it as `pending/<task_id>.json`
with a no-overwrite link, fsyncing the directory, and prints the task id. It never touches Docker, the repository, Core or any receipt, and it never echoes the
prompt. The runner re-validates everything: this is a convenience, not a gate.

Exit 0 written; 2 refused (nothing written); 1 an I/O error.
"""
import argparse
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import task_common as tc  # noqa: E402

MAX_PROMPT_FILE_BYTES = 32 * 1024


def _refuse(message):
    print(f"task_submit: {message}", file=sys.stderr)
    return 2


def new_task_id(now=None):
    return "t-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now if now is not None else time.time())) + "-" + secrets.token_hex(3)


def _read_prompt(args):
    if args.prompt is not None:
        return args.prompt
    if args.prompt_file == "-":
        return sys.stdin.read(MAX_PROMPT_FILE_BYTES + 1)
    fd = os.open(args.prompt_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return os.read(fd, MAX_PROMPT_FILE_BYTES + 1).decode("utf-8")
    finally:
        os.close(fd)


def main(argv=None):
    p = argparse.ArgumentParser(prog="task_submit.py")
    p.add_argument("--config", required=True)
    p.add_argument("--profile", required=True, help="<label>/<verifier>")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--prompt")
    g.add_argument("--prompt-file", help="a file, or - for standard input")
    p.add_argument("--task-id", help="normally generated; must be t-YYYYMMDDTHHMMSSZ-<6 hex>")
    try:
        args = p.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code not in (0, None) else 0
    try:
        cfg = tc.load_profiles(args.config).require_state()
    except tc.ConfigError as exc:
        return _refuse(str(exc))
    try:
        prompt = _read_prompt(args)
    except (OSError, UnicodeDecodeError):
        return _refuse("the prompt cannot be read as UTF-8 text")
    task_id = args.task_id or new_task_id()
    if not tc.is_task_id(task_id, core_form=True):
        return _refuse("the task id must be t-YYYYMMDDTHHMMSSZ-<6 hex>: Core refuses a receipt with any other id")
    body = {"schema": tc.REQUEST_SCHEMA, "profile": args.profile, "task_id": task_id, "prompt": prompt,
            "submitted_at": tc.utc_string(time.time()), "via": "cli"}
    try:
        tc.validate_request(body, cfg)
    except tc.RequestError as exc:
        return _refuse(str(exc))
    data = (json.dumps(body, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    if len(data) > tc.MAX_REQUEST_BYTES:
        return _refuse("the request is larger than 8 KiB once encoded")
    spool = os.path.join(cfg.state, "spool")
    pending = os.path.join(spool, "pending")
    final = os.path.join(pending, task_id + ".json")
    stage = None
    try:
        for sub in tc.SPOOL_DIRS:
            os.makedirs(os.path.join(spool, sub), mode=0o750, exist_ok=True)
        # (1) the complete request is written and fsynced under a name the runner ignores
        stage = os.path.join(pending, f"{tc.STAGING_PREFIX}{os.getpid()}-{secrets.token_hex(4)}")
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        # (2) one short transaction: duplicate check, bound of eight, no-overwrite publication
        with tc.spool_lock(spool):
            found = tc.task_in_spool(spool, task_id)
            if found:
                return _refuse(f"task {task_id} already exists in {found}")
            if tc.pending_count(spool) >= tc.MAX_PENDING:
                return _refuse(f"{tc.MAX_PENDING} requests are already pending; wait for the runner")
            os.link(stage, final)
            try:
                os.unlink(stage)
            except OSError:
                pass  # published; a leftover staging name is ignored by the runner and pruned later
            stage = None
            dfd = os.open(pending, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except FileExistsError:
        return _refuse(f"task {task_id} already exists")
    except OSError as exc:
        print(f"task_submit: cannot write the spool ({type(exc).__name__})", file=sys.stderr)
        return 1
    finally:
        if stage is not None:
            try:
                os.unlink(stage)
            except OSError:
                pass
    print(task_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
