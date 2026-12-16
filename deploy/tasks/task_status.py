#!/usr/bin/env python3
"""endora-task-status: read-only view of the host task runner's spool and receipts (Slice 3a, EXPERIMENTAL).

    task_status.py --config PATH [--json]              counts and entries of pending, running, done, rejected
    task_status.py --config PATH --task ID [--json]    one task: where its receipt and patch are
    task_status.py --config PATH --verify ID           recompute the receipt's canonical hash and compare it
                                                       with the stored `receipt_sha256` (the `receipt:` line
                                                       Core wrote); exit 0 on a match, 1 on a mismatch,
                                                       2 when the receipt is missing or unreadable

It never writes, never starts a process and never reads a prompt. The hash is of the canonical form (sorted
keys, compact, ASCII), not of the file's bytes, and is an integrity check, not authentication.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import task_common as tc  # noqa: E402


def _read_json(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ValueError("too large")
    return tc.parse_offload_json(data)


def _listing(cfg):
    spool = {}
    for sub in tc.SPOOL_DIRS:
        d = os.path.join(cfg.state, "spool", sub)
        entries = []
        names = sorted(n for n in (os.listdir(d) if os.path.isdir(d) else []) if n.endswith(".json"))
        for name in names:
            entry = {"task_id": name[:-5]}
            note = os.path.join(d, name[:-5] + ".note")
            if os.path.isfile(note):
                with open(note, encoding="utf-8", errors="replace") as fh:
                    entry["note"] = fh.read(500).strip()
            entries.append(entry)
        spool[sub] = {"count": len(entries), "entries": entries}
    return spool


def _receipt_path(cfg, task_id):
    for (label, verifier) in sorted(cfg.profiles):
        path = os.path.join(cfg.receipts, label, verifier, task_id + ".json")
        if os.path.isfile(path):
            return path
    return None


def main(argv=None):
    p = argparse.ArgumentParser(prog="task_status.py")
    p.add_argument("--config", required=True)
    p.add_argument("--json", action="store_true")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--task")
    g.add_argument("--verify")
    try:
        args = p.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code not in (0, None) else 0
    try:
        cfg = tc.load_profiles(args.config).require_state()
    except tc.ConfigError as exc:
        print(f"task_status: {exc}", file=sys.stderr)
        return 2
    wanted = args.task or args.verify
    if wanted is not None and not tc.is_task_id(wanted):
        print("task_status: that is not a task id", file=sys.stderr)
        return 2
    if args.verify:
        path = _receipt_path(cfg, args.verify) if cfg.receipts else None
        if not path:
            print(f"task_status: no receipt for {args.verify}", file=sys.stderr)
            return 2
        try:
            receipt = _read_json(path, tc.MAX_FILE_BYTES)
        except (OSError, ValueError):
            receipt = None
        if type(receipt) is not dict or type(receipt.get("receipt_sha256")) is not str:
            print(f"task_status: the receipt for {args.verify} cannot be read", file=sys.stderr)
            return 2
        computed = tc.canonical_sha(receipt)
        if computed != receipt["receipt_sha256"]:
            print(f"the recomputed canonical hash {computed} does not match the stored {receipt['receipt_sha256']}")
            return 1
        print(f"verified: the canonical hash matches\nreceipt: {computed}")
        return 0
    if args.task:
        info = {"task_id": args.task, "receipt": None, "patch": None, "status": None}
        path = _receipt_path(cfg, args.task) if cfg.receipts else None
        if path:
            info["receipt"] = path
            try:
                receipt = _read_json(path, tc.MAX_FILE_BYTES)
                info["status"] = receipt.get("status") if type(receipt) is dict else None
            except (OSError, ValueError):
                pass
        patch = os.path.join(cfg.state, "patches", args.task + ".patch")
        if os.path.isfile(patch):
            info["patch"] = patch
        for sub in tc.SPOOL_DIRS:
            if os.path.isfile(os.path.join(cfg.state, "spool", sub, args.task + ".json")):
                info["spool"] = sub
        if args.json:
            print(json.dumps(info, sort_keys=True))
        else:
            for key in ("task_id", "spool", "status", "receipt", "patch"):
                print(f"{key}: {info.get(key)}")
        return 0
    spool = _listing(cfg)
    if args.json:
        print(json.dumps({"spool": spool}, sort_keys=True))
    else:
        for sub in tc.SPOOL_DIRS:
            print(f"{sub}: {spool[sub]['count']}")
            for e in spool[sub]["entries"]:
                print(f"  {e['task_id']}" + (f"  ({e['note']})" if e.get("note") else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
