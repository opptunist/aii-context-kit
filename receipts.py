#!/usr/bin/env python3
"""Tamper-evident receipts for Aii answers.

What a receipt is
-----------------
One append-only JSONL line records, as SHA-256 digests, *what was asked, what
evidence was used, what answer was given, which model produced it, and when*.
Each line is linked to the line before it by a hash chain, so a third party can
check the file was not changed after the fact WITHOUT trusting the vendor and
WITHOUT any key distribution.

Record shape (one JSON object per line, field order as written)::

    {"seq": int, "ts": ISO-8601 UTC, "question_sha256": str,
     "evidence_sha256": str, "answer_sha256": str, "model_id": str,
     "prev_hash": str, "hash": str}

Canonical form (exactly what is hashed, so any language can reproduce it)
------------------------------------------------------------------------
For record ``r`` let ``body`` be ``r`` with its own ``"hash"`` field removed.
``canonical(body)`` is the UTF-8 encoding of::

    json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

with no trailing newline. Then::

    r["hash"] = sha256(canonical(body)).hexdigest()

Record 0 has ``prev_hash`` = 64 zeros. Record i > 0 has
``prev_hash`` = hash of record i-1. ``question_sha256`` / ``evidence_sha256`` /
``answer_sha256`` are sha256 of the UTF-8 bytes of the exact text passed to
``append`` (the texts themselves are NOT stored; only their digests).

WHAT THIS PROVES (tamper-evidence)
----------------------------------
Editing any record, reordering records, inserting a record, or deleting a record
from the middle breaks a recomputed hash or a prev_hash link, and ``verify``
reports the FIRST failing seq. It proves the file is internally consistent with
the history it claims: "this answer came from this evidence on this model, as
recorded, and the record has not been altered since it was chained".

WHAT THIS DOES NOT PROVE (read this before trusting it)
-------------------------------------------------------
1. A hash chain does NOT prove WHO created the file. There is no signature and
   no key: anyone who can write the file can recompute an entire chain from
   scratch that verifies perfectly, because the chain is a self-referential
   checksum, not an authentication tag. It is tamper-EVIDENCE, not authenticity.
2. It does NOT prove the digests correspond to real evidence. A vendor can
   chain the sha256 of a fabricated evidence string and a fabricated answer;
   nothing here checks that the evidence exists, is relevant, or was actually
   used. It fixes the bytes claimed, not their truth.
3. It does NOT prove WHEN anything happened. ``ts`` is self-asserted wall-clock
   time, inside the hashed body. A backdated chain verifies fine.
4. It is NOT safe against TRUNCATION at the end. Deleting trailing records still
   leaves a valid shorter chain, because nothing outside the file pins the last
   hash or the record count. Pin the head hash / count somewhere the vendor
   cannot rewrite (a counter-signed log, a published hash, a client copy) if
   that matters.
5. It is NOT safe against a full rewrite. Recomputing every hash from record 0
   onward produces a file that verifies. Only an external anchor can stop that.
6. It does NOT protect against concurrent writers. The chain assumes a single
   writer at a time; ``append`` refuses to extend a chain that does not verify,
   but two racing appends can still produce one record that fails verification
   (which is detected, not hidden).

Design constraints: Python 3 standard library only; no network, no daemon, no
database; plain append-only JSONL.

CLI
---
    py receipts.py append --db <path> --question <text> --evidence <text> ^
                          --answer <text> --model <id>
    py receipts.py verify --db <path>
    py receipts.py selftest

Exit codes: 0 = success/intact/detected-and-clean; 1 = verification break or
refusal; 2 = argparse usage error.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile

GENESIS = "0" * 64
FIELDS = (
    "seq",
    "ts",
    "question_sha256",
    "evidence_sha256",
    "answer_sha256",
    "model_id",
    "prev_hash",
    "hash",
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class ChainError(Exception):
    """A verification failure, carrying the first failing seq and the reason."""

    def __init__(self, seq, reason):
        super().__init__("seq %s: %s" % (seq, reason))
        self.seq = seq
        self.reason = reason


# --------------------------------------------------------------------------
# Hashing / canonical form
# --------------------------------------------------------------------------

def canonical_bytes(record):
    """UTF-8 canonical JSON of a record with its own 'hash' field removed."""
    body = {key: value for key, value in record.items() if key != "hash"}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def record_hash(record):
    """sha256 hex digest of the canonical form of ``record``."""
    return hashlib.sha256(canonical_bytes(record)).hexdigest()


def sha256_text(text):
    """sha256 hex digest of the UTF-8 bytes of ``text``."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utc_now_iso():
    """Current UTC time as ISO-8601 with a trailing Z, second resolution."""
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


# --------------------------------------------------------------------------
# Record construction, loading, verification
# --------------------------------------------------------------------------

def build_record(seq, question, evidence, answer, model_id, prev_hash):
    """Build a complete record (including its own hash) for the next link."""
    record = {
        "seq": seq,
        "ts": utc_now_iso(),
        "question_sha256": sha256_text(question),
        "evidence_sha256": sha256_text(evidence),
        "answer_sha256": sha256_text(answer),
        "model_id": model_id,
        "prev_hash": prev_hash,
    }
    record["hash"] = record_hash(record)
    return record


def _validate_record(record, expected_seq, expected_prev):
    """Raise ChainError on the first structural or cryptographic break."""
    seq = expected_seq
    if not isinstance(record, dict):
        raise ChainError(seq, "record is not a JSON object")
    missing = [name for name in FIELDS if name not in record]
    unexpected = sorted(name for name in record if name not in FIELDS)
    if missing or unexpected:
        raise ChainError(
            seq,
            "wrong keys: missing=%r unexpected=%r" % (missing, unexpected),
        )

    stored_seq = record["seq"]
    if isinstance(stored_seq, bool) or not isinstance(stored_seq, int):
        raise ChainError(seq, "seq is not an integer")
    if stored_seq != expected_seq:
        raise ChainError(
            seq,
            "seq mismatch: expected %d, found %d (record out of order, "
            "duplicated, or deleted above)" % (expected_seq, stored_seq),
        )

    prev_hash = record["prev_hash"]
    if not isinstance(prev_hash, str) or prev_hash != expected_prev:
        if expected_seq == 0:
            raise ChainError(
                seq,
                "prev_hash is not the 64-zero genesis value: found %r"
                % (prev_hash,),
            )
        raise ChainError(
            seq,
            "prev_hash does not match the previous record's hash "
            "(expected %s, found %r)" % (expected_prev, prev_hash),
            )

    ts = record["ts"]
    if not isinstance(ts, str) or not TS_RE.match(ts):
        raise ChainError(seq, "ts is not ISO-8601 UTC of the form "
                              "YYYY-MM-DDTHH:MM:SSZ: found %r" % (ts,))
    try:
        datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ChainError(seq, "ts is not a real UTC time: found %r" % (ts,))

    for field in ("question_sha256", "evidence_sha256", "answer_sha256"):
        value = record[field]
        if not isinstance(value, str) or not HEX64_RE.match(value):
            raise ChainError(
                seq,
                "%s is not 64 lowercase hex characters: found %r"
                % (field, value),
            )

    model_id = record["model_id"]
    if not isinstance(model_id, str) or not model_id.strip():
        raise ChainError(seq, "model_id is not a non-empty string")

    stored_hash = record["hash"]
    if not isinstance(stored_hash, str) or not HEX64_RE.match(stored_hash):
        raise ChainError(
            seq, "hash is not 64 lowercase hex characters: found %r"
            % (stored_hash,))
    recomputed = record_hash(record)
    if recomputed != stored_hash:
        raise ChainError(
            seq,
            "hash mismatch: stored %s, recomputed %s (record content was "
            "modified after it was chained)" % (stored_hash, recomputed),
        )


def load_verified(db_path):
    """Read and fully verify the chain; return the records.

    A missing file is treated as an empty chain. Any malformed line, broken
    link, or modified record raises ChainError with the FIRST failing seq.
    """
    if not os.path.exists(db_path):
        return []
    with open(db_path, "r", encoding="utf-8") as handle:
        raw = handle.read()
    lines = raw.splitlines()
    records = []
    expected_prev = GENESIS
    for index, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ChainError(
                index, "line %d is not valid JSON: %s" % (index + 1, exc))
        _validate_record(record, index, expected_prev)
        records.append(record)
        expected_prev = record["hash"]
    return records


def verify_file(db_path):
    """Return a result dict; never raises for a broken chain."""
    try:
        records = load_verified(db_path)
    except ChainError as exc:
        return {"ok": False, "records": None, "seq": exc.seq,
                "reason": exc.reason}
    except (OSError, UnicodeDecodeError) as exc:
        return {"ok": False, "records": None, "seq": 0,
                "reason": "cannot read db: %s" % exc}
    return {"ok": True, "records": len(records), "seq": None, "reason": ""}


# --------------------------------------------------------------------------
# Append
# --------------------------------------------------------------------------

def append_record(db_path, question, evidence, answer, model_id):
    """Verify the existing chain, then append one new record atomically."""
    if not isinstance(model_id, str) or not model_id.strip():
        raise ValueError("model_id must be a non-empty string")
    records = load_verified(db_path)  # refuses to extend a broken chain
    seq = len(records)
    prev_hash = records[-1]["hash"] if records else GENESIS
    record = build_record(seq, question, evidence, answer, model_id, prev_hash)
    line = json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n"
    parent = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(parent, exist_ok=True)
    payload = line.encode("utf-8")
    handle = os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        while payload:
            written = os.write(handle, payload)
            payload = payload[written:]
        os.fsync(handle)
    finally:
        os.close(handle)
    return record


# --------------------------------------------------------------------------
# CLI commands
# --------------------------------------------------------------------------

def cmd_append(args):
    try:
        record = append_record(
            args.db, args.question, args.evidence, args.answer, args.model)
    except ChainError as exc:
        print(
            "append refused: chain is broken at seq %d: %s"
            % (exc.seq, exc.reason),
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError) as exc:
        print("append failed: %s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(record, separators=(",", ":"), ensure_ascii=False))
    return 0


def cmd_verify(args):
    result = verify_file(args.db)
    if result["ok"]:
        print("verify_ok: true")
        print("records: %d" % result["records"])
        return 0
    print("verify_ok: false")
    print("first_failure_seq: %s" % result["seq"])
    print("reason: %s" % result["reason"])
    return 1


def _write_records(path, records):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(
                json.dumps(record, separators=(",", ":"),
                           ensure_ascii=False) + "\n"
            )


def _read_records(path):
    with open(path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle.read().splitlines()]


def cmd_selftest(_args):
    with tempfile.TemporaryDirectory(prefix="aii-receipts-selftest-") as tmp:
        db_path = os.path.join(tmp, "receipts.jsonl")
        seeds = [
            ("What does a receipt chain prove?",
             "evidence-alpha", "it detects edits", "model-x"),
            ("Which evidence backs answer two?",
             "evidence-beta", "doc-beta supports it", "model-x"),
            ("Which model answered?",
             "evidence-gamma", "model-x produced it", "model-x"),
        ]
        for question, evidence, answer, model_id in seeds:
            append_record(db_path, question, evidence, answer, model_id)

        clean = verify_file(db_path)
        attacks = []

        # (a) edit the answer of record 2 (1-based) = seq 1
        path_a = os.path.join(tmp, "attack_a.jsonl")
        records_a = _read_records(db_path)
        records_a[1]["answer_sha256"] = sha256_text(
            "a different answer entirely")
        _write_records(path_a, records_a)
        result_a = verify_file(path_a)
        attacks.append(("edit_answer_of_record_2", result_a))

        # (b) delete record 2 (1-based) = seq 1
        path_b = os.path.join(tmp, "attack_b.jsonl")
        records_b = _read_records(db_path)
        del records_b[1]
        _write_records(path_b, records_b)
        result_b = verify_file(path_b)
        attacks.append(("delete_record_2", result_b))

        # (c) swap records 2 and 3 (1-based) = seq 1 and seq 2
        path_c = os.path.join(tmp, "attack_c.jsonl")
        records_c = _read_records(db_path)
        records_c[1], records_c[2] = records_c[2], records_c[1]
        _write_records(path_c, records_c)
        result_c = verify_file(path_c)
        attacks.append(("swap_records_2_and_3", result_c))

    detected = all(not result["ok"] for _, result in attacks)
    passed = bool(clean["ok"]) and clean["records"] == 3 and detected
    report = {
        "selftest": "PASS" if passed else "FAIL",
        "records": clean["records"],
        "clean_verify": {
            "verify_ok": clean["ok"],
            "records": clean["records"],
        },
        "attacks": [
            {
                "name": name,
                "detected": not result["ok"],
                "first_failure_seq": result["seq"],
                "reason": result["reason"],
            }
            for name, result in attacks
        ],
        "detected_all_three": detected,
    }
    print(json.dumps(report, separators=(",", ":"), ensure_ascii=False))
    return 0 if passed else 1


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def _force_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="backslashreplace")
            except (OSError, ValueError):
                pass


def build_parser():
    parser = argparse.ArgumentParser(
        prog="receipts.py",
        description="Tamper-evident hash-chained receipts for Aii answers.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    append_parser = subparsers.add_parser(
        "append", help="append one receipt to the chain")
    append_parser.add_argument("--db", required=True,
                               help="path to the append-only JSONL file")
    append_parser.add_argument("--question", required=True,
                               help="the question text (only its sha256 is stored)")
    append_parser.add_argument("--evidence", required=True,
                               help="the evidence text (only its sha256 is stored)")
    append_parser.add_argument("--answer", required=True,
                               help="the answer text (only its sha256 is stored)")
    append_parser.add_argument("--model", required=True,
                               help="model identifier")
    append_parser.set_defaults(func=cmd_append)

    verify_parser = subparsers.add_parser(
        "verify", help="recompute and check every hash and link")
    verify_parser.add_argument("--db", required=True,
                               help="path to the append-only JSONL file")
    verify_parser.set_defaults(func=cmd_verify)

    selftest_parser = subparsers.add_parser(
        "selftest", help="build a temp chain, verify it, detect three attacks")
    selftest_parser.set_defaults(func=cmd_selftest)
    return parser


def main(argv=None):
    _force_utf8_stdio()
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
