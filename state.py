#!/usr/bin/env python
"""state — compare-and-swap writes for the one mutable file in the pack.

`STATE.md` is the only file that is rewritten rather than appended, which makes it the only file where a
concurrent agent can silently destroy work. This wraps every rewrite in a compare-and-swap under a real lock:

  1. take the lock (fails fast if another agent holds it, names the holder);
  2. read the current SHA-256 of the file;
  3. refuse if it no longer matches the `--expect-sha` the writer last saw, and print the current SHA;
  4. otherwise write, update the recorded SHA, release the lock.

Step 3 is the whole point. Without it, an agent that read the file five minutes ago will happily overwrite
whatever another agent wrote in between, and nothing anywhere reports the loss.

    py aii-context/state.py sha
    py aii-context/state.py read
    py aii-context/state.py update --agent lead --from-file new-state.md --expect-sha <sha>
    py aii-context/state.py update --agent lead --from-file new-state.md --force
    py aii-context/state.py selftest

Standard library only.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "STATE.md")
SIDE = os.path.join(HERE, ".state.sha")
LOCK_NAME = "STATE"


def sha_file(path):
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return ""


def current_sha():
    return sha_file(TARGET)


def recorded_sha():
    try:
        with open(SIDE, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def read_state():
    try:
        with open(TARGET, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


def update(agent, new_text, expect_sha=None, force=False, target=None, side=None, lock_name=LOCK_NAME,
           lockdir=None):
    """Compare-and-swap the state file. Returns (ok, detail)."""
    import lock as lock_mod
    target = target or TARGET
    side = side or SIDE

    ok, detail = lock_mod.acquire(lock_name, agent, lockdir=lockdir)
    if not ok:
        return False, {"error": "locked", **detail}

    try:
        before = sha_file(target)
        if expect_sha is not None and expect_sha != before and not force:
            return False, {"error": "conflict", "expected": expect_sha, "actual": before,
                           "hint": "re-read the file and merge; do not overwrite blindly"}
        with open(target, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(new_text)
        after = sha_file(target)
        try:
            with open(side, "w", encoding="utf-8") as fh:
                fh.write(after + "\n")
        except OSError:
            pass
        return True, {"previous_sha": before, "new_sha": after, "bytes": len(new_text.encode("utf-8"))}
    finally:
        lock_mod.release(lock_name, agent, lockdir=lockdir)


def selftest():
    """Prove the CAS actually prevents a lost update, and that the lock is honoured."""
    tmp = tempfile.mkdtemp(prefix="state-")
    target = os.path.join(tmp, "STATE.md")
    side = os.path.join(tmp, ".state.sha")
    lockdir = os.path.join(tmp, "locks")
    results = []

    def ok(name, cond, detail=""):
        results.append(bool(cond))
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name, ("  " + detail) if detail else ""))

    try:
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("# STATE\n\nv1\n")

        base = sha_file(target)
        a, da = update("alpha", "# STATE\n\nv2 from alpha\n", expect_sha=base,
                       target=target, side=side, lockdir=lockdir)
        ok("update with the current sha succeeds", a, da.get("new_sha", "")[:8])

        # beta read the file at the OLD sha; its write must be refused
        b, db = update("beta", "# STATE\n\nv3 from beta\n", expect_sha=base,
                       target=target, side=side, lockdir=lockdir)
        ok("a stale writer is refused", not b, db.get("error", ""))
        ok("the conflict reports the current sha", db.get("actual") == sha_file(target))
        text = open(target, encoding="utf-8").read()
        ok("alpha's write survived the refused one", "alpha" in text and "beta" not in text)

        # a fresh read then write succeeds
        c, dc = update("beta", "# STATE\n\nv4 from beta\n", expect_sha=sha_file(target),
                       target=target, side=side, lockdir=lockdir)
        ok("a fresh read-then-write succeeds", c)

        # while the lock is held, another agent cannot write
        import lock as lock_mod
        held, _ = lock_mod.acquire(LOCK_NAME, "alpha", lockdir=lockdir)
        d, dd = update("beta", "# STATE\n\nv5\n", expect_sha=sha_file(target), force=True,
                       target=target, side=side, lockdir=lockdir)
        ok("a held lock blocks the write", held and not d, dd.get("error", ""))
        lock_mod.release(LOCK_NAME, "alpha", lockdir=lockdir)

        # --force overrides a stale sha but not a held lock
        e, _ = update("beta", "# STATE\n\nv6 forced\n", expect_sha="deadbeef", force=True,
                      target=target, side=side, lockdir=lockdir)
        ok("force overrides a stale sha", e)
        ok("the state file is left valid", open(target, encoding="utf-8").read().startswith("# STATE"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for r in results if r)
    print()
    print('{"selftest": "%s", "checks": %d, "passed": %d}'
          % ("PASS" if passed == len(results) else "FAIL", len(results), passed))
    return 0 if passed == len(results) else 1


def main():
    ap = argparse.ArgumentParser(description="compare-and-swap writes for STATE.md")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sha")
    sub.add_parser("read")
    u = sub.add_parser("update")
    u.add_argument("--agent", default=os.environ.get("AII_AGENT", "unknown"))
    u.add_argument("--from-file", required=True)
    u.add_argument("--expect-sha", default=None)
    u.add_argument("--force", action="store_true")
    u.add_argument("--target", default=None, help="override the file (for proofs/tests)")
    u.add_argument("--side", default=None, help="override the sha sidecar")
    u.add_argument("--lockdir", default=None)
    sub.add_parser("selftest")
    a = ap.parse_args()

    if a.cmd == "sha":
        cur = current_sha()
        # initialise the sidecar on first use so a later compare-and-swap has a baseline
        if not recorded_sha() and cur:
            try:
                with open(SIDE, "w", encoding="utf-8") as fh:
                    fh.write(cur + "\n")
            except OSError:
                pass
        print(json.dumps({"sha": cur, "recorded": recorded_sha()}))
        return 0
    if a.cmd == "read":
        sys.stdout.write(read_state())
        return 0
    if a.cmd == "update":
        try:
            with open(a.from_file, encoding="utf-8") as fh:
                new_text = fh.read()
        except OSError as exc:
            print(json.dumps({"ok": False, "error": "cannot read %s: %s" % (a.from_file, exc)}))
            return 2
        ok, detail = update(a.agent, new_text, expect_sha=a.expect_sha, force=a.force,
                            target=a.target, side=a.side, lockdir=a.lockdir)
        print(json.dumps({"ok": ok, **detail}, sort_keys=True))
        return 0 if ok else 1
    return selftest()


if __name__ == "__main__":
    sys.exit(main())
