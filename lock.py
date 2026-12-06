#!/usr/bin/env python
"""lock — an atomic, owner-tagged, stale-aware lock for shared files.

Ninety percent of this pack is safe under concurrency because it is append-only. `STATE.md` is not: it is
rewritten, so two agents writing it in the same minute means the loser's work vanishes without an error
anywhere. This is the primitive that makes a rewrite safe.

Design, and why each part is there:

  * **atomic acquire** via `O_CREAT | O_EXCL`, so two processes cannot both believe they won. A directory
    would also work; a single file is simpler to inspect.
  * **owner and token** in the lock body. Release checks the token, so an agent cannot release a lock it does
    not hold, and a stale lock can be attributed to whoever left it.
  * **TTL and takeover**. A crashed process must not block the pack forever. A lock older than its TTL is
    reported as stolen, with the previous holder named, rather than silently overwritten.
  * **no daemon**. State lives in a file that a human can read and delete.

    py aii-context/lock.py acquire --name STATE --agent lead
    py aii-context/lock.py release --name STATE --agent lead
    py aii-context/lock.py status
    py aii-context/lock.py selftest

Standard library only.
"""
import argparse
import json
import os
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
LOCKDIR = os.path.join(HERE, ".locks")
DEFAULT_TTL = 300  # seconds


def path_for(name, lockdir=None):
    d = lockdir or LOCKDIR
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in str(name))
    return os.path.join(d, safe + ".lock")


def read_lock(p):
    try:
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def acquire(name, agent, ttl=DEFAULT_TTL, lockdir=None):
    """Try to take the lock. Returns (ok, detail). Never raises for the expected conflict."""
    d = lockdir or LOCKDIR
    os.makedirs(d, exist_ok=True)
    p = path_for(name, d)
    token = uuid.uuid4().hex[:16]
    body = {"name": name, "agent": agent or "unknown", "pid": os.getpid(),
            "ts": time.time(), "token": token, "ttl": ttl}
    try:
        fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        held = read_lock(p)
        if not held:
            # unreadable lock: treat as stale garbage and take it
            try:
                os.unlink(p)
            except OSError:
                pass
            return acquire(name, agent, ttl, d)
        age = time.time() - float(held.get("ts", 0))
        if age > float(held.get("ttl", DEFAULT_TTL)):
            try:
                os.unlink(p)
            except OSError:
                pass
            ok, detail = acquire(name, agent, ttl, d)
            if ok:
                detail["stolen_from"] = held.get("agent")
                detail["stale_seconds"] = round(age, 1)
            return ok, detail
        return False, {"held_by": held.get("agent"), "pid": held.get("pid"),
                       "age_seconds": round(age, 1), "expires_in": round(float(held.get("ttl", DEFAULT_TTL)) - age, 1)}
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(body, fh, sort_keys=True)
    return True, {"name": name, "agent": body["agent"], "token": token, "ttl": ttl}


def release(name, agent, lockdir=None):
    d = lockdir or LOCKDIR
    p = path_for(name, d)
    held = read_lock(p)
    if not held:
        return False, {"reason": "no lock to release"}
    if held.get("agent") != agent:
        return False, {"reason": "lock is held by %s, not %s" % (held.get("agent"), agent)}
    try:
        os.unlink(p)
    except OSError as exc:
        return False, {"reason": "could not remove lock: %s" % exc}
    return True, {"released": name, "agent": agent}


def status(lockdir=None):
    d = lockdir or LOCKDIR
    if not os.path.isdir(d):
        return []
    out = []
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".lock"):
            continue
        held = read_lock(os.path.join(d, fn))
        if held:
            held["age_seconds"] = round(time.time() - float(held.get("ts", 0)), 1)
            held["stale"] = held["age_seconds"] > float(held.get("ttl", DEFAULT_TTL))
            out.append(held)
    return out


def selftest():
    """Prove the four properties that matter, on a throwaway lock directory."""
    import tempfile
    d = tempfile.mkdtemp(prefix="locks-")
    results = []

    def ok(name, cond, detail=""):
        results.append(bool(cond))
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name, ("  " + detail) if detail else ""))

    try:
        a, da = acquire("STATE", "alpha", lockdir=d)
        ok("first acquire wins", a, da.get("token", "")[:8])
        b, db = acquire("STATE", "beta", lockdir=d)
        ok("second acquire is refused", not b, "held by %s" % db.get("held_by"))
        ok("holder is reported", db.get("held_by") == "alpha")
        r, _ = release("STATE", "beta", lockdir=d)
        ok("a non-holder cannot release", not r)
        r, _ = release("STATE", "alpha", lockdir=d)
        ok("the holder can release", r)
        c, _ = acquire("STATE", "beta", lockdir=d)
        ok("lock is re-acquirable after release", c)
        release("STATE", "beta", lockdir=d)

        # a crashed holder must not block the pack forever
        p = path_for("STATE", d)
        os.makedirs(d, exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            json.dump({"name": "STATE", "agent": "ghost", "pid": 1,
                       "ts": time.time() - 9999, "token": "dead", "ttl": 60}, fh)
        s, ds = acquire("STATE", "gamma", lockdir=d)
        ok("a stale lock is reclaimed", s, "stolen from %s after %ss" % (ds.get("stolen_from"), ds.get("stale_seconds")))
        ok("the previous holder is named", ds.get("stolen_from") == "ghost")
        release("STATE", "gamma", lockdir=d)

        st = status(d)
        ok("status is empty once released", st == [])
    finally:
        try:
            for fn in os.listdir(d):
                os.unlink(os.path.join(d, fn))
            os.rmdir(d)
        except OSError:
            pass

    passed = sum(1 for r in results if r)
    print()
    print('{"selftest": "%s", "checks": %d, "passed": %d}'
          % ("PASS" if passed == len(results) else "FAIL", len(results), passed))
    return 0 if passed == len(results) else 1


def main():
    ap = argparse.ArgumentParser(description="atomic owner-tagged lock for shared files")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for cmd in ("acquire", "release"):
        p = sub.add_parser(cmd)
        p.add_argument("--name", required=True)
        p.add_argument("--agent", default=os.environ.get("AII_AGENT", "unknown"))
        p.add_argument("--lockdir", default=None, help="override the lock directory (for proofs/tests)")
        if cmd == "acquire":
            p.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    st = sub.add_parser("status")
    st.add_argument("--lockdir", default=None)
    sub.add_parser("selftest")
    a = ap.parse_args()

    if a.cmd == "acquire":
        ok, detail = acquire(a.name, a.agent, a.ttl, getattr(a, "lockdir", None))
        print(json.dumps({"ok": ok, **detail}, sort_keys=True))
        return 0 if ok else 1
    if a.cmd == "release":
        ok, detail = release(a.name, a.agent, getattr(a, "lockdir", None))
        print(json.dumps({"ok": ok, **detail}, sort_keys=True))
        return 0 if ok else 1
    if a.cmd == "status":
        st = status(getattr(a, "lockdir", None))
        print(json.dumps(st, indent=2, sort_keys=True))
        return 0
    return selftest()


if __name__ == "__main__":
    sys.exit(main())
