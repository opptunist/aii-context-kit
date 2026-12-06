#!/usr/bin/env python
"""writer — the single serialised append path. Closes the append-atomicity defect.

The defect: eight processes appending one short line each to one file lost a line in `2` of roughly `15`
observed rounds, because `open(path, "a")` is not an atomic append on Windows.

The first repair attempt failed and was deleted: a lockfile with a TTL plus a read-back and retry duplicated
lines four times in one round and then wrote nothing at all for three rounds. Two mistakes were in it, and this
module exists to not repeat them:

  1. **A lockfile with a TTL is not a mutex.** It needs stale detection, and stale detection is a guess about a
     process you cannot see. An **OS-level advisory lock** on the file handle is released by the kernel when the
     process dies, so there is nothing to time out and nothing to guess.
  2. **Read-back-and-retry is not a synchronisation primitive.** If the verification can fail on a write that
     succeeded, the retry is a duplicate generator. Serialise first; then one write is exactly one line.

So: take an OS lock, write once under `O_APPEND`, `fsync`, release. The lock is the guarantee; the write is not
repeated. Crash-safe because the OS drops the lock with the process.

    py aii-context/writer.py --file aii-context/LEDGER.md --text "new section"
    py aii-context/writer.py selftest

Standard library only.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LOCKDIR = os.path.join(HERE, ".locks")

if os.name == "nt":
    import msvcrt
else:
    import fcntl


def _lock_path(path):
    import hashlib
    digest = hashlib.sha256(os.path.abspath(path).encode("utf-8")).hexdigest()[:12]
    return os.path.join(LOCKDIR, "writer-%s.lck" % digest)


def _acquire_os_lock(fh, blocking=True):
    """Exclusive advisory lock held by the OS, released automatically when the process exits."""
    if os.name == "nt":
        mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
        msvcrt.locking(fh.fileno(), mode, 1)
    else:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB)


def _release_os_lock(fh):
    try:
        if os.name == "nt":
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


def append(path, text, wait_seconds=30.0):
    """Append `text` as exactly one write under an OS lock. Returns (ok, detail)."""
    if not text.endswith("\n"):
        text += "\n"
    payload = text.encode("utf-8")
    os.makedirs(LOCKDIR, exist_ok=True)
    lock_path = _lock_path(path)
    started = time.time()
    try:
        lock_fh = open(lock_path, "a+b")
    except OSError as exc:
        return False, {"error": "cannot open lock file: %s" % exc}

    try:
        while True:
            try:
                _acquire_os_lock(lock_fh, blocking=False)
                break
            except OSError:
                if time.time() - started > wait_seconds:
                    return False, {"error": "lock timeout", "waited": round(time.time() - started, 2)}
                time.sleep(0.01)

        try:
            parent = os.path.dirname(os.path.abspath(path))
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                written = os.write(fd, payload)
                os.fsync(fd)
            finally:
                os.close(fd)
            return True, {"appended": written, "bytes": os.path.getsize(path),
                          "waited": round(time.time() - started, 3)}
        except OSError as exc:
            return False, {"error": "write failed: %s" % exc}
    finally:
        try:
            _release_os_lock(lock_fh)
            lock_fh.close()
        except OSError:
            pass


def selftest():
    """Race real processes through this path, and prove the lock dies with the process."""
    import shutil
    import subprocess
    import tempfile

    tmp = tempfile.mkdtemp(prefix="writer-")
    results = []
    target = os.path.join(tmp, "log.txt")
    open(target, "w").close()

    def ok(name, cond, detail=""):
        results.append(bool(cond))
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name, ("  " + detail) if detail else ""))

    me = os.path.abspath(__file__)
    try:
        # eight processes, three rounds: every line must survive every round
        losses = []
        for run in range(3):
            open(target, "w").close()
            procs = [subprocess.Popen([sys.executable, me, "--file", target,
                                       "--text", "r%d-l%d" % (run, i)])
                     for i in range(8)]
            for p in procs:
                p.wait(timeout=120)
            lines = [ln for ln in open(target, encoding="utf-8").read().splitlines() if ln.strip()]
            if len(lines) != 8 or len(set(lines)) != 8:
                losses.append((run + 1, len(lines), len(set(lines))))
        ok("8 racing processes, 3 rounds: no loss, no duplicate", not losses, str(losses) if losses else "24/24 lines")

        # a single append is exactly one line
        before = len(open(target, encoding="utf-8").read().splitlines())
        ok1, _ = append(target, "solo")
        after = len(open(target, encoding="utf-8").read().splitlines())
        ok("one call writes exactly one line", ok1 and after == before + 1, "%d -> %d" % (before, after))

        # the OS must release the lock when the holder dies, or the pack hangs forever
        holder = subprocess.Popen([sys.executable, "-c",
            "import sys, time; sys.path.insert(0, r'%s');"
            "import writer; writer.LOCKDIR = r'%s';"
            "import os; os.makedirs(r'%s', exist_ok=True);"
            "fh = open(writer._lock_path(r'%s'), 'a+b');"
            "writer._acquire_os_lock(fh); print('held', flush=True); time.sleep(60)"
            % (HERE, os.path.join(tmp, "locks"), os.path.join(tmp, "locks"), target)],
            stdout=subprocess.PIPE, text=True)
        holder.stdout.readline()
        holder.kill()
        holder.wait(timeout=30)
        time.sleep(0.2)
        old_dir = LOCKDIR
        try:
            globals()["LOCKDIR"] = os.path.join(tmp, "locks")
            t0 = time.time()
            ok2, _d = append(target, "after-crash", wait_seconds=10)
            took = time.time() - t0
            ok("a killed holder does not block the next writer", ok2 and took < 5.0,
               "waited %.2fs" % took)
        finally:
            globals()["LOCKDIR"] = old_dir

        # an unwritable target reports failure rather than claiming success
        bad_ok, _ = append(os.path.join(tmp, "f" * 300, "x.txt"), "x")
        ok("an unwritable target reports failure", not bad_ok)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for r in results if r)
    print()
    print('{"selftest": "%s", "checks": %d, "passed": %d}'
          % ("PASS" if passed == len(results) else "FAIL", len(results), passed))
    return 0 if passed == len(results) else 1


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        return selftest()
    ap = argparse.ArgumentParser(description="serialised append: one OS lock, one write")
    ap.add_argument("--file", required=True)
    ap.add_argument("--text", required=True)
    ap.add_argument("--wait", type=float, default=30.0)
    a = ap.parse_args()
    ok, detail = append(a.file, a.text, wait_seconds=a.wait)
    print(json.dumps({"ok": ok, **detail}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
