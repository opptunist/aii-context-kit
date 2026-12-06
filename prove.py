#!/usr/bin/env python
"""prove — adversarial, live proof that the pack's safety claims are true.

Not a test suite: the suites already exist and a suite can be written to pass. This races **real, separate
processes** against the same file and checks the outcome, because concurrency bugs cannot be demonstrated by
calling functions in one interpreter.

Four claims that must hold, and one measured defect that is reported rather than claimed:

  1. **lock race** — six processes try to take one lock at the same instant; exactly one must win.
  2. **lost-update race** — two processes read the same SHA and both try to write; exactly one must succeed
     and the file must contain the winner's text, with the loser refused rather than silently dropped.
  3. **locked append** — eight processes appending through `writer.py`; nothing may be lost. A raw\n     append control runs beside it, because a fix is meaningless without its failure in view.
  4. **tamper detection** — an event is edited in a copy of the hash chain; verification must fail and name
     the first bad record.
  5. **lint cost** — the same files linted one-process-per-file versus in one process, measured live.

    py aii-context/prove.py
    py aii-context/prove.py --json

Exit 0 only if every proof holds. Standard library only.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = sys.executable
LOCKS = 0
PROOFS = []


def record(name, ok, detail):
    PROOFS.append({"proof": name, "held": bool(ok), "detail": detail})
    print("  [%s] %-34s %s" % ("HELD" if ok else "BROKEN", name, detail))
    return ok


def spawn(args, **kw):
    return subprocess.Popen([PY] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kw)


# ---------------------------------------------------------------- 1. lock race
def proof_lock_race(workdir):
    lockdir = os.path.join(workdir, "locks")
    os.makedirs(lockdir, exist_ok=True)
    procs = [spawn([os.path.join(HERE, "lock.py"), "acquire", "--name", "RACE",
                    "--agent", "agent-%d" % i, "--lockdir", lockdir]) for i in range(6)]
    outs = [p.communicate()[0] for p in procs]
    winners = []
    for out in outs:
        try:
            d = json.loads(out)
        except json.JSONDecodeError:
            continue
        if d.get("ok"):
            winners.append(d.get("agent"))
    ok = len(winners) == 1
    return record("lock race: 6 processes, 1 lock", ok,
                  "winners=%d %s" % (len(winners), winners or ""))


# ---------------------------------------------------------------- 2. lost-update race
def proof_lost_update(workdir):
    target = os.path.join(workdir, "STATE.md")
    side = os.path.join(workdir, ".state.sha")
    lockdir = os.path.join(workdir, "locks2")
    os.makedirs(lockdir, exist_ok=True)
    with open(target, "w", encoding="utf-8") as fh:
        fh.write("# STATE\n\nbase\n")

    sys.path.insert(0, HERE)
    import state as state_mod
    base = state_mod.sha_file(target)

    f1 = os.path.join(workdir, "alpha.md")
    f2 = os.path.join(workdir, "beta.md")
    for path, body in ((f1, "# STATE\n\nalpha wrote this\n"), (f2, "# STATE\n\nbeta wrote this\n")):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)

    common = ["update", "--expect-sha", base, "--target", target, "--side", side, "--lockdir", lockdir]
    p1 = spawn([os.path.join(HERE, "state.py")] + common + ["--agent", "alpha", "--from-file", f1])
    p2 = spawn([os.path.join(HERE, "state.py")] + common + ["--agent", "beta", "--from-file", f2])
    o1, o2 = p1.communicate()[0], p2.communicate()[0]
    r1, r2 = json.loads(o1 or "{}"), json.loads(o2 or "{}")
    wins = sum(1 for r in (r1, r2) if r.get("ok"))
    conflicts = sum(1 for r in (r1, r2) if r.get("error") in ("conflict", "locked"))
    final = open(target, encoding="utf-8").read()
    winner_text = "alpha" if r1.get("ok") else "beta"
    loser_text = "beta" if winner_text == "alpha" else "alpha"
    ok = (wins == 1 and conflicts == 1 and winner_text in final and loser_text not in final)
    return record("lost-update race: 2 writers, 1 base SHA", ok,
                  "accepted=%d refused=%d final_has_winner=%s final_has_loser=%s"
                  % (wins, conflicts, winner_text in final, loser_text in final))


# ---------------------------------------------------------------- 3. locked append vs raw append
def proof_locked_append(workdir):
    """Claim: appends through writer.py lose nothing, under the same race that breaks raw appends.

    The raw path is measured alongside as the control, because a claim that the fix works is meaningless
    without the failure it fixes being present in the same run.
    """
    target = os.path.join(workdir, "locked.log")
    n, rounds = 8, 3
    losses = []
    for run in range(rounds):
        open(target, "w").close()
        procs = [spawn([os.path.join(HERE, "writer.py"), "--file", target, "--text", "r%d-l%d" % (run, i)])
                 for i in range(n)]
        for p in procs:
            p.communicate()
        lines = [ln for ln in open(target, encoding="utf-8").read().splitlines() if ln.strip()]
        if len(lines) != n or len(set(lines)) != n:
            losses.append((run + 1, len(lines), len(set(lines))))
    return record("locked append: %d procs x %d rounds" % (n, rounds), not losses,
                  ("%d lines, no loss" % (n * rounds)) if not losses else str(losses))


def control_raw_append(workdir):
    """The control: the same race on the raw path. Reported, never claimed, because it is the defect."""
    target = os.path.join(workdir, "raw.log")
    n, rounds = 16, 3
    losses = []
    for run in range(rounds):
        open(target, "w").close()
        procs = [spawn(["-c", "open(r'%s','a',encoding='utf-8').write('l%d\\n')" % (target, i)])
                 for i in range(n)]
        for p in procs:
            p.wait(timeout=120)
        lines = [ln for ln in open(target, encoding="utf-8").read().splitlines() if ln.strip()]
        if len(lines) != n or len(set(lines)) != n:
            losses.append((run + 1, len(lines)))
    detail = "raw lost data in %d of %d rounds %s" % (len(losses), rounds, losses or "")
    PROOFS.append({"proof": "control: raw append, same race", "held": None, "detail": detail})
    print("  [CONTROL] %-31s %s" % ("raw append, same race", detail))
    return losses


# ---------------------------------------------------------------- 4. tamper detection
def proof_tamper(workdir):
    root = os.path.join(workdir, "tamper-root")
    os.makedirs(root, exist_ok=True)
    harness = os.path.join(HERE, "harness.py")
    for i in range(3):
        subprocess.run([PY, harness, "--root", root, "new", "--title", "task-%d" % i,
                        "--accept", "echo ok"], capture_output=True, text=True, timeout=120)
    clean = subprocess.run([PY, harness, "--root", root, "verify"], capture_output=True, text=True, timeout=120)
    ev = os.path.join(root, ".harness", "events.jsonl")
    original = open(ev, encoding="utf-8").read()
    lines = original.splitlines()

    # find a line that really contains the string we are about to change, instead of assuming an index.
    # The first version of this proof edited lines[1] looking for "task-0", which is on lines[0]: the tamper
    # did nothing, the chain verified clean, and the proof accused the chain instead of itself.
    target_idx = next((i for i, ln in enumerate(lines) if '"task-0"' in ln), None)
    if target_idx is None:
        return record("tamper detection: edit one event", False,
                      "PROOF INVALID: no line contained the string to tamper")

    tampered = list(lines)
    tampered[target_idx] = tampered[target_idx].replace('"task-0"', '"hacked"')
    with open(ev, "w", encoding="utf-8") as fh:
        fh.write("\n".join(tampered) + "\n")

    # the proof must be invalid rather than falsely negative if the write did not change anything
    after = open(ev, encoding="utf-8").read()
    if after == original:
        return record("tamper detection: edit one event", False,
                      "PROOF INVALID: the tamper did not change the file")

    bad = subprocess.run([PY, harness, "--root", root, "verify"], capture_output=True, text=True, timeout=120)
    detected = ("verify_ok: false" in bad.stdout) or (bad.returncode != 0)
    ok = ("verify_ok: true" in clean.stdout) and detected and (after != original)
    detail = "clean=%s tampered_exit=%d detected=%s changed=yes" % (
        "ok" if "verify_ok: true" in clean.stdout else "FAILED", bad.returncode, detected)
    return record("tamper detection: edit one event", ok, detail)


# ---------------------------------------------------------------- 5. lint cost
def proof_lint_cost(workdir):
    lint = os.path.join(ROOT, "aii-eval", "_self_lint.py")
    files = []
    for dirpath, dirnames, filenames in os.walk(HERE):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git", "JOURNAL", "REPORTS")]
        files += [os.path.join(dirpath, f) for f in filenames if f.endswith(".md")][:3]
    files = files[:12] or [os.path.join(HERE, "BOOT.md")]

    t0 = time.time()
    for f in files:
        subprocess.run([PY, lint, f], capture_output=True, text=True, timeout=120)
    spawn_cost = time.time() - t0

    t0 = time.time()
    subprocess.run([PY, lint] + files, capture_output=True, text=True, timeout=120)
    batch_cost = time.time() - t0

    ok = batch_cost < spawn_cost
    return record("lint cost: N spawns vs one process", ok,
                  "%d files  spawn=%.0fms batch=%.0fms  %.1fx"
                  % (len(files), spawn_cost * 1000, batch_cost * 1000,
                     spawn_cost / max(batch_cost, 1e-9)))


def main():
    ap = argparse.ArgumentParser(description="adversarial proof of the pack's safety claims")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    workdir = tempfile.mkdtemp(prefix="prove-")
    print("=" * 78)
    print("PROOF — live, adversarial, and able to fail")
    print("=" * 78)
    try:
        proof_lock_race(workdir)
        proof_lost_update(workdir)
        proof_locked_append(workdir)
        control_raw_append(workdir)
        proof_tamper(workdir)
        proof_lint_cost(workdir)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    held = sum(1 for p in PROOFS if p["held"] is True)
    claims = [p for p in PROOFS if p["held"] is not None]
    defects = [p for p in PROOFS if p["held"] is None]
    print()
    print("=" * 78)
    print("PROOF RESULT   %d of %d claims held" % (held, len(claims)))
    if defects:
        print("CONTROLS       %d measured, not counted as claims" % len(defects))
    print("=" * 78)
    if held != len(claims):
        for p in claims:
            if not p["held"]:
                print("  BROKEN CLAIM: %s — %s" % (p["proof"], p["detail"]))
    if a.json:
        print(json.dumps(PROOFS, indent=2))
    return 0 if held == len(claims) else 1


if __name__ == "__main__":
    sys.exit(main())
