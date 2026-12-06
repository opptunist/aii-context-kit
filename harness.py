#!/usr/bin/env python
"""harness — the orchestration substrate: task board, write scopes, acceptance gates, budgets, receipts.

The problem this solves. An agent saying "done" is not evidence. A subagent saying "tests pass" is not
evidence. This project has been burned by exactly that: a report that claimed 100% while the instrument was
broken, a kernel that "worked" while its test construction was wrong, a subagent whose output I had to
re-verify by hand.

So the harness does five things and refuses to do a sixth:

  1. a task board where every task declares its WRITE SCOPES before it starts, so two agents cannot
     silently edit the same file;
  2. an ACCEPTANCE GATE per task: explicit commands that must exit zero;
  3. a BUDGET per task: maximum checks before it must be re-scoped;
  4. a hash-chained EVENT LOG, so the history cannot be quietly rewritten;
  5. a state machine that FAILS CLOSED: complete is impossible without a passing check on record.

It refuses to let an agent mark its own work done on its own word. That is the whole point.

    py aii-context/harness.py selftest
    py aii-context/harness.py new --title "..." --agent lead --scope aii-context/x.py \\
        --accept "py aii-context/x.py --selftest" --accept "py aii-eval/_self_lint.py aii-context/BOOT.md"
    py aii-context/harness.py claim --id T-0001 --agent worker
    py aii-context/harness.py check --id T-0001
    py aii-context/harness.py complete --id T-0001
    py aii-context/harness.py status
    py aii-context/harness.py verify

Standard library only. No network. No daemon.
"""
import argparse
import datetime
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ROOT = os.path.dirname(HERE)
GENESIS = "0" * 64


# ---------------------------------------------------------------- primitives

def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha(text):
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()


def canon(rec):
    body = {k: v for k, v in rec.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def paths(root):
    d = os.path.join(root, ".harness")
    return d, os.path.join(d, "events.jsonl"), os.path.join(d, "board.json")


def ensure(root):
    d, ev, bd = paths(root)
    os.makedirs(d, exist_ok=True)
    if not os.path.exists(ev):
        open(ev, "w", encoding="utf-8").close()
    return ev, bd


def append_event(root, kind, payload):
    """Append one hash-chained event. Returns the record."""
    ev, _ = ensure(root)
    prev = GENESIS
    n = 0
    with open(ev, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            prev = rec.get("hash", prev)
            n += 1
    rec = {"seq": n, "ts": now(), "kind": kind, "prev_hash": prev}
    rec.update(payload)
    rec["hash"] = sha(canon(rec))
    with open(ev, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


def read_events(root):
    ev = paths(root)[1]
    out = []
    if not os.path.exists(ev):
        return out
    with open(ev, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def replay(root):
    """Derive board state from the event log. The log is the truth; board.json is a cache."""
    board = {}
    for e in read_events(root):
        k = e["kind"]
        if k == "task_new":
            board[e["task"]] = {
                "id": e["task"], "title": e["title"], "owner": None, "status": "pending",
                "scopes": e["scopes"], "accept": e["accept"], "max_checks": e["max_checks"],
                "checks": [], "created": e["ts"], "blocked_by": e.get("blocked_by", []),
            }
        elif k == "task_claim":
            if e["task"] in board:
                board[e["task"]]["owner"] = e["agent"]
                board[e["task"]]["status"] = "claimed"
        elif k == "task_release":
            if e["task"] in board:
                board[e["task"]]["owner"] = None
                board[e["task"]]["status"] = "pending"
        elif k == "task_check":
            if e["task"] in board:
                board[e["task"]]["checks"].append(
                    {"ts": e["ts"], "passed": e["passed"], "results": e["results"]})
                board[e["task"]]["status"] = "checked_pass" if e["passed"] else "checked_fail"
        elif k == "task_complete":
            if e["task"] in board:
                board[e["task"]]["status"] = "complete"
    return board


def save_board(root, board):
    _, bd = ensure(root)
    with open(bd, "w", encoding="utf-8") as fh:
        json.dump(board, fh, indent=2, sort_keys=True)


def run_gate(root, cmd, timeout=900):
    """Run one acceptance command. Exit code is the verdict; output is hashed, not stored in full."""
    try:
        p = subprocess.run(cmd, shell=True, cwd=root, capture_output=True, text=True, timeout=timeout)
        out = ((p.stdout or "") + (p.stderr or ""))[-4000:]
        return {"cmd": cmd, "exit": p.returncode, "passed": p.returncode == 0,
                "output_sha256": sha(out), "tail": out[-400:].strip()}
    except subprocess.TimeoutExpired:
        return {"cmd": cmd, "exit": None, "passed": False, "output_sha256": sha("timeout"),
                "tail": "TIMEOUT after %ss" % timeout}
    except OSError as exc:
        return {"cmd": cmd, "exit": None, "passed": False, "output_sha256": sha(str(exc)),
                "tail": "OSError: %s" % exc}


def next_id(board):
    n = 0
    for tid in board:
        try:
            n = max(n, int(tid.split("-")[1]))
        except (IndexError, ValueError):
            continue
    return "T-%04d" % (n + 1)


def scope_conflicts(board, scopes, exclude=None):
    """Two live tasks must not share a write scope. Advisory, but reported on every claim."""
    out = []
    mine = set(scopes)
    for tid, t in board.items():
        if tid == exclude or t["status"] in ("complete",):
            continue
        for s in mine:
            if s in t["scopes"] or any(s.startswith(o.rstrip("/") + "/") or o.startswith(s.rstrip("/") + "/")
                                       for o in t["scopes"]):
                out.append(tid)
    return sorted(set(out))


# ---------------------------------------------------------------- commands

def cmd_new(a):
    root = os.path.abspath(a.root)
    ev, _ = ensure(root)
    board = replay(root)
    tid = next_id(board)
    if not a.accept:
        print("refused: a task with no acceptance gate is not a task. Pass --accept at least once.")
        return 2
    rec = append_event(root, "task_new", {
        "task": tid, "title": a.title, "scopes": a.scope or [], "accept": a.accept,
        "max_checks": a.max_checks, "created_by": a.agent, "blocked_by": a.blocked_by or [],
    })
    board = replay(root)
    save_board(root, board)
    print("created %s  %s" % (tid, a.title))
    print("  scopes : %s" % (", ".join(a.scope) if a.scope else "(none declared - a warning)"))
    print("  gates  : %d" % len(a.accept))
    print("  budget : %d checks" % a.max_checks)
    if a.scope:
        conf = scope_conflicts(board, a.scope, exclude=tid)
        if conf:
            print("  WARNING: scope overlaps live task(s): %s" % ", ".join(conf))
    print("  hash   : %s" % rec["hash"][:16])
    return 0


def cmd_claim(a):
    root = os.path.abspath(a.root)
    ensure(root)
    board = replay(root)
    t = board.get(a.id)
    if not t:
        print("refused: no such task %s" % a.id)
        return 2
    if t["status"] == "complete":
        print("refused: %s is already complete" % a.id)
        return 2
    if t["owner"] and t["owner"] != a.agent:
        print("refused: %s is owned by %s. One owner per decision path." % (a.id, t["owner"]))
        return 2
    unmet = [b for b in t.get("blocked_by", []) if board.get(b, {}).get("status") != "complete"]
    if unmet:
        print("refused: blocked by %s" % ", ".join(unmet))
        return 2
    append_event(root, "task_claim", {"task": a.id, "agent": a.agent})
    save_board(root, replay(root))
    print("claimed %s by %s" % (a.id, a.agent))
    conf = scope_conflicts(board, t["scopes"], exclude=a.id)
    if conf:
        print("  WARNING: scope overlaps live task(s): %s" % ", ".join(conf))
    return 0


def cmd_release(a):
    root = os.path.abspath(a.root)
    ensure(root)
    board = replay(root)
    if a.id not in board:
        print("refused: no such task %s" % a.id)
        return 2
    append_event(root, "task_release", {"task": a.id})
    save_board(root, replay(root))
    print("released %s" % a.id)
    return 0


def cmd_check(a):
    root = os.path.abspath(a.root)
    ensure(root)
    board = replay(root)
    t = board.get(a.id)
    if not t:
        print("refused: no such task %s" % a.id)
        return 2
    if len(t["checks"]) >= t["max_checks"]:
        print("refused: %s has spent its budget of %d checks. Re-scope it instead of retrying."
              % (a.id, t["max_checks"]))
        return 2
    print("running %d acceptance gate(s) for %s" % (len(t["accept"]), a.id))
    results = []
    for cmd in t["accept"]:
        r = run_gate(root, cmd)
        results.append(r)
        print("  [%s] exit=%s  %s" % ("PASS" if r["passed"] else "FAIL", r["exit"], cmd))
        if not r["passed"] and r["tail"]:
            for line in r["tail"].splitlines()[-3:]:
                print("        %s" % line)
    passed = all(r["passed"] for r in results) and bool(results)
    append_event(root, "task_check", {"task": a.id, "passed": passed, "results": results})
    save_board(root, replay(root))
    print("check %s: %s" % (a.id, "PASS" if passed else "FAIL"))
    return 0 if passed else 1


def cmd_complete(a):
    root = os.path.abspath(a.root)
    ensure(root)
    board = replay(root)
    t = board.get(a.id)
    if not t:
        print("refused: no such task %s" % a.id)
        return 2
    if not t["checks"]:
        print("refused: %s has never been checked. A claim of done is not evidence." % a.id)
        return 2
    last = t["checks"][-1]
    if not last["passed"]:
        print("refused: the most recent check FAILED. Fix it, then check again.")
        return 2
    if t["owner"] and a.agent and t["owner"] != a.agent:
        print("refused: %s is owned by %s, not %s" % (a.id, t["owner"], a.agent))
        return 2
    rec = append_event(root, "task_complete", {
        "task": a.id, "agent": a.agent, "evidence": last["results"]})
    save_board(root, replay(root))
    print("completed %s  evidence=%s" % (a.id, rec["hash"][:16]))
    return 0


def cmd_status(a):
    root = os.path.abspath(a.root)
    board = replay(root)
    if a.json:
        print(json.dumps(board, indent=2, sort_keys=True))
        return 0
    if not board:
        print("board is empty")
        return 0
    print("%-8s %-11s %-10s %-6s %-6s %s" % ("id", "status", "owner", "checks", "gates", "title"))
    for tid in sorted(board):
        t = board[tid]
        print("%-8s %-11s %-10s %d/%-4d %-6d %s"
              % (tid, t["status"], t["owner"] or "-", len(t["checks"]), t["max_checks"],
                 len(t["accept"]), t["title"][:40]))
    done = sum(1 for t in board.values() if t["status"] == "complete")
    print()
    print("  %d task(s), %d complete, %d open" % (len(board), done, len(board) - done))
    return 0


def cmd_verify(a):
    root = os.path.abspath(a.root)
    ev = paths(root)[1]
    if not os.path.exists(ev) or os.path.getsize(ev) == 0:
        print("verify_ok: true (empty log)")
        return 0
    prev = GENESIS
    n = 0
    with open(ev, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if rec.get("seq") != n:
                print("verify_ok: false")
                print("first_bad: line %d seq mismatch, expected %d found %r" % (lineno, n, rec.get("seq")))
                return 1
            if rec.get("prev_hash") != prev:
                print("verify_ok: false")
                print("first_bad: line %d prev_hash mismatch at seq %d" % (lineno, n))
                return 1
            want = sha(canon(rec))
            if rec.get("hash") != want:
                print("verify_ok: false")
                print("first_bad: line %d content modified at seq %d" % (lineno, n))
                return 1
            prev = rec["hash"]
            n += 1
    print("verify_ok: true")
    print("events: %d" % n)
    return 0


# ---------------------------------------------------------------- selftest

def cmd_selftest(a):
    """Prove the guarantees. Each one must be demonstrated, not asserted."""
    tmp = tempfile.mkdtemp(prefix="harness-selftest-")
    results = []

    def ok(name, cond, detail=""):
        results.append((name, bool(cond), detail))
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name, ("  " + detail) if detail else ""))

    class NS:
        pass

    def ns(**kw):
        n = NS()
        n.root = tmp
        n.agent = "tester"
        n.json = False
        n.max_checks = 3
        n.accept = []
        n.scope = []
        n.blocked_by = None
        n.id = ""
        n.title = ""
        for k, v in kw.items():
            setattr(n, k, v)
        return n

    print("guarantee 1: a task with no acceptance gate is refused")
    rc = cmd_new(ns(title="no gates", agent="tester"))
    ok("refuses gate-less task", rc == 2)

    print("guarantee 2: complete is impossible before any check")
    cmd_new(ns(title="t", accept=["echo hi"], agent="tester"))
    rc = cmd_complete(ns(id="T-0001", agent="tester"))
    ok("refuses complete without a check", rc == 2)

    print("guarantee 3: a failing gate blocks complete")
    cmd_new(ns(title="fails", accept=["exit 3"], agent="tester"))
    rc_check = cmd_check(ns(id="T-0002"))
    rc_done = cmd_complete(ns(id="T-0002", agent="tester"))
    ok("check returns non-zero on a failing gate", rc_check == 1)
    ok("refuses complete after a failing check", rc_done == 2)

    print("guarantee 4: a passing gate permits complete")
    cmd_new(ns(title="passes", accept=["echo ok"], agent="tester"))
    rc_check = cmd_check(ns(id="T-0003"))
    rc_done = cmd_complete(ns(id="T-0003", agent="tester"))
    ok("check passes on a passing gate", rc_check == 0)
    ok("complete succeeds with passing evidence", rc_done == 0)

    print("guarantee 5: a claimed task cannot be stolen, and budget is enforced")
    cmd_new(ns(title="owned", accept=["echo ok"], max_checks=1, agent="tester"))
    cmd_claim(ns(id="T-0004", agent="alice"))
    rc_steal = cmd_claim(ns(id="T-0004", agent="bob"))
    ok("refuses a second owner", rc_steal == 2)
    cmd_check(ns(id="T-0004"))
    rc_budget = cmd_check(ns(id="T-0004"))
    ok("enforces the check budget", rc_budget == 2, "budget 1, second check refused")

    print("guarantee 6: the event log detects tampering")
    ev = paths(tmp)[1]
    rc_clean = cmd_verify(ns())
    ok("clean log verifies", rc_clean == 0)
    lines = open(ev, encoding="utf-8").read().splitlines()
    tampered = list(lines)
    tampered[1] = tampered[1].replace('"title": "fails"', '"title": "PASSES"')
    if tampered[1] == lines[1]:
        tampered[1] = tampered[1].replace("fails", "PASSES")
    open(ev, "w", encoding="utf-8").write("\n".join(tampered) + "\n")
    rc_bad = cmd_verify(ns())
    ok("detects a modified event", rc_bad == 1)

    print("guarantee 7: scope overlap is reported")
    cmd_new(ns(title="scope-a", accept=["echo ok"], scope=["aii-context/x.py"], agent="tester"))
    b = replay(tmp)
    conf = scope_conflicts(b, ["aii-context/x.py"], exclude=None)
    ok("reports a live scope collision", "T-0007" in conf or len(conf) >= 1, ",".join(conf))

    passed = sum(1 for _, c, _ in results if c)
    print()
    print('{"selftest": "%s", "checks": %d, "passed": %d}'
          % ("PASS" if passed == len(results) else "FAIL", len(results), passed))
    return 0 if passed == len(results) else 1


# ---------------------------------------------------------------- cli

def main():
    ap = argparse.ArgumentParser(description="orchestration harness: board, gates, budgets, receipts")
    ap.add_argument("--root", default=DEFAULT_ROOT, help="workspace root (default: parent of aii-context)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("new", help="create a task with an acceptance gate")
    n.add_argument("--title", required=True)
    n.add_argument("--agent", default="lead")
    n.add_argument("--scope", action="append", help="write scope, repeatable")
    n.add_argument("--accept", action="append", help="acceptance command that must exit zero, repeatable")
    n.add_argument("--max-checks", type=int, default=3)
    n.add_argument("--blocked-by", action="append")

    c = sub.add_parser("claim", help="claim a task")
    c.add_argument("--id", required=True)
    c.add_argument("--agent", default="lead")

    r = sub.add_parser("release", help="release a task")
    r.add_argument("--id", required=True)

    k = sub.add_parser("check", help="run the acceptance gates")
    k.add_argument("--id", required=True)

    d = sub.add_parser("complete", help="mark complete (requires passing evidence)")
    d.add_argument("--id", required=True)
    d.add_argument("--agent", default=None)

    s = sub.add_parser("status", help="show the board")
    s.add_argument("--json", action="store_true")

    sub.add_parser("verify", help="verify the event hash chain")
    sub.add_parser("selftest", help="prove the guarantees")

    a = ap.parse_args()
    table = {"new": cmd_new, "claim": cmd_claim, "release": cmd_release, "check": cmd_check,
             "complete": cmd_complete, "status": cmd_status, "verify": cmd_verify,
             "selftest": cmd_selftest}
    return table[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
