# aii-context-kit

**Zero-Dependency File-Native Agent Session Memory, OS-Locked Serialised Append, SHA-256 Receipts & Fail-Closed Task Governance.**

By [Aswin V (@opptunist)](https://github.com/opptunist) · Apache-2.0 License · Pure Python 3 Standard Library (`dependencies = []`)

---

## Why This Exists

File-backed agent memory only works if concurrent processes cannot lose lines, overwrite stale state, or claim completion without evidence.

`aii-context-kit` provides six standalone, standard-library-only primitives verified by a live multi-process adversarial suite (`prove.py`):

| Module | Purpose | Verified Selftest / Proof |
|---|---|---|
| [`writer.py`](writer.py) | OS advisory-locked (`msvcrt` / `fcntl`) single-write `O_APPEND` + `fsync` | `4/4` checks pass; `0` losses across `8`- and `16`-process races (vs raw `open("a")` losing lines) |
| [`lock.py`](lock.py) | File mutex with owner attribution and stale-lock reclamation | `9/9` checks pass; `6`-process race elects exactly `1` winner |
| [`state.py`](state.py) | Optimistic-SHA compare-and-swap state updates under lock | `8/8` checks pass; stale writer refused (`conflict`) |
| [`receipts.py`](receipts.py) | Append-only SHA-256 hash-chained audit logs | `3/3` tamper attacks detected (edit, delete, reorder) |
| [`harness.py`](harness.py) | Event-sourced task board requiring exit-`0` acceptance gates & budgets | `11/11` guarantees pass |
| [`prove.py`](prove.py) | Live multi-process adversarial proof harness (plus raw-append control) | `5/5` claims hold across OS processes |

---

## Run All Selftests & Live Adversarial Proof

```bash
python writer.py selftest
python lock.py selftest
python state.py selftest
python receipts.py selftest
python harness.py selftest
python prove.py
```
