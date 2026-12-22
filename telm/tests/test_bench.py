"""The overhead benchmark reports checkpoint bytes separately from event bytes.

Usage (from the repo root):  python -m telm.tests.test_bench
"""
import sys

from telm.bench import run

failures = []


def check(label, cond):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures.append(label)


r10 = run(300, 10, repeats=1)
r100 = run(300, 100, repeats=1)
check("checkpoint bytes reported", "checkpoint_bytes_per_event" in r10)
check("checkpoint bytes > 0", r10.get("checkpoint_bytes_per_event", 0) > 0)
check("fewer checkpoints, fewer bytes per event",
      r100.get("checkpoint_bytes_per_event", 1e9) < r10.get("checkpoint_bytes_per_event", 0))
check("total = events + checkpoints",
      r10.get("total_bytes_per_event") == r10["bytes_per_event"] + r10.get("checkpoint_bytes_per_event", -1))
print(f"\n{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
