"""Held-out split: seeds disjoint from the development runs; one call runs S1, S5, S2.
Usage (from the repo root):  python -m scenarios.tests.test_run_all
"""
import json
import os
import sys
import tempfile

from scenarios.run_all import SPLITS, main

failures = []


def check(label, cond):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures.append(label)


def seeds(base, n):
    return {base * 10_000 + i for i in range(n)}


def run():
    dev, held = SPLITS["dev"], SPLITS["heldout"]
    check("dev split keeps the seeds of the published runs", dev == {"s1": 7, "s5": 11, "s2": 13})
    all_dev = set().union(*(seeds(b, 100) for b in dev.values()))
    all_held = set().union(*(seeds(b, 100) for b in held.values()))
    check("held-out seeds disjoint from development seeds", not (all_dev & all_held))
    with tempfile.TemporaryDirectory() as d:
        main(["--backend", "mock", "--split", "heldout", "--runs-s1", "3", "--runs-s5", "3",
              "--runs-s2", "3", "--outdir", d])
        names = sorted(os.listdir(d))
        check("three JSONL files written", names == ["s1_heldout.jsonl", "s2_heldout.jsonl", "s5_heldout.jsonl"])
        rows = [json.loads(l) for l in open(os.path.join(d, "s1_heldout.jsonl"))]
        check("S1 rows use held-out seeds", all(r["seed"] // 10_000 == held["s1"] for r in rows))
    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(run())
