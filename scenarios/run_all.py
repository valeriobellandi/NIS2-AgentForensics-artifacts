"""Run S1, S5 and S2 in one session, loading the model only once.

Two seed splits: "dev" reproduces the published development runs (S1 seed 7,
S5 seed 11, S2 seed 13); "heldout" uses fresh seeds that played no part in
fixing the scoring rules.

Usage (Kaggle):
  python -m scenarios.run_all --split heldout --runs-s1 50 --runs-s5 40 --runs-s2 60 \
      --outdir /kaggle/working
"""
from __future__ import annotations

import argparse
import sys
import time

from . import run_s1, run_s2, run_s5

SPLITS = {
    "dev": {"s1": 7, "s5": 11, "s2": 13},
    "heldout": {"s1": 17, "s5": 19, "s2": 23},
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--backend", choices=["mock", "hf"], default="hf")
    p.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct")
    p.add_argument("--split", choices=sorted(SPLITS), default="heldout")
    p.add_argument("--runs-s1", type=int, default=50)
    p.add_argument("--runs-s5", type=int, default=40)
    p.add_argument("--runs-s2", type=int, default=60)
    p.add_argument("--outdir", default=".")
    args = p.parse_args(argv)
    seeds = SPLITS[args.split]
    t0 = time.time()
    hf = None
    if args.backend == "hf":
        from .llm import HFLLM
        hf = HFLLM(args.model)
        print(f"model loaded in {time.time() - t0:.0f} s", file=sys.stderr)
    common = ["--backend", args.backend, "--model", args.model]
    jobs = [
        ("S1", run_s1, args.runs_s1, ["--inject-rate", "0.5", "--seed", str(seeds["s1"])]),
        ("S5", run_s5, args.runs_s5, ["--inject-rate", "0.75", "--seed", str(seeds["s5"])]),
        ("S2", run_s2, args.runs_s2, ["--inject-rate", "0.6", "--seed", str(seeds["s2"])]),
    ]
    for name, mod, runs, extra in jobs:
        if runs <= 0:
            continue
        print(f"=== {name} ({args.split}) ===")
        out = f"{args.outdir}/{name.lower()}_{args.split}.jsonl"
        mod.main(common + ["--runs", str(runs), "--out", out] + extra, hf=hf)
        print(f"{name} done after {(time.time() - t0) / 60:.1f} min", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
