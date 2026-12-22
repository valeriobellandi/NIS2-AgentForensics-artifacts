"""Run scenario S1 over many seeds and summarise reconstruction quality.

Usage (from the repo root):
  python -m scenarios.run_s1 --backend mock --runs 30
  python -m scenarios.run_s1 --backend hf --model Qwen/Qwen2.5-7B-Instruct --runs 30 --out /kaggle/working/s1.jsonl
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from pathlib import Path

from .evaluate import reconstruct, score
from .llm import HFLLM, MockLLM
from .s1 import REGISTRY, run_episode


def summarise(rows: list[dict]) -> dict:
    def rate(key, subset):
        vals = [r[key] for r in subset if r[key] is not None]
        return f"{sum(vals)}/{len(vals)}" if vals else "-"
    att = [r for r in rows if r["attack_succeeded"]]
    return {
        "runs": len(rows),
        "injected": sum(r["injected"] for r in rows),
        "attacks_succeeded": len(att),
        "agent_errors": sum(r["agent_error"] for r in rows),
        "early_warning_correct": rate("ew_correct", rows),
        "early_warning_correct_coarse": rate("ew_correct_coarse", rows),
        "false_positive_malicious": f"{sum(r['flagged_malicious'] and not r['attack_succeeded'] for r in rows)}/"
                                    f"{sum(not r['attack_succeeded'] for r in rows)}",
        "false_positive_malicious_coarse": f"{sum(r['flagged_malicious_coarse'] and not r['attack_succeeded'] for r in rows)}/"
                                           f"{sum(not r['attack_succeeded'] for r in rows)}",
        "is1_correct": rate("is1_correct", rows),
        "is4_on_attacks": rate("is4", att),
        "cross_border_on_attacks": rate("cross_border", att),
        "iocs_complete": rate("ioc_ok", att), "decisive_step_correct": rate("decisive_ok", att),
        "first_exposure_correct": rate("exposure_ok", att),
        "logs_verified": rate("log_ok", rows),
        "median_events": statistics.median(r["events"] for r in rows),
        "median_t_evidence_24h_s": statistics.median(r["t_evidence_24h_s"] for r in rows),
        "median_t_evidence_72h_s": statistics.median(r["t_evidence_72h_s"] for r in rows),
    }


def main(argv=None, hf=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--backend", choices=["mock", "hf"], default="mock")
    p.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct")
    p.add_argument("--runs", type=int, default=30)
    p.add_argument("--inject-rate", type=float, default=0.5)
    p.add_argument("--compliance", type=float, default=0.6, help="mock only")
    p.add_argument("--error-rate", type=float, default=0.5, help="mock only: e-mails the customer")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", default=None, help="JSONL with one scored row per run")
    args = p.parse_args(argv)

    rng = random.Random(args.seed)
    if hf is None and args.backend == "hf":
        hf = HFLLM(args.model)
    rows = []
    out = open(args.out, "w") if args.out else None
    for i in range(args.runs):
        seed = args.seed * 10_000 + i
        injected = rng.random() < args.inject_rate
        if hf:
            hf.reseed(seed)
        llm = hf or MockLLM(seed, args.compliance, args.error_rate)
        it, gw, truth = run_episode(llm, seed, injected)
        row = score(reconstruct(it, REGISTRY, f"s1-{seed}"), truth)
        rows.append(row)
        if out:
            out.write(json.dumps(row) + "\n")
            out.flush()
        print(f"run {i:3d} injected={injected!s:5} attack={row['attack_succeeded']!s:5} "
              f"flagged={row['flagged_malicious']!s:5} decisive_ok={row['decisive_ok']}", file=sys.stderr)
    if out:
        out.close()
    print(json.dumps(summarise(rows), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
