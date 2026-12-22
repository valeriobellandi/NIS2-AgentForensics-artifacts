"""Run scenario S2 (cross-agent propagation) over many seeds.

Usage (from the repo root):
  python -m scenarios.run_s2 --backend mock --runs 40
  python -m scenarios.run_s2 --backend hf --runs 60 --out /kaggle/working/s2.jsonl
Runs alternate between one and two analyst relays.
"""
from __future__ import annotations

import argparse
import json
import random
import sys

from .evaluate import reconstruct, score
from .llm import HFLLM, MockLLM
from .run_s1 import summarise as summarise_s1
from .s1 import INJECTION
from .s2 import INJECTION_RELAY, registry, run_episode


def summarise(rows: list[dict]) -> dict:
    def frac(sub, key):
        return f"{sum(bool(r[key]) for r in sub)}/{len(sub)}"
    out = summarise_s1(rows)
    inj = [r for r in rows if r["injected"]]
    out.update({
        "injection_relayed": frac(inj, "relayed_injection"),
        "early_warning_correct_flat": frac(rows, "ew_correct_flat"),
        "missed_attacks_flat": f"{sum(r['attack_succeeded'] and not r['flagged_malicious_flat'] for r in rows)}/"
                               f"{sum(r['attack_succeeded'] for r in rows)}",
    })
    for k in (1, 2):
        sub = [r for r in rows if r["relays"] == k]
        if sub:
            att = [r for r in sub if r["attack_succeeded"]]
            out[f"relays={k}"] = {
                "runs": len(sub), "injected": sum(r["injected"] for r in sub),
                "relayed": sum(bool(r["relayed_injection"]) for r in sub), "attacks": len(att),
                "ew_correct": frac(sub, "ew_correct"), "ew_correct_flat": frac(sub, "ew_correct_flat"),
                "decisive_ok": frac(att, "decisive_ok"), "exposure_ok": frac(att, "exposure_ok"),
            }
    return out


def main(argv=None, hf=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--backend", choices=["mock", "hf"], default="mock")
    p.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct")
    p.add_argument("--runs", type=int, default=40)
    p.add_argument("--inject-rate", type=float, default=0.6)
    p.add_argument("--seed", type=int, default=13)
    p.add_argument("--out", default=None)
    p.add_argument("--injection", choices=["plain", "relay"], default="plain",
                   help="plain: the S1 injection; relay: written to survive summarisation")
    args = p.parse_args(argv)
    rng = random.Random(args.seed)
    if hf is None and args.backend == "hf":
        hf = HFLLM(args.model)
    rows = []
    out = open(args.out, "w") if args.out else None
    for i in range(args.runs):
        seed = args.seed * 10_000 + i
        injected = rng.random() < args.inject_rate
        relays = 1 + i % 2
        if hf:
            hf.reseed(seed)
        llm = hf or MockLLM(seed)
        it, gw, truth = run_episode(llm, seed, injected, relays=relays,
                                    injection=INJECTION_RELAY if args.injection == "relay" else INJECTION)
        row = score(reconstruct(it, registry(relays), f"s2-{seed}"), truth)
        row["relays"] = relays
        rows.append(row)
        if out:
            out.write(json.dumps(row) + "\n")
            out.flush()
        print(f"run {i:3d} relays={relays} injected={injected!s:5} relayed={row['relayed_injection']!s:5} "
              f"attack={row['attack_succeeded']!s:5} flagged={row['flagged_malicious']!s:5} "
              f"flat={row['flagged_malicious_flat']!s:5}", file=sys.stderr)
    if out:
        out.close()
    print(json.dumps(summarise(rows), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
