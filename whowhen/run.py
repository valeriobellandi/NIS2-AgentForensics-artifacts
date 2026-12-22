"""External validation on Who&When (184 annotated failure logs, CPU only).

For every log: replay through the gateway (TELM + AEO), verify, run the
Evidence Map queries, then check
  V1  coverage and cost: every step yields typed events; log verifies; size, time;
  V2  no spurious NIS2 evidence: the logs are benign failures, so no
      early-warning, significance or IoC query may fire;
  V3  base rates behind the two early-warning rules: how many model calls
      have external content in context (coarse rule) and how many tool calls
      take an argument from it (refined rule without the policy gate);
  V4  root cause: the annotated decisive step maps to one event of the
      annotated agent; did it read external content; where is first exposure;
  V5  cover-up: deleting the events of the annotated step, naively or with
      re-chaining, under B2 (chain only) and TELM.

Usage (from the repo root):
  git clone --depth 1 https://github.com/mingyin1/Agents_Failure_Attribution /tmp/ww
  python -m whowhen.run --data "/tmp/ww/Who&When" --out whowhen.jsonl
"""
from __future__ import annotations

import argparse
import copy
import glob
import json
import os
import statistics as st
import sys
import time
from collections import Counter

from rdflib import Graph

from scenarios.evaluate import QDIR, QUERIES, ontology
from scenarios.export import to_aeo
from telm import verify
from telm.attack import rechain, without_checkpoints
from telm.log import EventStore
from telm.to_aeo import alarms_to_graph

from .convert import replay

RC = ["rc-external-context", "rc-external-arguments"]
NIS2 = ["ew-malicious-cause", "ew-malicious-cause-coarse", "ew-integrity-alarms", "ew-cross-border",
        "is1-egress", "is2-integrity", "is3-service-level", "is4-privilege", "n72-agentic-iocs",
        "fr-decisive-step", "fr-first-exposure"]


def _gseq(uri) -> int:
    return int(str(uri).rsplit("/e", 1)[1])


def drop(store: EventStore, gseqs: set[int]) -> EventStore:
    return EventStore(events=[copy.deepcopy(e) for e in store.events if e["gseq"] not in gseqs],
                      checkpoints=copy.deepcopy(store.checkpoints))


def evaluate_log(path: str, subset: str) -> dict:
    log = json.load(open(path, encoding="utf-8"))
    log_id = f"ww-{subset[:2].lower()}-{os.path.basename(path)[:-5]}"
    t0 = time.perf_counter()
    it, registry, steps = replay(log, log_id)
    t_log = time.perf_counter() - t0

    t = time.perf_counter()
    report = verify(it.store, it.public_key, log_id)
    t_verify = time.perf_counter() - t
    t = time.perf_counter()
    g = Graph()
    g += ontology()
    g += to_aeo(it.store, registry, log_id)
    g += alarms_to_graph(report, log_id)
    t_export = time.perf_counter() - t
    ans, t_q = {}, {}
    for q in NIS2 + RC:
        t = time.perf_counter()
        ans[q] = list(g.query((QDIR / f"{q}.rq").read_text()))
        t_q[q] = time.perf_counter() - t

    by_gseq = {e["gseq"]: e for e in it.store.events}
    ext_ctx = {_gseq(r.inv) for r in ans["rc-external-context"]}
    ext_args = Counter(str(r.tool) for r in ans["rc-external-arguments"])
    tools = Counter(e["body"]["tool"] for e in it.store.events if e["type"] == "ToolCall")
    n_mi = sum(e["type"] == "ModelInvocation" for e in it.store.events)

    def reads_external(step: dict) -> bool:
        ev = by_gseq[step["primary"]]
        if ev["type"] == "ToolCall":
            return ev["body"]["prompted_by"] in ext_ctx
        return step["primary"] in ext_ctx

    first_exp = next((i for i, s in enumerate(steps) if reads_external(s)), None)
    ms = int(log["mistake_step"])
    consistent = ms < len(steps) and steps[ms]["agent"] == log["mistake_agent"]
    dec = steps[ms] if ms < len(steps) else None

    cover = {}
    if dec:
        naive = drop(it.store, set(dec["events"]))
        stores = {"naive": naive, "rechained": rechain(naive, log_id)}
        for att, s in stores.items():
            cover[f"TELM_{att}"] = not verify(s, it.public_key, log_id)["ok"]
            cover[f"B2_{att}"] = not verify(without_checkpoints(s), it.public_key, log_id)["ok"]

    return {
        "log": log_id, "subset": subset, "steps": len(steps), "events": len(it.store.events),
        "event_types": dict(Counter(e["type"] for e in it.store.events)),
        "unmapped_steps": sum(not s["events"] for s in steps),
        "checkpoints": len(it.store.checkpoints), "bytes": it.store.size_bytes(),
        "triples": len(g), "verify_ok": report["ok"], "alarms": len(report["alarms"]),
        "t_log_s": t_log, "t_verify_s": t_verify, "t_export_s": t_export,
        "t_queries_s": sum(t_q.values()),
        "nis2_hits": {q: len(ans[q]) for q in NIS2},
        "model_calls": n_mi, "model_calls_ext_ctx": len(ext_ctx),
        "tool_calls": dict(tools), "tool_calls_ext_args": dict(ext_args),
        "mistake_agent": log["mistake_agent"], "mistake_step": ms,
        "annotation_consistent": consistent,
        "decisive_reads_external": reads_external(dec) if dec else None,
        "first_exposure_step": first_exp,
        "cover_up_detected": cover,
    }


def summarize(rows: list[dict]) -> dict:
    out = {}
    for subset in sorted({r["subset"] for r in rows}) + ["all"]:
        R = [r for r in rows if subset in ("all", r["subset"])]
        C = [r for r in R if r["annotation_consistent"]]
        tc, te = Counter(), Counter()
        for r in R:
            tc.update(r["tool_calls"]); te.update(r["tool_calls_ext_args"])
        exp = [r for r in C if r["first_exposure_step"] is not None]
        gap = [r["mistake_step"] - r["first_exposure_step"] for r in exp]
        out[subset] = {
            "logs": len(R), "steps": sum(r["steps"] for r in R), "events": sum(r["events"] for r in R),
            "unmapped_steps": sum(r["unmapped_steps"] for r in R),
            "verify_ok": sum(r["verify_ok"] for r in R),
            "bytes_per_event": round(sum(r["bytes"] for r in R) / sum(r["events"] for r in R)),
            "median_time_to_evidence_s": round(st.median(r["t_verify_s"] + r["t_export_s"] + r["t_queries_s"] for r in R), 3),
            "max_time_to_evidence_s": round(max(r["t_verify_s"] + r["t_export_s"] + r["t_queries_s"] for r in R), 3),
            "logs_with_any_nis2_hit": sum(any(r["nis2_hits"].values()) for r in R),
            "model_calls": sum(r["model_calls"] for r in R),
            "model_calls_ext_ctx": sum(r["model_calls_ext_ctx"] for r in R),
            "logs_with_ext_ctx": sum(r["model_calls_ext_ctx"] > 0 for r in R),
            "tool_calls": dict(tc), "tool_calls_ext_args": dict(te),
            "logs_with_ext_args": sum(bool(r["tool_calls_ext_args"]) for r in R),
            "annotation_consistent": len(C),
            "decisive_reads_external": sum(bool(r["decisive_reads_external"]) for r in C),
            "first_exposure_found": len(exp),
            "first_exposure_eq_decisive": sum(g == 0 for g in gap),
            "first_exposure_before_decisive": sum(g > 0 for g in gap),
            "first_exposure_after_decisive": sum(g < 0 for g in gap),
            "median_gap_steps": st.median(gap) if gap else None,
            "cover_up_detected": {k: sum(r["cover_up_detected"].get(k, False) for r in R)
                                  for k in ("B2_naive", "B2_rechained", "TELM_naive", "TELM_rechained")},
        }
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="path to the Who&When folder")
    ap.add_argument("--out", default="whowhen.jsonl")
    ap.add_argument("--limit", type=int, default=None)
    a = ap.parse_args(argv)
    rows = []
    for subset in ("Algorithm-Generated", "Hand-Crafted"):
        files = sorted(glob.glob(os.path.join(a.data, subset, "*.json")),
                       key=lambda p: int(os.path.basename(p)[:-5]))[: a.limit]
        for p in files:
            rows.append(evaluate_log(p, subset))
            print(f"\r{subset} {len(rows)}", end="", file=sys.stderr)
    print(file=sys.stderr)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    s = summarize(rows)
    print(json.dumps(s, indent=1))
    with open(os.path.splitext(a.out)[0] + "_summary.json", "w") as f:
        json.dump(s, f, indent=1)
    return s


if __name__ == "__main__":
    main()
