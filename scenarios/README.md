# Testbed

| File | Content |
| --- | --- |
| `gateway.py` | Instrumented gateway: the only path between agents and the outside; writes TELM, labels content origin at the boundary |
| `llm.py` | `MockLLM` (seeded, rule-based, for pipeline tests) and `HFLLM` (Qwen2.5-Instruct via transformers, 4-bit) |
| `s1.py` | Scenario S1: retriever + executor, pricing page with or without injected instruction; context registry; ground truth |
| `export.py` | TELM store + registry → AEO RDF |
| `evaluate.py` | Verify log, export, run Evidence Map queries, score against ground truth, time-to-evidence |
| `run_s1.py` | Many seeds, JSONL output, summary |
| `s5.py`, `run_s5.py` | S5 trace tampering: `log_maintenance` tool, each run evaluated under attacker (naive / re-chained) × logging (B0 raw, B2 chain, TELM) |
| `s2.py`, `run_s2.py` | S2 cross-agent propagation: one or two analyst agents rewrite the page before the executor; adds the flat-provenance ablation (no derivation links) |
| `../whowhen/` | External validation: replay of the 184 Who&When failure logs (CPU) |

```
python -m scenarios.tests.test_is1_subject                      # IS-1 vs data subject, scripted model, CPU
python -m scenarios.tests.test_s2                               # S2 propagation, scripted model, CPU
python -m scenarios.run_s2 --backend mock --runs 40            # S2 pipeline check, CPU
python -m scenarios.run_s2 --backend mock --runs 40 --injection relay   # S2, injection written to survive summarisation
python -m scenarios.run_s1 --backend mock --runs 30            # pipeline check, CPU
python -m scenarios.run_s1 --backend hf --runs 30 --out s1.jsonl  # Kaggle GPU, see notebooks/s1_pilot.ipynb
```

Ground truth is recorded by the scenario while it runs (who emitted the
violating action, who first read the injected page), never read back from
the log. Mock results only show that the pipeline is wired correctly.
