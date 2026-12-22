# NIS2 Agent Forensics — artifacts

Code, ontology, queries and tests for the paper *Forensic Readiness for LLM
Multi-Agent Systems under NIS2: A Tamper-Evident Log Model and an Agentic
Event Ontology* (V. Bellandi, Università degli Studi di Milano; submitted).

- **AEO** (`ontology/`): Agentic Event Ontology, extending W3C PROV-O, with
  alignment modules to UCO/CASE and the OpenTelemetry GenAI conventions, the
  SPARQL queries of the NIS2 Evidence Map, and worked examples.
- **TELM** (`telm/`; the store-only chain baseline is B1 in the paper and `B2_chain` in the run logs): tamper-evident log model — out-of-band interceptor,
  per-channel hash chains, Ed25519-signed Merkle checkpoints, verifier and
  tamper tests.
- **Scenarios** (`scenarios/`): gateway, scenarios S1 (indirect prompt
  injection), S2 (relay between agents), S5 (trace tampering), scoring, STIX
  2.1 export of agentic IoCs.
- **Who&When replay** (`whowhen/`): replays the public Who&When failure logs
  through gateway, TELM and AEO.
- **Notebooks** (`notebooks/`): Kaggle runs with Qwen2.5-7B-Instruct.

All data are synthetic; no real operator or personal data are used.

## Run logs

Per-run results of all model runs (development and held-out) and of the
Who&When replay: Kaggle dataset, CC BY-SA 4.0,
https://doi.org/10.34740/kaggle/dsv/24778730

## Reproducing the CPU results

```
pip install -r requirements.txt
python ontology/tests/test_queries.py          # Evidence Map queries on the worked examples
python -m scenarios.tests.test_is1_subject     # IS-1 and the data subject, end to end
python -m scenarios.tests.test_s2              # relay scenario with a scripted model
python -m scenarios.tests.test_run_all         # runner, mock backend
python -m scenarios.tests.test_stix            # STIX 2.1 export, OASIS validator
python -m telm.tests.test_tamper                # TELM tamper detection
python -m telm.tests.test_anchor                # trust anchor: latest signed checkpoint
python -m telm.tests.test_bench                 # overhead benchmark reports checkpoint bytes
python -m telm.bench                            # overhead (Sect. 6 of the paper)
python -m scenarios.run_all --backend mock --split dev --runs-s1 100   # scripted runs as in the paper
git clone --depth 1 https://github.com/mingyin1/Agents_Failure_Attribution /tmp/ww
python -m whowhen.run --data "/tmp/ww/Who&When" --out whowhen.jsonl
```

Runs with Qwen2.5-7B-Instruct need a GPU: import `notebooks/heldout_run.ipynb`
into Kaggle (GPU T4 x2) and run its single cell.

An example STIX 2.1 bundle is in `ontology/examples/s1-agentic-iocs.stix.json`.

## Licence

- Code (`scenarios/`, `telm/`, `whowhen/`, `notebooks/`): MIT, see `LICENSE`.
- Ontology, queries and examples (`ontology/`): CC BY-SA 4.0, see `ontology/LICENSE`.
