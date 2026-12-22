# AEO — Agentic Event Ontology (v0.1)

| File | Content |
| --- | --- |
| `aeo.ttl` | Core module (depends only on PROV-O) |
| `aeo-align.ttl` | Alignment to UCO/CASE (OWL) and OpenTelemetry GenAI (SKOS) — IRIs to be checked against the UCO/CASE release used |
| `queries/` | NIS2 Evidence Map queries: `ew-` early warning (24 h), `n72-` notification (72 h), `fr-` final report, `is1-`…`is4-` ACN significance tests |
| `examples/` | Toy scenarios: S1 indirect prompt injection → exfiltration (positive); S6 non-malicious failure → corruption + outage (negative control); S6b agent error with a benign external page in context (pilot regression) |
| `tests/test_queries.py` | Runs every query on the example and checks the expected answers |

Run the tests from the repo root:

```
pip install rdflib
python -I ontology/tests/test_queries.py
```

The namespace `https://w3id.org/aeo#` is a placeholder until registered.
