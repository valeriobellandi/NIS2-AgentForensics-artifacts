# TELM — Tamper-Evident Log Model

| File | Content |
| --- | --- |
| `log.py` | `Interceptor`: per-channel hash chains, global sequence, signed Merkle checkpoints, heartbeats |
| `verify.py` | Verifier working only from the store and the public key; returns alarms |
| `attack.py` | Attacker helpers for S5: re-chain a store without the key; strip checkpoints (baseline B1 in the paper, `B2_chain` in the run logs) |
| `to_aeo.py` | Exports alarms as AEO `IntegrityAlarm` individuals (queried by `ontology/queries/ew-integrity-alarms.rq`) |
| `tests/test_tamper.py` | 12 tamper cases (scenario S5 without models) |
| `bench.py` | Overhead micro-benchmark (RQ5, preliminary) |

## Threat model in one line

The attacker (a compromised or misaligned agent) can read and rewrite the
event store, recompute hashes and renumber sequences, but does not hold the
interceptor's Ed25519 signing key. The interceptor keeps the chain heads in its
own memory and seals from there, not from the store.

## What is detected

| Tampering | Alarm |
| --- | --- |
| Event altered | `ChainBreak` |
| Event deleted or inserted (naive) | `SequenceGap` / `ChainBreak` |
| Deletion, insertion, alteration, reordering re-chained without the key | `CheckpointMismatch` |
| Sealed tail truncated | `CheckpointMismatch` |
| Checkpoints re-signed with another key | `CheckpointMismatch` (bad signature) |
| Logging stopped | `LoggingStopped` |
| Tampering not yet sealed | not detected until the next checkpoint (exposure window) |

Not covered: what a tool really did (the log proves what crossed the
interception boundary) and compromise of the interceptor itself.

## Run

```
pip install cryptography rdflib
python -m telm.tests.test_tamper
python -m telm.bench 10000
```
