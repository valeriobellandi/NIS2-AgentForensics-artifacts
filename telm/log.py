"""TELM: tamper-evident log model for LLM multi-agent systems.

The Interceptor sits outside agent control (on model calls, tool calls and the
message bus). It appends events to an EventStore that agents may be able to
write to, and it keeps the authoritative chain heads in its own memory. Every
`checkpoint_every` events, and on every heartbeat, it seals what was appended
since the last checkpoint: a Merkle root over the event hashes plus the head of
every channel, signed with a key the agents never see.

Guarantees (checked by verify.py):
  * alteration of a stored event            -> ChainBreak (hash mismatch)
  * deletion / insertion inside a channel   -> SequenceGap / ChainBreak
  * deletion or insertion re-chained by an attacker without the key
                                            -> CheckpointMismatch
  * reordering across channels              -> OrderViolation / CheckpointMismatch
  * logging stopped                         -> LoggingStopped (heartbeat gap)
Not guaranteed: tampering with events not yet sealed is detected only once
the next checkpoint is written (exposure window), and the log proves what
crossed the interception boundary, not what a tool really did.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def genesis(log_id: str, channel: str) -> str:
    return sha256(f"TELM-genesis|{log_id}|{channel}".encode())


def event_hash(record: dict) -> str:
    """Hash of a record, covering everything but its own 'hash' field."""
    content = {k: v for k, v in record.items() if k != "hash"}
    return sha256(bytes.fromhex(record["prev"]) + canonical(content))


def merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return sha256(b"TELM-empty")
    level = [bytes.fromhex(h) for h in hashes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
    return level[0].hex()


def checkpoint_digest(cp: dict) -> bytes:
    return canonical({k: v for k, v in cp.items() if k != "sig"})


@dataclass
class EventStore:
    """Storage that agents may be able to modify (the threat-model assumption)."""
    events: list[dict] = field(default_factory=list)
    checkpoints: list[dict] = field(default_factory=list)  # held by the interceptor

    def size_bytes(self) -> int:
        return sum(len(canonical(e)) for e in self.events)


class Interceptor:
    def __init__(self, log_id: str, key: Ed25519PrivateKey | None = None,
                 checkpoint_every: int = 100, store: EventStore | None = None):
        self.log_id = log_id
        self.key = key or Ed25519PrivateKey.generate()
        self.public_key = self.key.public_key()
        self.checkpoint_every = checkpoint_every
        self.store = store or EventStore()
        self.gseq = 0
        self.heads: dict[str, tuple[int, str]] = {}   # channel -> (seq, hash)
        self.pending: list[str] = []                  # hashes since last checkpoint
        self.last_cp_hash = sha256(f"TELM-cp-genesis|{log_id}".encode())
        self.last_cp_gseq = 0

    def append(self, channel: str, etype: str, agent: str | None,
               body: dict, ts: float) -> dict:
        seq, prev = self.heads.get(channel, (0, genesis(self.log_id, channel)))
        self.gseq += 1
        record = {
            "log": self.log_id, "gseq": self.gseq, "channel": channel,
            "seq": seq + 1, "ts": ts, "type": etype, "agent": agent,
            "body": body, "body_hash": sha256(canonical(body)), "prev": prev,
        }
        record["hash"] = event_hash(record)
        self.heads[channel] = (seq + 1, record["hash"])
        self.pending.append(record["hash"])
        self.store.events.append(dict(record))        # the store gets a copy
        if len(self.pending) >= self.checkpoint_every:
            self.checkpoint(ts)
        return record

    def heartbeat(self, ts: float) -> dict:
        rec = self.append("telm", "heartbeat", None, {}, ts)
        self.checkpoint(ts)
        return rec

    def checkpoint(self, ts: float) -> dict:
        cp = {
            "log": self.log_id, "cp_seq": len(self.store.checkpoints) + 1,
            "ts": ts, "from_gseq": self.last_cp_gseq + 1, "to_gseq": self.gseq,
            "merkle_root": merkle_root(self.pending),
            "heads": {c: [s, h] for c, (s, h) in sorted(self.heads.items())},
            "prev_cp": self.last_cp_hash,
        }
        cp["sig"] = self.key.sign(checkpoint_digest(cp)).hex()
        self.store.checkpoints.append(cp)
        self.last_cp_hash = sha256(canonical(cp))
        self.last_cp_gseq = self.gseq
        self.pending = []
        return cp


def trusted_head(interceptor: "Interceptor") -> dict:
    """The latest signed checkpoint as the interceptor holds it: the verifier's trust anchor.

    In a deployment it is fetched from the interceptor (or a witness it
    publishes to), never from the store the agents can write.
    """
    cps = interceptor.store.checkpoints
    if not cps:
        return {"cp_seq": 0, "hash": interceptor.last_cp_hash}
    return {"cp_seq": cps[-1]["cp_seq"], "hash": sha256(canonical(cps[-1]))}
