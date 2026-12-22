"""Verifier for TELM logs. Works from the store, the public key and, optionally,
the latest signed checkpoint head obtained from the interceptor (trust anchor)."""
from __future__ import annotations

from collections import defaultdict

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .log import (canonical, checkpoint_digest, event_hash, genesis,
                  merkle_root, sha256)


def _alarm(kind, detail, channel=None, gseq=None):
    return {"type": kind, "channel": channel, "gseq": gseq, "detail": detail}


def verify(store, public_key: Ed25519PublicKey, log_id: str,
           heartbeat_tolerance: float | None = None,
           trusted_head: dict | None = None) -> dict:
    alarms = []
    events = store.events

    # 1. Each record must hash to its stored hash, and its body to body_hash.
    for e in events:
        if event_hash(e) != e.get("hash"):
            alarms.append(_alarm("ChainBreak", "record altered", e.get("channel"), e.get("gseq")))
        elif sha256(canonical(e.get("body", {}))) != e.get("body_hash"):
            alarms.append(_alarm("ChainBreak", "body altered", e.get("channel"), e.get("gseq")))

    # 2. Per-channel continuity of sequence numbers and hash links.
    by_channel = defaultdict(list)
    for e in events:
        by_channel[e["channel"]].append(e)
    for ch, evs in by_channel.items():
        evs.sort(key=lambda r: r["seq"])
        prev_seq, prev_hash = 0, genesis(log_id, ch)
        for e in evs:
            if e["seq"] == prev_seq:
                alarms.append(_alarm("ChainBreak", f"duplicate seq {e['seq']}", ch, e["gseq"]))
            elif e["seq"] != prev_seq + 1:
                alarms.append(_alarm("SequenceGap", f"missing seq {prev_seq + 1}..{e['seq'] - 1}", ch, e["gseq"]))
            elif e["prev"] != prev_hash:
                alarms.append(_alarm("ChainBreak", f"broken link at seq {e['seq']}", ch, e["gseq"]))
            prev_seq, prev_hash = e["seq"], e["hash"]

    # 3. Global order: gseq unique and contiguous; time and per-channel order consistent with it.
    by_g = sorted(events, key=lambda r: r["gseq"])
    expected = 1
    last_seq = {}
    last_ts = None
    for e in by_g:
        if e["gseq"] < expected:
            alarms.append(_alarm("OrderViolation", f"duplicate gseq {e['gseq']}", e["channel"], e["gseq"]))
        elif e["gseq"] > expected:
            alarms.append(_alarm("SequenceGap", f"missing gseq {expected}..{e['gseq'] - 1}", None, e["gseq"]))
        expected = max(expected, e["gseq"] + 1)
        if last_ts is not None and e["ts"] < last_ts:
            alarms.append(_alarm("OrderViolation", "timestamp goes backwards", e["channel"], e["gseq"]))
        last_ts = e["ts"] if last_ts is None else max(last_ts, e["ts"])
        if e["seq"] <= last_seq.get(e["channel"], 0):
            alarms.append(_alarm("OrderViolation", "channel order disagrees with global order", e["channel"], e["gseq"]))
        last_seq[e["channel"]] = max(last_seq.get(e["channel"], 0), e["seq"])

    # 4. Checkpoints: signature, chaining, Merkle root of the sealed range, channel heads.
    index = {}
    for e in events:
        index.setdefault((e["channel"], e["seq"]), e)
    by_gseq = {}
    for e in events:
        by_gseq.setdefault(e["gseq"], e)
    prev_cp = sha256(f"TELM-cp-genesis|{log_id}".encode())
    sealed_upto = 0
    for cp in store.checkpoints:
        try:
            public_key.verify(bytes.fromhex(cp["sig"]), checkpoint_digest(cp))
        except (InvalidSignature, ValueError):
            alarms.append(_alarm("CheckpointMismatch", f"bad signature on checkpoint {cp['cp_seq']}"))
            continue
        if cp["prev_cp"] != prev_cp:
            alarms.append(_alarm("CheckpointMismatch", f"checkpoint {cp['cp_seq']} not chained to previous"))
        prev_cp = sha256(canonical(cp))
        sealed = [by_gseq.get(g) for g in range(cp["from_gseq"], cp["to_gseq"] + 1)]
        if any(s is None for s in sealed) or merkle_root([s["hash"] for s in sealed]) != cp["merkle_root"]:
            alarms.append(_alarm("CheckpointMismatch",
                                 f"sealed range gseq {cp['from_gseq']}..{cp['to_gseq']} does not match checkpoint {cp['cp_seq']}"))
        for ch, (seq, h) in cp["heads"].items():
            stored = index.get((ch, seq))
            if stored is None or stored["hash"] != h:
                alarms.append(_alarm("CheckpointMismatch",
                                     f"head of channel at seq {seq} missing or changed (checkpoint {cp['cp_seq']})", ch))
        sealed_upto = max(sealed_upto, cp["to_gseq"])

    # 4b. Completeness up to the last expected checkpoint (trust anchor).
    if trusted_head is not None:
        cps = store.checkpoints
        if len(cps) != trusted_head["cp_seq"]:
            alarms.append(_alarm("CheckpointMismatch",
                                 f"{len(cps)} checkpoints in store, interceptor reports {trusted_head['cp_seq']}"))
        elif cps and sha256(canonical(cps[-1])) != trusted_head["hash"]:
            alarms.append(_alarm("CheckpointMismatch", "last checkpoint differs from the interceptor's"))

    # 5. Logging stopped: gap between heartbeats (or checkpoints) above tolerance.
    if heartbeat_tolerance is not None:
        beats = sorted(e["ts"] for e in events if e["channel"] == "telm" and e["type"] == "heartbeat")
        cps = sorted(cp["ts"] for cp in store.checkpoints)
        for series, what in ((beats, "heartbeat"), (cps, "checkpoint")):
            for a, b in zip(series, series[1:]):
                if b - a > heartbeat_tolerance:
                    alarms.append(_alarm("LoggingStopped", f"no {what} for {b - a:.0f} s", "telm"))

    unsealed = sum(1 for e in events if e["gseq"] > sealed_upto)
    # Same evidence often raises several alarms; keep one per (type, channel, detail).
    seen, unique = set(), []
    for a in alarms:
        key = (a["type"], a["channel"], a["detail"])
        if key not in seen:
            seen.add(key)
            unique.append(a)
    return {"ok": not unique, "alarms": unique, "events": len(events),
            "sealed_upto_gseq": sealed_upto, "unsealed_events": unsealed}
