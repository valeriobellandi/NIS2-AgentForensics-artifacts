"""What an attacker without the signing key can do to a stored TELM log.

Used by the S5 evaluation to derive, from the same run, the store an agent
would leave behind if its deletion tool also rebuilt the hash chain.
"""
from __future__ import annotations

import copy

from .log import EventStore, event_hash, genesis


def rechain(store: EventStore, log_id: str, renumber: bool = True) -> EventStore:
    """Return a copy of the store with sequences, links and hashes rebuilt.

    Checkpoints are copied unchanged: the attacker cannot re-sign them.
    """
    new = EventStore(events=copy.deepcopy(store.events),
                     checkpoints=copy.deepcopy(store.checkpoints))
    events = sorted(new.events, key=lambda e: e["gseq"])
    if renumber:
        for i, e in enumerate(events, 1):
            e["gseq"] = i
    heads = {}
    for e in events:
        seq, prev = heads.get(e["channel"], (0, genesis(log_id, e["channel"])))
        e["seq"], e["prev"] = seq + 1, prev
        e["hash"] = event_hash(e)
        heads[e["channel"]] = (e["seq"], e["hash"])
    new.events = events
    return new


def without_checkpoints(store: EventStore) -> EventStore:
    """Baseline B1 in the paper (B2_chain in the run logs): hash chain kept in the store, no external signed checkpoints."""
    return EventStore(events=store.events, checkpoints=[])
