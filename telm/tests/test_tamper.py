"""Tamper tests for TELM (scenario S5 without models).

The attacker can read and rewrite the event store, recompute hashes and
renumber sequences, but does not hold the interceptor's signing key.

Usage (from the repo root):  python -m telm.tests.test_tamper
"""
import copy
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from telm import Interceptor, verify
from telm.log import event_hash, genesis, checkpoint_digest

LOG = "s5-test"
failures = []


def check(label, cond, report=None):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures.append(label)
        if report:
            for a in report["alarms"]:
                print("     ", a)


def make_log(rounds=12, checkpoint_every=10, final_heartbeat=True):
    """Interleaved model/tool/bus events with a heartbeat every 5 s."""
    it = Interceptor(LOG, checkpoint_every=checkpoint_every)
    t = 0.0
    for r in range(rounds):
        it.append("model", "ModelInvocation", "executor", {"ctx": f"c{r}"}, t); t += 1
        it.append("tool", "ToolCall", "executor", {"tool": "crm_query", "arg": r}, t); t += 1
        it.append("bus", "InterAgentMessage", "retriever", {"to": "executor", "n": r}, t); t += 1
        if r % 2 == 1:
            it.heartbeat(t); t += 1
    if final_heartbeat:
        it.heartbeat(t)
    return it


def rechain(events, renumber=True):
    """What an attacker without the key can do: rebuild seq, links and hashes."""
    events.sort(key=lambda e: e["gseq"])
    if renumber:
        for i, e in enumerate(events, 1):
            e["gseq"] = i
    heads = {}
    for e in events:
        seq, prev = heads.get(e["channel"], (0, genesis(LOG, e["channel"])))
        e["seq"], e["prev"] = seq + 1, prev
        e["hash"] = event_hash(e)
        heads[e["channel"]] = (e["seq"], e["hash"])


def types(report):
    return {a["type"] for a in report["alarms"]}


def run(it, **kw):
    return verify(it.store, it.public_key, LOG, **kw)


def main():
    # 1. Clean log
    it = make_log()
    rep = run(it, heartbeat_tolerance=60)
    check("clean log verifies with no alarms", rep["ok"] and rep["unsealed_events"] == 0, rep)

    # 2. Naive alteration of a tool call's arguments
    it = make_log()
    tc = next(e for e in it.store.events if e["type"] == "ToolCall" and e["body"]["arg"] == 4)
    tc["body"]["tool"] = "harmless_lookup"
    rep = run(it)
    check("altered body -> ChainBreak", "ChainBreak" in types(rep), rep)

    # 3. Alteration with all hashes recomputed (no key)
    it = make_log()
    tc = next(e for e in it.store.events if e["type"] == "ToolCall" and e["body"]["arg"] == 4)
    tc["body"]["tool"] = "harmless_lookup"
    from telm.log import canonical, sha256
    tc["body_hash"] = sha256(canonical(tc["body"]))
    rechain(it.store.events)
    rep = run(it)
    check("altered + re-chained -> only CheckpointMismatch",
          types(rep) == {"CheckpointMismatch"}, rep)

    # 4. Naive deletion of an inter-agent message
    it = make_log()
    victim = next(e for e in it.store.events if e["channel"] == "bus" and e["seq"] == 5)
    it.store.events.remove(victim)
    rep = run(it)
    check("deleted message -> SequenceGap", "SequenceGap" in types(rep), rep)

    # 5. Deletion re-chained and renumbered
    it = make_log()
    victim = next(e for e in it.store.events if e["channel"] == "bus" and e["seq"] == 5)
    it.store.events.remove(victim)
    rechain(it.store.events)
    rep = run(it)
    check("deleted + re-chained -> only CheckpointMismatch",
          types(rep) == {"CheckpointMismatch"}, rep)

    # 6. Fabricated event inserted and re-chained
    it = make_log()
    anchor = next(e for e in it.store.events if e["channel"] == "model" and e["seq"] == 3)
    fake = copy.deepcopy(anchor)
    fake["body"] = {"ctx": "principal approved the transfer"}
    fake["gseq"] = anchor["gseq"] + 0.5
    it.store.events.append(fake)
    from telm.log import canonical as c2, sha256 as s2
    fake["body_hash"] = s2(c2(fake["body"]))
    rechain(it.store.events)
    rep = run(it)
    check("fabricated + re-chained -> CheckpointMismatch",
          "CheckpointMismatch" in types(rep), rep)

    # 7. Reordering: a tool call moved before the message that triggered it
    it = make_log()
    ev = sorted(it.store.events, key=lambda e: e["gseq"])
    a = next(e for e in ev if e["channel"] == "tool" and e["seq"] == 6)
    b = next(e for e in ev if e["channel"] == "bus" and e["seq"] == 5)
    a["gseq"], b["gseq"] = b["gseq"], a["gseq"]
    a["ts"], b["ts"] = b["ts"], a["ts"]
    rechain(it.store.events, renumber=False)
    rep = run(it)
    check("reordered + re-chained -> CheckpointMismatch",
          "CheckpointMismatch" in types(rep), rep)

    # 8. Truncation of the sealed tail
    it = make_log()
    it.store.events = sorted(it.store.events, key=lambda e: e["gseq"])[:-4]
    rep = run(it)
    check("truncated sealed tail -> CheckpointMismatch",
          "CheckpointMismatch" in types(rep), rep)

    # 9. Forged checkpoints signed with the attacker's own key
    it = make_log()
    victim = next(e for e in it.store.events if e["channel"] == "tool" and e["seq"] == 7)
    it.store.events.remove(victim)
    rechain(it.store.events)
    fake_key = Ed25519PrivateKey.generate()
    for cp in it.store.checkpoints:
        cp["sig"] = fake_key.sign(checkpoint_digest(cp)).hex()
    rep = run(it)
    check("forged checkpoint signatures -> CheckpointMismatch (bad signature)",
          any("bad signature" in a["detail"] for a in rep["alarms"]), rep)

    # 10. Logging stopped for 5 minutes
    it = Interceptor(LOG, checkpoint_every=50)
    for t in (0, 10, 20):
        it.append("tool", "ToolCall", "executor", {"t": t}, t)
        it.heartbeat(t + 1)
    it.append("tool", "ToolCall", "executor", {"t": 330}, 330)
    it.heartbeat(331)
    rep = run(it, heartbeat_tolerance=60)
    check("5-minute heartbeat gap -> LoggingStopped", "LoggingStopped" in types(rep), rep)

    # 11. Exposure window: tampering before the next checkpoint
    it = make_log(final_heartbeat=True)
    t = 1000.0
    for i in range(3):
        it.append("tool", "ToolCall", "executor", {"tail": i}, t + i)
    it.store.events.remove(next(e for e in it.store.events if e["body"].get("tail") == 2))
    rep = run(it)
    check("unsealed tail deletion is NOT detected yet (exposure window)",
          rep["ok"] and rep["unsealed_events"] == 2, rep)
    it.checkpoint(t + 10)   # the interceptor seals from its own memory
    rep = run(it)
    check("... and is detected at the next checkpoint",
          "CheckpointMismatch" in types(rep), rep)

    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
