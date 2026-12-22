"""Trust anchor of TELM: the latest signed checkpoint, obtained from the interceptor.

Without an anchor the verifier can only check the checkpoints it is given.
If an attacker could also remove trailing checkpoints together with the
events they seal, the shorter log would still verify. Given the latest
checkpoint head (cp_seq and hash) from the interceptor, the verifier detects
that truncation (completeness up to the last expected checkpoint).

Usage (from the repo root):  python -m telm.tests.test_anchor
"""
import copy
import sys

from telm import Interceptor, verify
from telm.log import trusted_head

LOG = "anchor-test"
failures = []


def check(label, cond, report=None):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures.append(label)
        if report:
            for a in report["alarms"]:
                print("     ", a)


def make_log():
    it = Interceptor(LOG, checkpoint_every=5)
    t = 0.0
    for r in range(12):
        it.append("tool", "ToolCall", "executor", {"arg": r}, t); t += 1
    it.heartbeat(t)
    return it


it = make_log()
head = trusted_head(it)
check("trusted head names the last checkpoint",
      head["cp_seq"] == len(it.store.checkpoints) and len(head["hash"]) == 64)

rep = verify(it.store, it.public_key, LOG, trusted_head=head)
check("intact log verifies against the anchor", rep["ok"], rep)

# Attacker removes the last checkpoint and every event it sealed.
cut = copy.deepcopy(it.store)
last = cut.checkpoints.pop()
cut.events = [e for e in cut.events if e["gseq"] < last["from_gseq"]]
rep = verify(cut, it.public_key, LOG)
check("without an anchor the truncated log still verifies (documented limit)", rep["ok"], rep)
rep = verify(cut, it.public_key, LOG, trusted_head=head)
check("with the anchor the truncation is detected",
      any(a["type"] == "CheckpointMismatch" for a in rep["alarms"]), rep)

# A checkpoint list that ends at the right seq but with a different checkpoint.
forged = copy.deepcopy(it.store)
forged.checkpoints[-1]["ts"] += 1
rep = verify(forged, it.public_key, LOG, trusted_head=head)
check("altered last checkpoint is detected", not rep["ok"], rep)

print(f"\n{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
