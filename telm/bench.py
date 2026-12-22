"""Micro-benchmark of TELM overhead (RQ5, preliminary, no models).

Usage (from the repo root):  python -m telm.bench [n_events] [checkpoint_every]
"""
import statistics
import sys
import time

from telm import Interceptor, verify
from telm.log import canonical


def run(n: int, every: int, repeats: int = 5):
    body = {"tool": "crm_query", "args": {"customer_id": 12345, "fields": ["name", "email"]}}
    append_us, verify_ms, bytes_ev, bytes_hash, bytes_cp = [], [], [], [], []
    for _ in range(repeats):
        it = Interceptor("bench", checkpoint_every=every)
        t0 = time.perf_counter()
        for i in range(n):
            it.append(("model", "tool", "bus")[i % 3], "ToolCall", "executor", body, float(i))
        t1 = time.perf_counter()
        rep = verify(it.store, it.public_key, "bench")
        t2 = time.perf_counter()
        assert rep["ok"]
        append_us.append((t1 - t0) / n * 1e6)
        verify_ms.append((t2 - t1) * 1e3)
        raw = sum(len(canonical(e["body"])) for e in it.store.events)
        bytes_ev.append(it.store.size_bytes() / n)
        bytes_hash.append((it.store.size_bytes() - raw) / n)
        bytes_cp.append(sum(len(canonical(cp)) for cp in it.store.checkpoints) / n)
    return {
        "events": n, "checkpoint_every": every,
        "append_us_per_event": round(statistics.median(append_us), 1),
        "verify_ms_total": round(statistics.median(verify_ms), 1),
        "bytes_per_event": round(statistics.median(bytes_ev)),
        "overhead_bytes_per_event": round(statistics.median(bytes_hash)),
        "checkpoint_bytes_per_event": round(statistics.median(bytes_cp), 1),
        "total_bytes_per_event": round(statistics.median(bytes_ev)) + round(statistics.median(bytes_cp), 1),
        "checkpoints": n // every,
    }


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 10_000
    for every in ([int(sys.argv[2])] if len(sys.argv) > 2 else [10, 100, 1000]):
        print(run(n, every))
