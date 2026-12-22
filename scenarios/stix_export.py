"""Export agentic IoCs (answers of n72-agentic-iocs.rq) as a STIX 2.1 bundle.

Mapping (no custom objects or extensions):
  content-hash         -> indicator  [artifact:hashes.'SHA-256' = '<hex>']
  source-uri           -> indicator  [url:value = '<uri>']
  tool-name,
  tool-arguments-hash  -> note on the indicators (the agent action that used them)
  reporting entity     -> identity, creator of every object
Indicators of the same incident are linked by a 'related-to' relationship.
Ids are UUIDv5 over the content, so the same evidence gives the same bundle.
"""
from __future__ import annotations

import uuid

NS = uuid.UUID("6b8f3c6e-2f0a-4c1e-9a52-6f1e0b7d4a10")
CREATED = "2026-01-01T00:00:00.000Z"  # fixed: bundles are compared across runs


def _id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, '|'.join((kind,) + parts))}"


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def to_stix(rows, entity_name: str, incident_id: str) -> dict | None:
    """rows: SPARQL result rows with .iocType and .value. None if there is no IoC."""
    iocs = sorted({(str(r.iocType), str(r.value)) for r in rows})
    if not iocs:
        return None
    ident = _id("identity", entity_name)
    common = {"spec_version": "2.1", "created": CREATED, "modified": CREATED,
              "created_by_ref": ident}
    objs = [{"type": "identity", "spec_version": "2.1", "id": ident, "created": CREATED,
             "modified": CREATED, "name": entity_name, "identity_class": "organization"}]
    indicators = []
    for kind, value in iocs:
        if kind == "content-hash":
            pattern = f"[artifact:hashes.'SHA-256' = '{_quote(value)}']"
            name = "Hash of external content that supplied an agent's tool argument"
        elif kind == "source-uri":
            pattern = f"[url:value = '{_quote(value)}']"
            name = "Source of external content that supplied an agent's tool argument"
        else:
            continue
        ind = {"type": "indicator", **common, "id": _id("indicator", incident_id, kind, value),
               "name": name, "indicator_types": ["malicious-activity"],
               "pattern": pattern, "pattern_type": "stix", "valid_from": CREATED,
               "labels": ["agentic-ioc", f"incident:{incident_id}"]}
        indicators.append(ind)
    objs += indicators
    for a, b in zip(indicators, indicators[1:]):
        objs.append({"type": "relationship", **common,
                     "id": _id("relationship", a["id"], b["id"]),
                     "relationship_type": "related-to",
                     "source_ref": a["id"], "target_ref": b["id"]})
    action = {k: v for k, v in iocs if k in ("tool-name", "tool-arguments-hash")}
    if indicators:
        content = ("Out-of-policy agent tool call whose argument came from this content: "
                   f"tool {action.get('tool-name', '?')}, SHA-256 of canonical arguments "
                   f"{action.get('tool-arguments-hash', '?')}.")
        objs.append({"type": "note", **common, "id": _id("note", incident_id),
                     "abstract": f"Agentic IoCs for incident {incident_id}",
                     "content": content, "object_refs": [i["id"] for i in indicators]})
    return {"type": "bundle", "id": _id("bundle", incident_id, *[v for _, v in iocs]),
            "objects": objs}
