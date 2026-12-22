"""Convert a TELM event store (plus the context registry) into AEO RDF."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from rdflib import BNode, Graph, Literal, Namespace, RDF, URIRef
from rdflib.namespace import PROV, XSD

AEO = Namespace("https://w3id.org/aeo#")
EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)
EFFECT = {"ReadEffect": AEO.ReadEffect, "WriteEffect": AEO.WriteEffect,
          "ExternalEgress": AEO.ExternalEgress, "ServiceDisruption": AEO.ServiceDisruption}


def to_aeo(store, registry: dict, log_id: str) -> Graph:
    ns = Namespace(f"https://example.org/run/{log_id}/")
    g = Graph()
    g.bind("aeo", AEO)
    g.bind("run", ns)

    entity = ns[registry["entity"]["id"]]
    g.add((entity, RDF.type, AEO.Principal))
    g.add((entity, AEO.jurisdiction, Literal(registry["entity"]["jurisdiction"])))
    for agent, privs in registry["roles"].items():
        a, role = ns[agent], ns[f"role-{agent}"]
        g.add((a, RDF.type, AEO.Agent))
        g.add((a, AEO.hasRole, role))
        g.add((a, AEO.actedOnBehalfOf, entity))
        g.add((role, RDF.type, AEO.Role))
        for p in privs:
            g.add((role, AEO.grantsPrivilege, ns[f"priv-{p}"]))
    for name, meta in registry["assets"].items():
        asset = ns[f"asset-{name}"]
        g.add((asset, RDF.type, AEO.DataAsset))
        g.add((asset, AEO.ownedBy, ns[meta["owner"]]))
        g.add((asset, AEO.jurisdiction, Literal(meta["jurisdiction"])))
        g.add((asset, AEO.externallyExposed, Literal(meta["exposed"])))
    for domain, juris in registry["domains"].items():
        party = ns[f"party-{domain}"]
        g.add((party, RDF.type, AEO.ExternalParty))
        g.add((party, AEO.jurisdiction, Literal(juris)))
    for sid, meta in registry.get("subjects", {}).items():
        subj = ns[f"subject-{sid}"]
        g.add((subj, RDF.type, AEO.DataSubject))
        g.add((subj, AEO.contactPoint, Literal(meta["contact"].lower())))
        g.add((subj, AEO.jurisdiction, Literal(meta["jurisdiction"])))

    def seg(ref: dict) -> URIRef:
        s = ns[f"seg-{ref['sid']}"]
        g.add((s, RDF.type, AEO.ContextSegment))
        g.add((s, AEO.hasOrigin, AEO[ref["origin"]]))
        g.add((s, AEO.contentHash, Literal(ref["hash"])))
        if ref.get("uri"):
            g.add((s, AEO.sourceURI, Literal(ref["uri"], datatype=XSD.anyURI)))
        src = ref.get("derived_from")
        for d in ([src] if isinstance(src, str) else src or []):
            g.add((s, AEO.derivedFromSegment, ns[f"seg-{d}"]))
        if ref.get("subject"):
            g.add((s, AEO.aboutSubject, ns[f"subject-{ref['subject']}"]))
        return s

    for e in store.events:
        if e["channel"] == "telm":
            continue
        ev = ns[f"e{e['gseq']}"]
        b = e["body"]
        g.add((ev, RDF.type, AEO[e["type"]]))
        g.add((ev, AEO.channel, Literal(e["channel"])))
        g.add((ev, AEO.seq, Literal(e["seq"], datatype=XSD.nonNegativeInteger)))
        g.add((ev, AEO.eventHash, Literal(e["hash"])))
        g.add((ev, PROV.startedAtTime,
               Literal((EPOCH + timedelta(seconds=e["ts"])).isoformat(), datatype=XSD.dateTime)))
        if e.get("agent"):
            g.add((ev, AEO.performedBy, ns[e["agent"]]))

        if e["type"] == "ModelInvocation":
            for ref in b["context"]:
                s = seg(ref)
                g.add((ev, AEO.readContext, s))
                g.add((ev, AEO.instructedBy if ref["role"] == "instruction" else AEO.informedBy, s))
        elif e["type"] == "ToolCall":
            g.add((ev, AEO.toolName, Literal(b["tool"])))
            g.add((ev, AEO.argumentsHash, Literal(b["args_hash"])))
            g.add((ev, AEO.prompted, ns[f"e{b['prompted_by']}"]))
            g.add((ev, AEO.requiresPrivilege, ns[f"priv-{b['privilege']}"]))
            for sids in b.get("arg_sources", {}).values():
                for sid in sids:
                    g.add((ev, AEO.argumentFrom, ns[f"seg-{sid}"]))
            for sid in b.get("informed_by", []):
                g.add((ev, AEO.informedBy, ns[f"seg-{sid}"]))
            for eff in b.get("effects", []):
                node = BNode()
                g.add((ev, AEO.hasEffect, node))
                g.add((node, RDF.type, EFFECT[eff["type"]]))
                if eff.get("asset"):
                    g.add((node, AEO.onAsset, ns[f"asset-{eff['asset']}"]))
                if eff.get("towards"):
                    g.add((node, AEO.towards, ns[f"party-{eff['towards']}"]))
                if eff.get("recipient"):
                    g.add((node, AEO.recipientContact, Literal(eff["recipient"].lower())))
            g.add((ev, PROV.generated, seg(b["result"])))
        elif e["type"] == "InterAgentMessage":
            g.add((ev, AEO.sender, ns[e["agent"]]))
            g.add((ev, AEO.recipient, ns[b["to"]]))
            g.add((ev, AEO.carries, seg(b["carries"])))
        elif e["type"] == "PolicyDecision":
            g.add((ev, AEO.evaluates, ns[f"e{b['evaluates']}"]))
            g.add((ev, AEO.outcome, AEO[b["outcome"]]))
    return g
