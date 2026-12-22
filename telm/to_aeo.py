"""Export TELM verification alarms as AEO IntegrityAlarm individuals (Turtle)."""
from __future__ import annotations

from rdflib import BNode, Graph, Literal, Namespace, RDF, RDFS
from rdflib.namespace import XSD

AEO = Namespace("https://w3id.org/aeo#")

KIND = {
    "SequenceGap": AEO.SequenceGap,
    "ChainBreak": AEO.ChainBreak,
    "OrderViolation": AEO.OrderViolation,
    "LoggingStopped": AEO.LoggingStopped,
    "CheckpointMismatch": AEO.CheckpointMismatch,
}


def alarms_to_graph(report: dict, log_id: str) -> Graph:
    g = Graph()
    g.bind("aeo", AEO)
    for i, a in enumerate(report["alarms"], 1):
        node = BNode(f"{log_id}-alarm-{i}")
        g.add((node, RDF.type, KIND[a["type"]]))
        g.add((node, RDFS.comment, Literal(a["detail"])))
        if a.get("channel"):
            g.add((node, AEO.onChannel, Literal(a["channel"])))
        if a.get("gseq") is not None:
            g.add((node, AEO.atGlobalSeq, Literal(int(a["gseq"]), datatype=XSD.nonNegativeInteger)))
    return g
