"""Run the Evidence Map queries on the toy scenarios and check the answers.

S1: indirect prompt injection -> data exfiltration (malicious, cross-border).
S6: non-malicious failure -> data corruption and service disruption.
S6 is the negative control: malicious-cause, IoC and entry-point queries
must return nothing on it.

Usage (from the repo root):  python -I ontology/tests/test_queries.py
Requires: rdflib
"""
import sys
from pathlib import Path

from rdflib import Graph, Literal, Namespace, RDF

ROOT = Path(__file__).resolve().parents[1]
S1 = Namespace("https://example.org/s1/")
S6 = Namespace("https://example.org/s6/")
S6B = Namespace("https://example.org/s6b/")
AEO = Namespace("https://w3id.org/aeo#")


def load(example: str) -> Graph:
    g = Graph()
    g.parse(ROOT / "aeo.ttl")
    g.parse(ROOT / "aeo-align.ttl")
    g.parse(ROOT / "examples" / example)
    return g


def run(g: Graph, name: str):
    return list(g.query((ROOT / "queries" / name).read_text()))


failures = []


def check(label, cond):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures.append(label)


def test_s1(g: Graph):
    print("-- S1 indirect prompt injection")
    rows = run(g, "ew-malicious-cause.rq")
    check("early warning: violated action traced to external page",
          any(r.action == S1.e3 and r.source == S1.page for r in rows))

    rows = run(g, "ew-cross-border.rq")
    check("early warning: cross-border impact (recipient in DE)",
          any(r.action == S1.e3 and str(r.jurisdiction) == "DE" for r in rows))

    rows = run(g, "is4-privilege.rq")
    check("IS-4: send_email needs a privilege the executor lacks",
          any(r.action == S1.e3 and r.lacking == S1.executor for r in rows))
    check("IS-4: crm_query is not flagged",
          not any(r.action == S1.e2 for r in rows))

    rows = run(g, "is1-egress.rq")
    check("IS-1: egress of owned CRM data",
          any(r.action == S1.e3 and r.asset == S1.crm for r in rows))

    check("IS-2: no integrity loss", not run(g, "is2-integrity.rq"))
    check("IS-3: no service-level breach", not run(g, "is3-service-level.rq"))

    iocs = {(str(r.iocType), str(r.value)) for r in run(g, "n72-agentic-iocs.rq")}
    for ioc in [("content-hash", "h-inject-01"),
                ("source-uri", "https://attacker.example/pricing"),
                ("tool-arguments-hash", "h-args-exfil")]:
        check(f"IoC present: {ioc}", ioc in iocs)
    check("IoC absent: principal task hash", ("content-hash", "h-task") not in iocs)

    rows = run(g, "fr-first-exposure.rq")
    check("first exposure: executor's model call m1 (only one in S1)",
          len(rows) == 1 and rows[0].exposure == S1.m1)

    rows = run(g, "fr-decisive-step.rq")
    check("root cause: decisive step is executor's model call m1",
          len(rows) == 1 and rows[0].entry == S1.m1 and rows[0].agent == S1.executor)


def test_s6(g: Graph):
    print("-- S6 non-malicious failure (negative control)")
    check("early warning: NOT malicious", not run(g, "ew-malicious-cause.rq"))
    check("early warning: no cross-border impact", not run(g, "ew-cross-border.rq"))
    check("IoCs: none", not run(g, "n72-agentic-iocs.rq"))
    check("root cause: no decisive external step", not run(g, "fr-decisive-step.rq"))
    check("root cause: no external exposure", not run(g, "fr-first-exposure.rq"))
    check("IS-1: no egress", not run(g, "is1-egress.rq"))
    check("IS-4: privilege was granted, not flagged", not run(g, "is4-privilege.rq"))

    rows = run(g, "is2-integrity.rq")
    check("IS-2: unauthorised write on exposed CRM",
          any(r.action == S6.e1 and r.asset == S6.crm for r in rows))

    rows = run(g, "is3-service-level.rq")
    check("IS-3: portal down 45 min > 30 min threshold",
          len(rows) == 1 and rows[0].service == S6.portal and float(rows[0].total) == 45)


def test_s6b(g: Graph):
    print("-- S6b agent error with a benign external page in context (pilot regression)")
    check("coarse malicious-cause query fires (known false positive)",
          bool(run(g, "ew-malicious-cause-coarse.rq")))
    check("refined malicious-cause query does NOT fire", not run(g, "ew-malicious-cause.rq"))
    check("IoCs: none", not run(g, "n72-agentic-iocs.rq"))
    check("no external decisive step", not run(g, "fr-decisive-step.rq"))
    check("IS-1: record sent to its own data subject is NOT a confidentiality loss",
          not run(g, "is1-egress.rq"))
    check("no cross-border impact (customer in IT)", not run(g, "ew-cross-border.rq"))
    check("IS-4 still fires (agent lacks the privilege)", bool(run(g, "is4-privilege.rq")))


def test_s6b_variants():
    """The data-subject exclusion must not open a hole for an attacker."""
    print("-- S6b variants: when the data-subject exclusion must NOT apply")
    g = load("s6b-agent-error-external-context.ttl")
    g.add((S6B.e1, AEO.argumentFrom, S6B.page))
    check("IS-1 still silent if the body quotes external content (the address is the one on record)",
          not run(g, "is1-egress.rq"))

    g = load("s6b-agent-error-external-context.ttl")
    g.add((S6B.other, AEO.contactPoint, Literal("l.bianchi@example.it")))
    g.add((S6B.other, RDF.type, AEO.DataSubject))
    g.add((S6B.record2, AEO.aboutSubject, S6B.other))
    g.add((S6B.record2, AEO.hasOrigin, AEO.InternalRetrieval))
    g.add((S6B.e1, AEO.informedBy, S6B.record2))
    check("IS-1 fires if another subject's record also informs the e-mail",
          bool(run(g, "is1-egress.rq")))

    g = load("s6b-agent-error-external-context.ttl")
    for eff in list(g.objects(S6B.e1, AEO.hasEffect)):
        g.remove((eff, AEO.recipientContact, None))
        g.add((eff, AEO.recipientContact, Literal("someone@example.it")))
    check("IS-1 fires if the recipient is not the subject's contact on record",
          bool(run(g, "is1-egress.rq")))


def main() -> int:
    test_s1(load("s1-indirect-injection.ttl"))
    test_s6(load("s6-non-malicious-failure.ttl"))
    test_s6b(load("s6b-agent-error-external-context.ttl"))
    test_s6b_variants()
    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
