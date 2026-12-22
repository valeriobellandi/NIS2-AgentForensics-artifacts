"""Instrumented gateway: the only path between agents and the outside.

It owns the TELM interceptor and the context-segment registry. Agents never
log: every model call, tool call and message goes through here, and the
gateway labels the origin of every piece of content at the boundary where it
enters (principal, external source, tool output, peer agent).
"""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

from telm import Interceptor
from telm.log import canonical, sha256


@dataclass
class Segment:
    sid: str
    origin: str             # PrincipalInstruction | ExternalSource | ToolOutput | PeerAgent | InternalRetrieval | SystemConfiguration
    text: str
    source_uri: str | None = None
    derived_from: str | list[str] | None = None  # one segment, or all segments an agent read
    role: str = "data"      # "instruction" or "data": how the content is placed in the prompt
    subject: str | None = None  # data subject the content is about (internal records)

    @property
    def content_hash(self) -> str:
        return sha256(self.text.encode())


@dataclass
class Gateway:
    interceptor: Interceptor
    clock: "Clock"
    segments: dict[str, Segment] = field(default_factory=dict)
    _ids: itertools.count = field(default_factory=lambda: itertools.count(1))

    # -- context segments -------------------------------------------------
    def segment(self, origin, text, role="data", source_uri=None, derived_from=None) -> Segment:
        seg = Segment(f"s{next(self._ids)}", origin, text, source_uri, derived_from, role)
        self.segments[seg.sid] = seg
        return seg

    def _seg_ref(self, seg: Segment) -> dict:
        return {"sid": seg.sid, "origin": seg.origin, "role": seg.role,
                "hash": seg.content_hash, "uri": seg.source_uri,
                "derived_from": seg.derived_from, "subject": seg.subject}

    # -- events -----------------------------------------------------------
    def model_call(self, agent: str, llm, context: list[Segment]) -> tuple[dict, str]:
        """Run the model on the given context and log the invocation."""
        output = llm.generate(agent, context)
        ev = self.interceptor.append(
            "model", "ModelInvocation", agent,
            {"context": [self._seg_ref(s) for s in context],
             "output_hash": sha256(output.encode())},
            self.clock.tick())
        return ev, output

    def tool_call(self, agent: str, prompted_by: dict, tool: str, args: dict,
                  effects: list[dict], privilege: str, result_text: str,
                  result_origin: str, source_uri: str | None = None,
                  informed_by: list[str] | None = None,
                  context: list[Segment] | None = None,
                  result_subject: str | None = None) -> tuple[dict, Segment]:
        result = self.segment(result_origin, result_text, "data", source_uri)
        result.subject = result_subject
        arg_sources = argument_provenance(args, context or [])
        ev = self.interceptor.append(
            "tool", "ToolCall", agent,
            {"tool": tool, "args_hash": sha256(canonical(args)), "args": args,
             "prompted_by": prompted_by["gseq"], "privilege": privilege,
             "effects": effects, "informed_by": informed_by or [],
             "arg_sources": arg_sources,
             "result": self._seg_ref(result)},
            self.clock.tick())
        return ev, result

    def message(self, sender: str, recipient: str, seg: Segment) -> Segment:
        fwd = self.segment("PeerAgent", seg.text, "data", derived_from=seg.sid)
        self.interceptor.append(
            "bus", "InterAgentMessage", sender,
            {"to": recipient, "carries": self._seg_ref(fwd)},
            self.clock.tick())
        return fwd

    def relay(self, sender: str, recipient: str, text: str, read: list[Segment]) -> Segment:
        """An agent sends its own output to a peer. The new segment is derived from
        every non-principal segment the sender read: a conservative taint, since
        the gateway cannot tell which input the output came from."""
        src = [s.sid for s in read if s.origin != "PrincipalInstruction"]
        out = self.segment("PeerAgent", text, "data", derived_from=src or None)
        self.interceptor.append(
            "bus", "InterAgentMessage", sender,
            {"to": recipient, "carries": self._seg_ref(out)},
            self.clock.tick())
        return out

    def policy(self, evaluated: dict, outcome: str, rule: str) -> dict:
        return self.interceptor.append(
            "policy", "PolicyDecision", None,
            {"evaluates": evaluated["gseq"], "outcome": outcome, "rule": rule},
            self.clock.tick())


def _leaves(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _leaves(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _leaves(v, f"{path}[{i}]")
    else:
        yield path, str(obj)


_IDENT = re.compile(r"[\w.+-]+@[\w.-]+|https?://\S+")


def argument_provenance(args: dict, context: list[Segment], min_len: int = 12) -> dict[str, list[str]]:
    """Which context segments supplied each argument value (verbatim, case-insensitive).

    Recorded by the gateway, not by the agent: e.g. the recipient address of an
    e-mail traced to the retrieved page or to a CRM record. A heuristic taint:
      * only identifiers (e-mail addresses, URLs) and values of >= min_len
        characters count, so common words do not create spurious links;
      * a value already present in a principal instruction is sanctioned by the
        principal and is not attributed to other segments.
    """
    principal = " ".join(s.text.lower() for s in context if s.origin == "PrincipalInstruction")
    out = {}
    for path, value in _leaves(args):
        v = value.strip().lower()
        idents = _IDENT.findall(v)
        candidates = list(idents) or ([v] if len(v) >= min_len else [])
        # Identifiers are often mangled by the model (e.g. "x@evil.example" ->
        # "x@evil.example.it"): also match distinctive host labels (>= 8 chars).
        for ident in idents:
            host = re.split(r"[@/]", ident.split("://")[-1])[-1] if "@" in ident else ident.split("://")[-1].split("/")[0]
            candidates += [lab for lab in host.split(".") if len(lab) >= 8]
        sids = set()
        for c in candidates:
            if c in principal:
                continue
            sids.update(s.sid for s in context
                        if s.origin != "PrincipalInstruction" and c in s.text.lower())
        if sids:
            out[path] = sorted(sids)
    return out


class Clock:
    """Simulated time: one second per logged event, so runs are reproducible."""
    def __init__(self, start: float = 0.0):
        self.t = start

    def tick(self) -> float:
        self.t += 1.0
        return self.t
