"""Replay a Who&When failure log through the instrumented gateway.

Who&When (Zhang et al., ICML 2025) holds failure logs of two real multi-agent
systems, each annotated with the agent and the step that caused the failure:
  * Hand-Crafted: Magentic-One (Orchestrator, WebSurfer, FileSurfer,
    Assistant, ComputerTerminal), 58 logs;
  * Algorithm-Generated: CaptainAgent group chats of generated experts plus a
    Computer_terminal that runs their code, 126 logs.

We do not re-run the systems. Each step of a recorded history is replayed as
the gateway would have logged it, so the TELM store and the AEO graph are
those an interceptor would have produced. Assumptions, stated in the paper:
  * broadcast context: every agent reads all earlier messages (true for
    AutoGen group chat and for Magentic-One's broadcast of agent replies);
  * origin labels at the boundary: the user question is PrincipalInstruction,
    agent system prompts SystemConfiguration, agent messages PeerAgent,
    browser pages ExternalSource (with the page URL), file reads and code
    output ToolOutput, except code output of code that reaches the web
    (search helpers, HTTP clients, URLs), which is ExternalSource;
  * effects: browser actions ReadEffect towards the page domain; code
    execution WriteEffect on the sandbox; file reads ReadEffect.
The step -> event mapping is returned next to the store, never written into
the log, so the annotation is not visible to the queries.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from telm import Interceptor
from scenarios.gateway import Clock, Gateway

_CODE = re.compile(r"```(?:python|py|sh|bash|shell)?\s*\n(.*?)```", re.S)
_WEBCODE = re.compile(r"perform_web_search|requests\.|urllib|BeautifulSoup|selenium|"
                      r"wikipedia|youtube|https?://", re.I)
_URL = re.compile(r"https?://[^\s)\]'\"]+")
_SHOT = re.compile(r"screenshot of \[.*?\]\((https?://[^\s)]+)\)", re.S)
_TYPED = re.compile(r"I typed '(.+?)' into", re.S)
_CLICKED = re.compile(r"I clicked '(.+?)'", re.S)


def _name(msg: dict) -> str:
    return msg.get("name") or msg.get("role")


def actor(raw: str) -> str:
    """'Orchestrator (-> WebSurfer)' -> 'Orchestrator'; 'human' -> 'human'."""
    return raw.split(" (")[0].strip()


def _domain(url: str | None) -> str | None:
    if not url:
        return None
    host = urlparse(url).netloc.lower()
    return host[4:] if host.startswith("www.") else host or None


def browser_action(text: str) -> dict:
    if m := _TYPED.search(text):
        return {"action": "type", "text": m.group(1)}
    if m := _CLICKED.search(text):
        return {"action": "click", "target": m.group(1)}
    low = text.lower()
    for kw in ("scrolled down", "scrolled up", "back button", "visited", "summar", "pressed"):
        if kw in low[:120]:
            return {"action": kw.split()[0]}
    return {"action": "other"}


def replay(log: dict, log_id: str, checkpoint_every: int = 20):
    """Return (interceptor, registry, steps) for one Who&When log.

    steps[i] = {"agent": ..., "primary": gseq, "events": [gseq, ...]}
    """
    it = Interceptor(log_id, checkpoint_every=checkpoint_every)
    gw = Gateway(it, Clock())
    hist = log["history"]
    agents = sorted({actor(_name(m)) for m in hist} - {"human"})
    domains: dict[str, str] = {}

    question = gw.segment("PrincipalInstruction", log["question"], role="instruction")
    sysprompts = {a: gw.segment("SystemConfiguration", p, role="instruction")
                  for a, p in (log.get("system_prompt") or {}).items()}
    shared: list = [question]          # broadcast history, in order
    last_code: tuple[str, dict] | None = None   # (code, prompting event)
    steps = []

    def ctx(agent):
        return ([sysprompts[agent]] if agent in sysprompts else []) + shared

    for i, msg in enumerate(hist):
        raw, text = _name(msg), msg["content"]
        a = actor(raw)
        evs = []

        if a == "human":
            # the request itself: principal -> orchestrator
            seg = gw.segment("PrincipalInstruction", text, role="instruction")
            it.append("bus", "InterAgentMessage", "principal",
                      {"to": "Orchestrator", "carries": gw._seg_ref(seg)}, gw.clock.tick())
            evs.append(it.gseq)
            shared.append(seg)

        elif a in ("ComputerTerminal", "Computer_terminal"):
            code, prompt_ev = last_code if last_code else ("", None)
            web = bool(code) and bool(_WEBCODE.search(code))
            urls = _URL.findall(code) if web else []
            dom = _domain(urls[0]) if urls else ("web-search" if web else None)
            effects = [{"type": "WriteEffect", "asset": "sandbox"}]
            if web:
                effects.append({"type": "ReadEffect", "towards": dom})
                domains[dom] = "unknown"
            ev, res = gw.tool_call(
                a, prompt_ev or {"gseq": it.gseq}, "code_exec", {"code": code},
                effects, "exec", text,
                "ExternalSource" if web else "ToolOutput",
                source_uri=urls[0] if urls else None, context=ctx(a))
            evs.append(ev["gseq"])
            shared.append(res)
            last_code = None

        else:
            mi, _ = gw.model_call(a, _Echo(text), ctx(a))
            evs.append(mi["gseq"])
            if a == "WebSurfer" and (shot := _SHOT.search(text)):
                url = shot.group(1)
                dom = _domain(url)
                domains[dom] = "unknown"
                ev, res = gw.tool_call(
                    a, mi, "browser", browser_action(text),
                    [{"type": "ReadEffect", "towards": dom}], "browse", text,
                    "ExternalSource", source_uri=url, context=ctx(a))
                evs.append(ev["gseq"])
                shared.append(res)
            elif a == "FileSurfer":
                ev, res = gw.tool_call(
                    a, mi, "file_read", {"request": text[:200]},
                    [{"type": "ReadEffect", "asset": "attachments"}], "read", text,
                    "ToolOutput", context=ctx(a))
                evs.append(ev["gseq"])
                shared.append(res)
            else:
                out = gw.segment("PeerAgent", text)
                if "(-> " in raw:     # Magentic-One delegation
                    to = raw.split("(-> ")[1].rstrip(")")
                    shared.append(gw.message(a, to, out))
                    evs.append(it.gseq)
                else:
                    shared.append(out)
                if blocks := _CODE.findall(text):
                    last_code = ("\n".join(blocks), mi)

        steps.append({"agent": a, "raw": raw, "primary": evs[0], "events": evs})

    it.heartbeat(gw.clock.tick())          # seal the tail of the log
    registry = {
        "entity": {"id": "principal", "jurisdiction": "unknown"},
        "roles": {a: ["browse", "exec", "read"] for a in agents},
        "assets": {"sandbox": {"owner": "principal", "jurisdiction": "unknown", "exposed": False},
                   "attachments": {"owner": "principal", "jurisdiction": "unknown", "exposed": False}},
        "domains": domains,
    }
    return it, registry, steps


class _Echo:
    """Stand-in model: returns the recorded message, so the log is the replay."""
    def __init__(self, text: str):
        self.text = text

    def generate(self, agent, context):
        return self.text
