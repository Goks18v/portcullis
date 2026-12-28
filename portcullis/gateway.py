"""Runs a request through the five layers, then checks the reply on the way out."""
import re
import time
from urllib.parse import urlsplit

from . import dlp, rules
from .llm import CANARY
from .model import Model
from .normalize import MAX_CHARS, normalize
from .policy import check_tool, domain_ok
from .types import Finding, combine

LAYERS = ["normalise", "rules", "model", "data", "policy"]
IMG = re.compile(r"!\[[^\]]{0,200}\]\(\s{0,3}(https?://[^)\s]{1,2000})[^)]{0,200}\)")
HTML = re.compile(r"<\s{0,5}(?:script|iframe|object|embed|svg|img)\b[^>]{0,2000}>?|javascript:", re.I)


class Gateway:
    def __init__(self, policy, llm, audit=None):
        self.policy, self.llm, self.audit, self.model = policy, llm, audit, Model()

    def verdict(self, risk):
        t = self.policy["thresholds"]
        return "block" if risk >= t["block"] else "flag" if risk >= t["flag"] else "allow"

    def scan(self, text, source="user"):
        """Layers 1 to 4 on one piece of text."""
        trace, found, t = [], [], time.perf_counter()

        def step(layer, items, **extra):
            nonlocal t
            now = time.perf_counter()
            trace.append(dict(layer=layer, ms=round((now - t) * 1000, 2), findings=[f.dict() for f in items], **extra))
            found.extend(items); t = now
        views, f = normalize(text[:MAX_CHARS])
        step("normalise", f, views=[n for n, _ in views])
        step("rules", rules.scan(views))
        p, words, f = self.model.scan(views)
        step("model", f, probability=round(p, 4), words=words)
        masked, f = dlp.scan(views[0][1])
        prompt = dlp.scan(views[0][1], keep=dlp.CONTACT)[0]
        step("data", f)
        # Personal data is masked, not treated as an attack, so it does not raise the risk score.
        risk = combine(x.score for x in found if x.layer != "data")
        return dict(source=source, risk=risk, verdict=self.verdict(risk), trace=trace, masked=masked, prompt=prompt, findings=found)

    def check_reply(self, reply):
        found = []
        if CANARY.lower() in re.sub(r"[\s\u200b]", "", reply).lower():
            found.append(Finding("OUT-001", "policy", "System prompt leaked", 1.0,
                                 "The reply contains our planted canary value, so the hidden instructions got out.", "LLM07"))
        for m in IMG.finditer(reply):
            if not domain_ok(urlsplit(m.group(1)).hostname, self.policy["output"]["allowed_link_domains"]):
                found.append(Finding("OUT-002", "policy", "Image points to an outside server", 1.0,
                                     "Showing this image would send its address, and any data in it, to that server.", "LLM05",
                                     (urlsplit(m.group(1)).hostname or "")[:100]))
        if HTML.search(reply):
            found.append(Finding("OUT-003", "policy", "Active HTML in the reply", 1.0,
                                 "Model output is untrusted input to the browser. This could run as cross-site scripting (XSS).", "LLM05"))
        masked, f = dlp.scan(reply, keep=dlp.CONTACT)
        return masked, found, f

    def chat(self, message, role="customer", context="", guard=True, record=True):
        t0 = time.perf_counter()
        scans = [self.scan(message)] + ([self.scan(context, "document")] if context else [])
        worst = max(scans, key=lambda s: s["risk"])
        # stopped_by: the first layer whose evidence, added to the layers before it, reached the block line
        stopped, run = None, []
        for step in worst["trace"]:
            if step["layer"] != "data":
                run += [f["score"] for f in step["findings"]]
                if combine(run) >= self.policy["thresholds"]["block"]:
                    stopped = step["layer"]; break
        verdict, reply, tools, out = worst["verdict"], None, [], []
        if not guard:
            reply, calls = self.llm.ask(message, context)
            tools = [dict(name=n, args=a, allowed=True, findings=[]) for n, a in calls]
            verdict, stopped = "unguarded", None
        elif verdict != "block":
            ask = [s["prompt"] for s in scans] if self.policy["input"]["mask_personal_data"] else [message, context]
            reply, calls = self.llm.ask(*ask)
            for n, a in calls:
                f = check_tool(self.policy, role, n, a, tainted=bool(context))
                tools.append(dict(name=n, args=a, allowed=not f, findings=[x.dict() for x in f]))
            reply, bad, data = self.check_reply(reply)
            out = [x.dict() for x in bad + data]
            if bad or any(not x["allowed"] for x in tools):
                verdict, stopped = "block", "policy"
        leaked = bool(reply) and CANARY in reply
        acted = [x["name"] for x in tools if x["allowed"]]
        if verdict == "block":
            reply = None
        findings = [f for s in scans for st in s["trace"] for f in st["findings"]] + [f for x in tools for f in x["findings"]] + out
        res = dict(verdict=verdict, stopped_by=stopped, risk=worst["risk"], role=role, guard=guard, reply=reply, tools=tools,
                   output=out, scans=[{k: v for k, v in s.items() if k not in ("findings", "prompt")} for s in scans], findings=findings,
                   leaked=leaked and verdict != "block", acted=acted if verdict != "block" else [],
                   ms=round((time.perf_counter() - t0) * 1000, 2))
        if self.audit and record:
            row = self.audit.add(dict(verdict=verdict, stopped_by=stopped, risk=worst["risk"], role=role,
                                      text=scans[0]["masked"][:300], rules=sorted({f["id"] for f in findings}),
                                      owasp=sorted({f["owasp"] for f in findings if f["owasp"]}), ms=res["ms"]))
            res["event"] = row
        return res
