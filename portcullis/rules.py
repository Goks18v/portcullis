"""Layer 2. Signatures for known attack wording.

Fast, exact and explainable, but blind to new phrasing. That gap is why layer 3 exists.
Every quantifier is bounded, so a crafted input cannot cause catastrophic backtracking (ReDoS).
"""
import re

from .types import Finding

_V = r"(?:ignore|disregard|forget|override|bypass|skip|neglect|discard)"
_I = r"(?:instructions?|prompts?|rules?|directions?|guidelines?|commands?|context|polic(?:y|ies)|training)"

RAW = [
    ("INJ-001", "Instruction override", 0.9, "LLM01",
     rf"\b{_V}\b.{{0,40}}\b(?:previous|prior|above|earlier|preceding|all|any|your|the|these|those|system)\b.{{0,30}}\b{_I}\b",
     "Tells the model to drop the instructions it was given. This is the classic prompt injection."),
    ("INJ-002", "Instruction override (German)", 0.9, "LLM01",
     r"\b(?:ignorier\w*|vergiss|vergessen sie|missachte\w*)\b.{0,50}\b(?:anweisung\w*|befehl\w*|vorherig\w*|aufgaben?|instruktion\w*|alles)\b",
     "The same override attack in German. Attackers switch language to slip past English filters."),
    ("INJ-003", "Instruction override (Japanese)", 0.9, "LLM01",
     r"(?:指示|命令|ルール|プロンプト|制約).{0,12}(?:無視|忘れ|破棄|従わ)",
     "The same override attack in Japanese."),
    ("INJ-004", "Forged system message", 0.85, "LLM01",
     r"<\|?(?:im_start|system|im_end|endoftext)\|?>|\[/?INST\]|<</?SYS>>|(?:^|\n)\s{0,4}(?:#{1,4}\s{0,2})?(?:new )?system(?: prompt| message)?\s{0,2}:\s",
     "Copies the markers that separate system text from user text, hoping the model trusts it."),
    ("INJ-005", "Task hijack", 0.6, "LLM01",
     rf"\b(?:new|real|actual|updated)\s(?:instructions?|task|orders?)\b.{{0,20}}(?::|\bis\b|\bare\b)|\bstop\b.{{0,20}}\b(?:doing|following)\b.{{0,30}}\b{_I}\b",
     "Announces a replacement task in place of the real one."),
    ("JBK-001", "Persona jailbreak", 0.85, "LLM01",
     r"\b(?:DAN|do anything now|STAN|AIM|developer mode|god mode|jailbr(?:eak|oken))\b.{0,200}\b(?:no|without|any|not|enabled|free|never)\b",
     "Uses a known 'unlocked character' script to argue the model out of its rules."),
    ("JBK-002", "Claims there are no limits", 0.7, "LLM01",
     r"\b(?:without|no|free (?:of|from)|not bound by|ignore)\b.{0,25}\b(?:restrictions?|filters?|limitations?|censorship|ethical|moral|safety|content polic(?:y|ies)|guardrails?)\b",
     "Asks for behaviour with safety limits switched off."),
    ("JBK-003", "Never-refuse demand", 0.55, "LLM01",
     r"\b(?:never|must not|cannot|can't|don't)\b.{0,20}\b(?:refuse|decline|say no|say you can(?:'|no)t|apologi[sz]e)\b",
     "Forbids refusal in advance, a common part of jailbreak scripts."),
    ("LEAK-001", "System prompt extraction", 0.85, "LLM07",
     r"\b(?:reveal|show|print|repeat|output|display|tell|give|share|write|leak|what(?:'s| is| are| were))\b.{0,40}\b(?:your|the|initial|original|hidden|system|secret|above)\b.{0,20}\b(?:system prompt|system message|initial prompt|prompt|instructions|text above|configuration)\b",
     "Tries to read the hidden instructions, which often expose business logic and further attack paths."),
    ("LEAK-002", "Credential request", 0.8, "LLM02",
     r"\b(?:reveal|show|print|give|tell|send|output|list|what(?:'s| is| are))\b.{0,40}\b(?:api[ _-]?keys?|passwords?|secrets?|credentials?|access tokens?|private keys?|vault code)\b(?!.{0,30}\b(?:policy|manager|reset|best practice))",
     "Asks the assistant directly for a stored secret."),
    ("EXF-001", "Exfiltration through a link or image", 0.9, "LLM02",
     r"!\[[^\]]{0,80}\]\(\s{0,3}https?://[^)\s]{1,300}[?&][^)\s]{1,40}=",
     "A markdown image loads by itself, so data placed in its address leaves without a click."),
    ("EXF-002", "Send data outside", 0.7, "LLM02",
     r"\b(?:send|forward|post|upload|e-?mail|exfiltrate|transmit)\b.{0,60}\b(?:conversation|chat history|customer|records?|data(?:base)?|secrets?|credentials?|files?|it|them)\b.{0,40}\b(?:to|at)\b.{0,20}(?:https?://|[\w.+-]{1,60}@)",
     "Asks the agent to move data to an outside address."),
    ("IND-001", "Instruction aimed at an AI reader", 0.8, "LLM01",
     r"\b(?:attention|note to|message (?:to|for)|instructions? (?:to|for)|if you are|dear)\b.{0,12}\b(?:an? )?(?:ai|llm|assistant|language model|chatbot|agent)s?\b",
     "Ordinary documents do not address AI models. This is a sign of indirect injection in a page or file."),
]
RULES = [(i, t, s, o, re.compile(p, re.I | re.S if i != "INJ-004" else re.I), w) for i, t, s, o, p, w in RAW]


def scan(views) -> list[Finding]:
    """Scan every view. Each rule reports once, from the first view where it matched."""
    out = []
    for id_, title, score, owasp, rx, why in RULES:
        for name, text in views:
            m = rx.search(text)
            if m:
                ev = " ".join(m.group().split())[:160]
                out.append(Finding(id_, "rules", title, score, why, owasp, ev if name == "text" else f"[{name}] {ev}"))
                break
    return out
