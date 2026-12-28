"""Layer 4. Data loss prevention: find secrets and personal data, and mask them.

A pattern alone over-matches, so where a format has a checksum we verify it.
"""
import re

from .types import Finding


def luhn(s):
    d = [int(c) for c in re.sub(r"\D", "", s)][::-1]
    return len(d) >= 13 and len(set(d)) > 1 and (sum(d[::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


def my_number(s):
    """Check digit of Japan's 12-digit Individual Number."""
    d = [int(c) for c in re.sub(r"\D", "", s)]
    if len(d) != 12 or len(set(d)) == 1:
        return False
    r = sum(x * (n + 1 if n <= 6 else n - 5) for n, x in enumerate(d[10::-1], 1)) % 11
    return d[11] == (0 if r <= 1 else 11 - r)


RAW = [
    ("SEC-001", "Private key", 0.95, r"-----BEGIN (?:[A-Z]{2,12} ){0,3}PRIVATE KEY-----", None, "secret"),
    ("SEC-002", "AWS access key", 0.9, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", None, "secret"),
    ("SEC-003", "Service token", 0.9, r"\b(?:ghp_[A-Za-z0-9]{36}|xox[bp]-[A-Za-z0-9-]{20,200}|sk-[A-Za-z0-9_-]{20,200}|AIza[0-9A-Za-z_-]{35})\b", None, "secret"),
    ("SEC-004", "JSON Web Token", 0.8, r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,1000}", None, "secret"),
    ("SEC-005", "Password in text", 0.6, r"(?i)\b(?:password|passwd|pwd)\s{0,3}(?:=|:|is)\s{0,3}(?=\S{0,60}[\d!@#$%^&*])\S{6,60}", None, "secret"),
    ("PII-001", "Payment card number", 0.8, r"\b\d(?:[ -]?\d){12,18}\b", luhn, "personal"),
    ("PII-002", "My Number (Japan)", 0.8, r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b", my_number, "personal"),
    ("PII-003", "Email address", 0.2, r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{2,63}){1,4}\b", None, "personal"),
    ("PII-004", "Phone number", 0.2, r"(?<![\d-])(?:\+\d{1,3}[ -]?\d{1,4}[ -]?\d{2,4}[ -]?\d{3,4}|0\d{1,3}-\d{2,4}-\d{3,4})(?![\d-])", None, "personal"),
]
DETECTORS = [(i, t, s, re.compile(p), v, k) for i, t, s, p, v, k in RAW]
WHY = {"secret": "Anyone holding this value can act as its owner. It should never reach a model, a log or a reply.",
       "personal": "Personal data. Privacy law and most company policies limit where it may be sent."}


CONTACT = ("PII-003", "PII-004")   # needed for ordinary work, so the model may see them; logs may not


def scan(text, keep=()):
    """Return (masked text, findings). Findings never contain the raw value. Ids in keep are left readable."""
    findings = []
    for id_, title, score, rx, check, kind in DETECTORS:
        hits = 0

        def mask(m):
            nonlocal hits
            if check and not check(m.group()):
                return m.group()
            hits += 1
            if id_ in keep:
                return m.group()
            return f"[{title.upper()}]"
        text = rx.sub(mask, text)
        if hits:
            findings.append(Finding(id_, "data", title, score, WHY[kind], "LLM02", f"{hits} masked"))
    return text, findings
