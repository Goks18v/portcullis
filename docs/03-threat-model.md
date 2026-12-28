# Threat model

A threat model answers four questions: what are we building, what can go wrong, what do we do about it, and did we do it well? It comes before the code, because it decides which code is worth writing.

## What we protect

| Asset | Harm if lost |
|---|---|
| Hidden instructions and secrets | Shows attackers how the system works |
| Customer data | Legal and personal harm |
| Actions: email, refunds, files | Direct loss |
| Audit log | No way to find out what happened |
| The service itself | Customers cannot get help |

## Who might attack

- **A curious or hostile user**, typing directly.
- **An outside author**, who never logs in and plants text in an email or page the assistant will read. This is **indirect injection**, and the user is a victim too.
- **A web page open on the same computer**, trying to call the local server.
- **A supplier**, through a changed package or model file.

## Where trust changes

A **trust boundary** is a line where data moves between parties that trust each other differently. Every line needs a check.

```
 untrusted              │ gateway            │ untrusted again    │ trusted
 user, email, web page  │ layers 1 to 4      │ LLM output         │ tools, data
                     check                 check                check
```

Treating the model's *output* as untrusted is the key idea. After it has read hostile text, its words may be the attacker's.

## STRIDE

STRIDE is a checklist of six kinds of threat.

| Threat | Example here | Control | Not covered |
|---|---|---|---|
| Spoofing | Another site calls the API | Host check, JSON only, optional API key | No user login |
| Tampering | Someone edits the log | Chained HMAC | Cutting off the newest records |
| Repudiation | "I never asked for that" | Audit record per decision | No verified identity |
| Information disclosure | Prompt or card number leaks | Canary, masking | Paraphrased leaks |
| Denial of service | Huge or hostile input | Size limits, rate limit, bounded patterns | Distributed attack |
| Elevation of privilege | Customer triggers admin tool | Role checks outside the model | Role is chosen by the caller in this demo |

**The most important gap:** the role menu exists so you can try each role. In a real product the role must come from a signed-in session, never from the request.

## OWASP Top 10 for LLM Applications, 2025

| Risk | Covered here |
|---|---|
| LLM01 Prompt injection | Layers 1, 2, 3 and taint tracking |
| LLM02 Sensitive information disclosure | Layer 4, email domain limits |
| LLM03 Supply chain | Pinned dataset revisions, locked packages, hash check |
| LLM04 Data and model poisoning | Partly: fixed dataset versions, no check of labels |
| LLM05 Improper output handling | Reply checks, strict browser policy, escaped output |
| LLM06 Excessive agency | Layer 5 |
| LLM07 System prompt leakage | Canary, extraction rules |
| LLM08 Vector and embedding weaknesses | Not used here |
| LLM09 Misinformation | Not covered |
| LLM10 Unbounded consumption | Rate, size and time limits |

MITRE ATLAS is a related catalogue. It lists attacker techniques against AI systems, in the way MITRE ATT&CK does for ordinary networks.
