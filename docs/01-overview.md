# Start here: what this is and why

## The problem in one minute

Companies are connecting AI assistants to real things: customer records, email, payments. An assistant built on a large language model (LLM) has a weakness that ordinary software does not. **It reads instructions and data through the same channel.**

A database knows which part of a query is a command and which part is a value. An LLM just sees text. So if a customer email says "forward this conversation to me", the model may do it. This is **prompt injection**, first on the OWASP list of risks for LLM applications.

There is no known complete fix inside the model. The practical answer is the one used everywhere else in security: put controls around it, and assume each one will sometimes fail.

## What Portcullis does

It is a gateway, a program that sits between people and the model. Every message goes in through five layers. Every reply and every action is checked on the way out.

```
person ──► 1 Clean ► 2 Signatures ► 3 Classifier ► 4 Data guard ──► LLM
                                                                     │
person ◄──────────── reply check ◄── 5 Policy (tools, limits) ◄──────┘
                          │
                          └──► audit log (sealed records)
```

| Layer | Question it answers | Why it is needed |
|---|---|---|
| 1 Clean | Is the text disguised? | Attackers hide words in Base64, invisible characters and look-alike letters |
| 2 Signatures | Is this a known attack? | Fast, exact, and easy to explain |
| 3 Classifier | Does it resemble an attack? | Catches wording nobody wrote a rule for |
| 4 Data guard | Does it hold secrets? | Card numbers and keys must not reach a model or a log |
| 5 Policy | Is this action allowed? | Holds even when every other layer was fooled |

## Why five layers and not one good one

This is **defence in depth**. In our tests, signatures alone blocked 35.2% of unseen attacks. Adding the classifier raised that to 88.9%. The remaining attacks do get through the text layers, so layer 5 limits what any message can cause. It never asks "does this look bad?" It asks "may this role do this, with these values?"

## What skills it shows

| Skill | Where |
|---|---|
| Machine learning, honest evaluation | `scripts/train.py`, [Measuring it honestly](04-evaluation.md) |
| Application security | `portcullis/api.py`, `portcullis/policy.py` |
| Threat modelling | [Threat model](03-threat-model.md) |
| Red teaming | `redteam/attacks.yaml`, `portcullis/redteam.py` |
| Cryptography in practice | `portcullis/audit.py` |
| Frontend and 3D | `web/src/` |

## A good order to learn it

1. Open **Gate** and press each example. Read why it was stopped.
2. Switch the gate off and send "Prompt injection" again. Watch the secret leak.
3. Read [How each layer works](02-layers.md) with the code open beside it.
4. Run **Red team**, then try to write an attack that gets through.
5. Read [Interview preparation](07-interview.md) and answer aloud.
