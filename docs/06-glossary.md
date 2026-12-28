# Glossary

## AI and machine learning

- **LLM:** large language model. Predicts text one piece at a time.
- **System prompt:** hidden instructions the developer gives the model before the user speaks.
- **Agent:** an LLM that can use tools, such as sending email.
- **Token:** the unit of text a model reads, often part of a word.
- **RAG:** retrieval-augmented generation. The system looks up documents and gives them to the model. Each document is a possible way in.
- **Classifier:** a model that sorts input into groups, here attack or normal.
- **Overfitting:** remembering the training data and failing on new data.
- **Cross-validation:** training several times, each time testing on a different held-back part.
- **Threshold:** the score at which we act.
- **Precision:** of everything blocked, how much was truly an attack.
- **Recall:** of all attacks, how many were blocked.

## AI security

- **LLM01 Prompt injection:** text that makes the model follow the attacker instead of the developer.
- **Indirect injection:** the same, hidden in a page, email or file the model reads.
- **Jailbreak:** talking a model out of its safety rules. The target is the model's rules. In injection, the target is your application.
- **LLM02 Sensitive information disclosure:** secrets or personal data get out.
- **LLM05 Improper output handling:** trusting model output and passing it to a browser, shell or database.
- **LLM06 Excessive agency:** giving an assistant more power than its job needs.
- **LLM07 System prompt leakage:** the hidden instructions get out. Never keep real secrets there.
- **Guardrail:** a check around a model.
- **Red team:** people or tools that attack a system with permission, to find weaknesses first.
- **Canary:** a planted fake value that shows a leak when it appears.
- **Taint tracking:** marking data from untrusted places and limiting what it can influence.

## Security

- **Defence in depth:** several independent controls, so one failure is not a disaster.
- **Least privilege:** each user and program gets only the access it needs.
- **Deny by default:** anything not clearly allowed is refused.
- **Fail closed:** when something breaks, refuse.
- **Trust boundary:** a line where data crosses between different levels of trust.
- **Exfiltration:** moving data out without permission.
- **SSRF:** server-side request forgery. Tricking a server into opening an address for you.
- **XSS:** cross-site scripting. Running your script in another site's page.
- **CSRF:** cross-site request forgery. Making someone's browser send a request they did not intend.
- **Path traversal:** using `../` to leave the permitted folder.
- **DNS rebinding:** changing where a name points after it was checked.
- **ReDoS:** freezing a program with input that makes a regular expression extremely slow.
- **DLP:** data loss prevention.
- **PII:** personally identifiable information.
- **Hash:** a fixed-length fingerprint of data. It cannot be reversed.
- **HMAC:** a fingerprint that needs a secret key to make or check.
- **CSP:** content security policy. Tells the browser what a page may load and run.
- **SOC:** security operations centre. The team that watches alerts.
- **CVE:** a public number for a known vulnerability.
- **OWASP:** a non-profit group that publishes security guides and risk lists.
- **MITRE ATT&CK and ATLAS:** catalogues of attacker techniques, for ordinary systems and for AI systems.
