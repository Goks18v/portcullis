# Interview preparation

Say these in your own words, and open the code when you can. Only claim what you can explain, so change the code and break things until the answers feel obvious.

## The 30-second version

"I built a security gateway for AI assistants. It checks messages with rules and a classifier I trained, masks sensitive data, and enforces a policy on tools. On public test prompts it blocked 88.9% of attacks with one false alarm in 315. I also documented where it fails."

If asked how it was made, be open that you used an AI coding assistant. What matters is that you understand and can defend each decision.

## Questions you should expect

**Why can't prompt injection simply be fixed?**
Instructions and data share one channel. SQL injection was largely solved by separating them with parameters. LLMs have no equivalent that is fully reliable, so we limit the damage.

**11% of attacks got through. Isn't that a failure?**
For the text filter alone, yes, and an attacker can retry. So the design does not depend on it. The policy layer limits what a successful attack can do.

**Why not ask another LLM whether a message is an attack?**
It helps, and it could be another layer. But it is slower, costs money, and can be injected by the same message.

**How did you avoid fooling yourself in the evaluation?**
Separate test set, overlap removed, thresholds from cross-validation, a simple baseline, and a written list of what the numbers do not prove.

**What is the difference between a jailbreak and prompt injection?**
A jailbreak attacks the model's safety rules. Injection attacks the application, by making its assistant work for someone else.

**Why HMAC and not a blockchain?**
One organisation writes the log. We need to detect edits, not reach agreement between strangers.

**What would you do next?**
Compare against a fine-tuned transformer, test on attacks from a different source, add real login, and stream replies safely.

**What is the weakest part?**
Languages. The training data is mostly English with some German. Attacks in other languages rely on a few rules.

**How does your scanner differ from searching for `exec`?**
It follows data. It reports `exec` only when the value can come from a model, a tool argument, a request or a web page, and it shows each step, even across files.

**How do you analyse functions without exploding?**
Each function gets a summary: which inputs reach the output, and which reach a dangerous call. Callers use the summary. I repeat until the summaries stop changing.

**How do you know that it works?**
I wrote down 16 published CVEs first, then ran it on the affected releases. It found 12. After general fixes it found 15, but 12 is the honest number, because I had seen the misses by then.

**Give an example of a false positive you fixed.**
`["ping", "-c", "1", host]` was reported because `-c` also means "run this text" for a shell. Now the program must be a shell or an interpreter. A test case keeps it fixed.

**When would you use CodeQL or Semgrep instead?**
For many languages, large teams and mature rules. Mine is small, needs no setup, and knows AI-specific sources such as tool arguments and MCP settings.

## Exercises that teach the most

1. Get an attack past layers 1 to 3. Add it to `redteam/attacks.yaml`. Then write a rule, and check that normal cases still pass.
2. Set `block` to 0.5 in `policy.yaml`, restart, and explain what changed.
3. Add a new tool with its own limits and tests.
4. Add an encoding, such as Morse code, to layer 1.
5. Find a third dataset, test on it **without** retraining, and write down how much worse the result is.

## Certificates and topics that fit this role

Start with web security (PortSwigger Web Security Academy is free), then the OWASP list for LLM applications and MITRE ATLAS. CompTIA Security+ covers the general vocabulary employers expect.
