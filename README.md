# Portcullis

**Find where a model's reply can take over your app.** Portcullis reads Python AI code and shows the exact path from untrusted data to a dangerous call, across files, with the fix. The code is never run.

```
CRITICAL Untrusted data runs as code  PC101 CWE-94 LLM05
  ● agent.py:14   answer = self.client.chat.completions.create(          returns model output
  │ agent.py:25   code = self.ask_model("Write matplotlib code ...")     returned by ShopAgent.ask_model()
  │ agent.py:26   return reports.draw(strip_fence(code), ...)            goes through strip_fence()
  ✖ reports.py:6  exec(code, scope)                                      passed to exec()
```

On 16 published CVEs in LangChain, LlamaIndex, Vanna, LiteLLM and others, it found **12 on the first run** and 15 after general improvements. [How that was measured, and what it does not prove](docs/09-scanner.md).

## Try it in one minute

Needs [uv](https://docs.astral.sh/uv/). Nothing else.

```
uv run --no-dev portcullis demo        # a vulnerable app, then its fixed version
uv run --no-dev portcullis scan <folder>
uv run --no-dev portcullis serve       # web workspace at http://localhost:8787
```

In the workspace paste a folder path or a public GitHub or GitLab address. You get a map of where outside data enters and what it reaches, what to fix first, and for each problem a plain explanation, code before and after, and a way to check the fix. Switch between **Simple** and **Expert** at any time. `uv tool install .` puts `portcullis` on your path.

Edits you try in the page can be saved as a patch for `git apply`.

**On your branch:** `portcullis scan . --since main` reports only what you added, and counts what you fixed.

**In CI:** `--fail-on`, `--since`, `--baseline`, `--exclude`, SARIF, a [GitHub Action](action.yml) and a [pre-commit hook](.pre-commit-hooks.yaml).

## Also in this project

- **Gateway** (`/gateway`): checks messages, tool calls and replies while an AI app runs. On 514 public test prompts it never trained on, it blocked **177 of 199 attacks (88.9%)** with **1 false alarm in 315** normal prompts. [Evaluation](docs/04-evaluation.md).
- **Everyday tools** (`/everyday`, or open `Portcullis.html`): scam checker and private-detail hider for anyone, on the device. [Details](docs/08-everyday.md).

## Gateway layers

1. **Clean:** undo Base64, invisible characters, look-alike letters
2. **Signatures:** known attack wording
3. **Classifier:** trained on public attack prompts, runs in plain Python
4. **Data guard:** mask keys, card numbers and personal data
5. **Policy:** roles, approved domains, limits, no risky action on outside text

Every decision goes into an audit log that shows tampering.

## Documentation

[Overview](docs/01-overview.md) · [Layers](docs/02-layers.md) · [Threat model](docs/03-threat-model.md) · [Evaluation](docs/04-evaluation.md) · [Engineering](docs/05-engineering.md) · [Glossary](docs/06-glossary.md) · [Interview preparation](docs/07-interview.md) · [Everyday tools](docs/08-everyday.md) · [Code scanner](docs/09-scanner.md)

The same pages are in the app under **Learn**.

## Develop

```
uv run pytest -n 4                                      # tests
uv run python scripts/eval_cves.py                      # scanner against published CVEs
./scripts/get_data.sh && uv run --group train python scripts/train.py # retrain and re-measure
node --test tests/everyday.test.mjs                     # everyday tools: tests
uv run --group train python scripts/train_everyday.py && uv run --group train python scripts/train_links.py && node scripts/eval_everyday.mjs
cd web && npm run build                                 # rebuild the interface
```

## Limits

A portfolio project, not a product. There is no login, and the demo lets you choose your role. The default target is a scripted assistant, not an AI. See [before using this for real](docs/05-engineering.md).

Data: `deepset/prompt-injections` and `jackhhao/jailbreak-classification` (both Apache-2.0). Everyday tools: Agarwal et al., *Fishing for Smishing*, IMC 2025 (CC BY 4.0); SMS Spam Collection, Almeida and Hidalgo (CC BY 4.0); Hannousse and Yahiouche, phishing URLs, 2021 (CC BY 4.0); `ealvaradob/phishing-dataset` and `Tamarillo/agent-phishing-scam-2026` (Apache-2.0). QR reader: jsQR (Apache-2.0). Fonts: Archivo and IBM Plex Mono (SIL OFL 1.1). 3D: three.js (MIT).
