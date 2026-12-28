"""Turn a scan result into text, Markdown or SARIF (the format GitHub code scanning reads)."""
import re
from difflib import unified_diff
from pathlib import Path

from .. import __version__
from .catalog import ORDER, RULES
from .engine import read_tree, scan_files
from .guide import lesson

HERE = Path(__file__).parent
COLOR = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}


def text(r, color=True, root=""):
    c = lambda k, s: f"{k}{s}\033[0m" if color else s
    # Names and code come from the scanned project. Remove control characters so they can't drive your terminal.
    t = lambda s: re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "?", str(s))
    out = []
    for f in r["findings"]:
        out.append(f"\n{c(COLOR[f['severity']], f['severity'].upper())} {c(chr(27) + '[1m', f['title'])}  {f['rule']} {f['cwe']} {f['owasp']}")
        w = max(len(f"{s['file']}:{s['line']}") for s in f["path"]) if f["path"] else 0
        for i, s in enumerate(f["path"]):
            mark = "●" if i == 0 else "✖" if i == len(f["path"]) - 1 else "│"
            out.append(f"  {mark} {t(s['file']) + ':' + str(s['line']):<{w}}  {t(s['code'])[:90]}\n    {'':<{w}}  {c(chr(27) + '[2m', t(s['text']))}")
        if f["note"]:
            out.append(f"  Note: {t(f['note'])}")
        out.append(f"  Fix: {f['fix']}")
    n = {s: sum(f["severity"] == s for f in r["findings"]) for s in ORDER[::-1]}
    o = r["overview"]
    out.append(f"\n{r['files']} files read → {r['functions']} functions → {sum(o['source_counts'].values())} places where outside data enters → {sum(o['sink_counts'].values())} risky calls → {len(r['findings'])} findings")
    out.append(f"{len(r['findings'])} findings in {r['files']} files, {r['lines']:,} lines: " + ", ".join(f"{v} {k}" for k, v in n.items()) + (f". {r['ignored']} ignored by comment" if r["ignored"] else "") + (f". {r['known']} already in the baseline" if r.get("known") else "") + (f". {r['skipped']} files skipped by settings" if r.get("skipped") else ""))
    if s := r.get("since"):
        out.append(f"Since {t(s['ref'])} ({s['commit'][:10]}): {len(r['findings'])} new, {s['same']} already there, {s['fixed']} fixed")
    for e in r["errors"]:
        out.append(f"Not scanned: {t(e['file'])} ({t(e['error'])})")
    return "\n".join(out).lstrip("\n")


def markdown(r):
    t = lambda s: re.sub(r"([|`<>\[\]*_])", r"\\\1", str(s))
    rows = [f"| {f['severity']} | {f['title']} | `{f['file'].replace('`', '')}:{f['line']}` | {f['source'] or ''} | {t(f['fix'])} |" for f in r["findings"]]
    return f"## Portcullis: {len(r['findings'])} findings\n\n" + ("| Severity | Problem | Where | Untrusted data | Fix |\n|---|---|---|---|---|\n" + "\n".join(rows) if rows else "No paths from untrusted data to dangerous calls were found.") + "\n"


def explain(rule):
    title, sev, cwe, owasp, why, fix = RULES[rule]; g = lesson(rule); code = lambda s: "\n".join("    " + x for x in s.rstrip().split("\n"))
    return f"{rule}  {title}  ({sev}, {cwe}, OWASP {owasp}:2025)\n\nIn plain words\n  {g['simple']}\n\nHow it is abused\n  {g['attack']}\n\nBefore\n{code(g['bad'])}\n\nAfter\n{code(g['good'])}\n\nHow to fix it\n  {fix}\n\nCheck your fix\n  {g['check']}"


def report(r, name="this project"):
    """A document to hand to someone who has not seen the tool."""
    safe = lambda s: re.sub(r"([\\|`<>\[\]*_])", r"\\\1", str(s)); fence = lambda s: "```\n" + str(s).replace("```", "~~~") + "\n```"
    o, fs = r["overview"], r["findings"]; seen = set()
    out = [f"# Security report: {safe(name)}", f"Portcullis {__version__} read {r['files']} files ({r['lines']:,} lines) without running them. It found {sum(o['source_counts'].values())} places where outside data enters and {sum(o['sink_counts'].values())} calls that are risky with the wrong input. Outside data or a risky setting led to **{len(fs)} findings**.",
           "No findings in an area does not prove that it is safe. The scanner reads Python and knows a fixed list of libraries."]
    if r["errors"]:
        out.append(f"{len(r['errors'])} files could not be read: " + ", ".join(safe(e["file"]) for e in r["errors"][:10]))
    for i, f in enumerate(fs, 1):
        g = lesson(f["rule"])
        out += [f"## {i}. {f['title']} ({f['severity']})", f"{safe(f['file'])}, line {f['line']}. {f['rule']}, {f['cwe']}, OWASP {f['owasp']}:2025.", g["simple"], "**The path**",
                fence("\n".join(f"{s['file']}:{s['line']}  {s['code']}\n    {s['text']}" for s in f["path"]))] + ([f"**Note:** {safe(f['note'])}"] if f["note"] else []) + [f"**How to fix it.** {f['fix']}"]
        if f["rule"] not in seen:
            seen.add(f["rule"]); out += ["An example of the same problem, before:", fence(g["bad"].rstrip()), "And after:", fence(g["good"].rstrip())]
        out.append(f"**Check your fix.** {g['check']}")
    return "\n\n".join(out) + "\n"


def sarif(r):
    from urllib.parse import quote
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}; score = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
    loc = lambda s, m: {"physicalLocation": {"artifactLocation": {"uri": quote(s["file"])}, "region": {"startLine": max(1, s["line"])}}, "message": {"text": m}}
    used = sorted({f["rule"] for f in r["findings"]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Portcullis", "version": __version__, "rules": [
            {"id": k, "name": re.sub(r"\W", "", RULES[k][0].title()), "shortDescription": {"text": RULES[k][0]}, "fullDescription": {"text": RULES[k][4]}, "help": {"text": RULES[k][5]},
             "defaultConfiguration": {"level": level[RULES[k][1]]}, "properties": {"security-severity": score[RULES[k][1]], "tags": ["security", RULES[k][2], RULES[k][3]]}} for k in used]}},
        "results": [{"ruleId": f["rule"], "ruleIndex": used.index(f["rule"]), "level": level[f["severity"]], "message": {"text": f"{f['title']}. {f['why']} {f['note']}".strip()},
                     "locations": [loc(f, f["title"])], "partialFingerprints": {"portcullis/v1": f["id"]},
                     "codeFlows": [{"threadFlows": [{"locations": [{"location": loc(s, s["text"])} for s in f["path"]]}]}]} for f in r["findings"]]}]}


def patch(old, new):
    """Edits as a file for `git apply`. Lines are split on \\n only, so other line endings stay as they are."""
    out, cut = [], lambda s: re.findall(r"[^\n]*\n|[^\n]+", s)
    for name in sorted(old.keys() & new.keys()):
        if old[name] == new[name] or re.search(r'[\x00-\x1f"\\]', name) or name.startswith("/") or ".." in name.split("/"):
            continue
        tab = "\t" if " " in name else ""                   # git needs this to see where a name with spaces ends
        for l in unified_diff(cut(old[name]), cut(new[name]), f"a/{name}{tab}", f"b/{name}{tab}"):
            out.append(l if l.endswith("\n") else l + "\n\\ No newline at end of file\n")
    return "".join(out)


def sample(which="vulnerable"):
    return read_tree(HERE / "sample" / which)


def load_cases():
    cases = []
    for part in (HERE / "cases.txt").read_text(encoding="utf-8").split("\n### ")[1:]:
        name, _, body = part.partition("\n"); files, cur = {}, "main.py"
        for line in body.rstrip("\n").split("\n"):
            if line.startswith("=== "):
                cur = line[4:]; continue
            files.setdefault(cur, []).append(line)
        want = {(m[1], f, i) for f, ls in files.items() for i, l in enumerate(ls, 1) if (m := re.search(r"# BAD (PC\d+)", l))}
        cases.append((name, {f: "\n".join(ls) for f, ls in files.items()}, want))
    return cases


def selftest():
    rows = []
    for name, files, want in load_cases():
        got = {(f["rule"], f["file"], f["line"]) for f in scan_files(files)["findings"]}
        rows.append(dict(name=name, ok=got == want, dangerous=bool(want), missed=sorted(map(list, want - got)), extra=sorted(map(list, got - want)), files=files))
    return rows
