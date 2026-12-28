"""portcullis scan . | portcullis demo | portcullis selftest | portcullis serve"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import __version__
from .scan import scan_files, scan_path
from .scan.catalog import ORDER, RULES
from .scan.engine import MAX_FILES, read_tree
from .scan.project import Problem, before, excluded, settings
from .scan.report import HERE, explain, markdown, report, sarif, selftest, text


def main(argv=None):
    ap = argparse.ArgumentParser(prog="portcullis", description="Find paths from untrusted data to dangerous calls in Python AI code.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a folder, file or notebook. The code is read, never run")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-f", "--format", choices=["text", "json", "sarif", "md", "report"], default="text")
    s.add_argument("-o", "--output", help="write to this file instead of the screen")
    s.add_argument("--fail-on", choices=[*ORDER, "never"], help="exit with 1 when a finding is at least this severe (default: high)")
    s.add_argument("--baseline", help="ignore findings recorded in this file, so that only new ones count")
    s.add_argument("--write-baseline", metavar="FILE", help="record today's findings and exit with 0")
    s.add_argument("--include-tests", action="store_true", help="also scan test folders")
    s.add_argument("--exclude", action="append", default=[], metavar="PATH", help="leave out this folder, file or pattern. Can be repeated")
    s.add_argument("--since", metavar="REF", help="report only what this branch added since it left REF, such as main")
    s.add_argument("--no-config", action="store_true", help="ignore [tool.portcullis] in the project's pyproject.toml")
    sub.add_parser("demo", help="scan the built-in vulnerable shop app, then its fixed version")
    sub.add_parser("selftest", help="run the labelled cases and show what was missed or wrongly reported")
    sub.add_parser("rules", help="list the rules")
    e = sub.add_parser("explain", help="explain one rule in plain words, with code before and after"); e.add_argument("rule", type=str.upper, choices=list(RULES), metavar="RULE")
    sub.add_parser("serve", help="open the web workspace on this computer")
    a = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        hasattr(stream, "reconfigure") and stream.reconfigure(encoding="utf-8", errors="replace")
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ

    if a.cmd == "rules":
        for k, (title, sev, cwe, owasp, *_ ) in RULES.items():
            print(f"{k}  {sev:<9}{cwe:<9}{owasp:<6} {title}")
        return 0
    if a.cmd == "explain":
        print(explain(a.rule)); return 0
    if a.cmd == "serve":
        from .api import main as serve
        print(f"Portcullis: http://localhost:{os.environ.get('PORT', 8787)}   (Ctrl+C to stop)", flush=True); serve(); return 0
    if a.cmd == "selftest":
        rows = selftest(); bad = [r for r in rows if not r["ok"]]
        for r in rows:
            print(("ok   " if r["ok"] else "FAIL ") + r["name"] + (f"  missed {r['missed']} extra {r['extra']}" if not r["ok"] else ""))
        print(f"\n{len(rows) - len(bad)} of {len(rows)} cases correct ({sum(r['dangerous'] for r in rows)} dangerous, {sum(not r['dangerous'] for r in rows)} safe)")
        return bool(bad)
    if a.cmd == "demo":
        for which in ("vulnerable", "fixed"):
            print(f"\n===== The {which} shop app: {HERE / 'sample' / which}"); print(text(scan_path(HERE / "sample" / which), color))
        return 0

    if not Path(a.path).exists():
        print(f"No such file or folder: {a.path}", file=sys.stderr); return 2
    t = time.time(); notes = {}
    try:
        conf = {} if a.no_config else settings(a.path)
        out = [*conf.get("exclude", []), *a.exclude]; tests = a.include_tests or conf.get("include-tests", False); fail_on = a.fail_on or conf.get("fail-on", "high")
        r = scan_files(read_tree(a.path, skip=lambda p: excluded(p, out), notes=notes), tests); r["skipped"] = notes["skipped"]
        r["errors"] += [{"file": p, "error": "too large to scan"} for p in notes["large"]]
        if a.since:
            files, commit = before(a.path, a.since, out); old = {f["id"] for f in scan_files(files, tests)["findings"]}; now = {f["id"] for f in r["findings"]}
            r["since"] = dict(ref=a.since, commit=commit, same=len(now & old), fixed=len(old - now)); r["findings"] = [f for f in r["findings"] if f["id"] not in old]
    except Problem as e:
        print(e, file=sys.stderr); return 2
    if notes["cut"]:
        print(f"Warning: this folder has more than {MAX_FILES:,} files, so only part of it was read. Scan its subfolders one by one.", file=sys.stderr)
    if a.write_baseline:
        Path(a.write_baseline).write_text(json.dumps({"version": 1, "ids": sorted({f["id"] for f in r["findings"]})}, indent=1) + "\n")
        print(f"Recorded {len(r['findings'])} findings in {a.write_baseline}"); return 0
    if a.baseline:
        try:
            known = set(json.loads(Path(a.baseline).read_text())["ids"])
        except (OSError, ValueError, KeyError, TypeError) as e:
            print(f"Cannot read the baseline {a.baseline}: {e}", file=sys.stderr); return 2
        r["known"] = sum(f["id"] in known for f in r["findings"]); r["findings"] = [f for f in r["findings"] if f["id"] not in known]
    body = {"text": lambda: text(r, color and not a.output) + f" ({time.time() - t:.1f} s)", "json": lambda: json.dumps(r, indent=1), "sarif": lambda: json.dumps(sarif(r), indent=1), "md": lambda: markdown(r), "report": lambda: report(r, Path(a.path).resolve().name)}[a.format]()
    if a.output:
        Path(a.output).write_text(body + "\n", encoding="utf-8")
    else:
        print(body)
    if not r["files"]:
        print("No Python files or notebooks were found here.", file=sys.stderr); return 2
    return int(fail_on != "never" and any(ORDER.index(f["severity"]) >= ORDER.index(fail_on) for f in r["findings"]))


if __name__ == "__main__":
    sys.exit(main())
