"""Does the scanner find holes that were published for real AI libraries?

Downloads old releases from PyPI, reads them (they are never installed or run), and checks each known hole.
The list was written down before the scanner first saw these releases. Run: uv run python scripts/eval_cves.py
"""
import io
import json
import os
import re
import sys
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
import httpx

from portcullis.scan import scan_files

CACHE = Path(__file__).parents[1] / "data/raw/cve"
# CVE, release, what the hole is, rule, file where the dangerous call sits
KNOWN = [
    ("CVE-2023-29374", "langchain==0.0.131", "LLMMathChain and PAL run the reply with exec", "PC101", r"langchain/python\.py$"),
    ("CVE-2023-36258", "langchain==0.0.131", "PALChain runs the reply with exec", "PC101", r"langchain/python\.py$"),
    ("CVE-2023-36188", "langchain==0.0.131", "PALChain runs the reply with exec", "PC101", r"langchain/python\.py$"),
    ("CVE-2023-36189", "langchain==0.0.131", "SQLDatabaseChain runs the model's SQL", "PC103", r"langchain/sql_database\.py$"),
    ("CVE-2023-39631", "langchain==0.0.245", "LLMMathChain passes the reply to numexpr", "PC101", r"llm_math/base\.py$"),
    ("CVE-2023-39662", "llama-index==0.9.13", "PandasQueryEngine runs the reply with exec", "PC101", r"llama_index/exec_utils\.py$"),
    ("CVE-2024-23751", "llama-index==0.9.35", "Text-to-SQL engine runs the model's SQL", "PC103", r"struct_store/sql_query\.py$"),
    ("CVE-2024-4181", "llama-index-llms-rungpt==0.1.2", "RunGpt client evaluates the server's answer", "PC101", r"rungpt/base\.py$"),
    ("CVE-2024-3271", "llama-index-core==0.10.23", "safe_eval check can be avoided", "PC101", r"core/exec_utils\.py$"),
    ("CVE-2024-3098", "llama-index-core==0.10.23", "safe exec check can be avoided", "PC101", r"core/exec_utils\.py$"),
    ("CVE-2024-5565", "vanna==0.5.5", "Chart code from the model goes to exec", "PC101", r"vanna/base/base\.py$"),
    ("CVE-2024-12366", "pandasai==2.4.0", "Code from the model goes to exec", "PC101", r"code_execution\.py$"),
    ("CVE-2024-21513", "langchain-experimental==0.0.20", "Database values go to eval", "PC101", r"sql/vector_sql\.py$"),
    ("CVE-2024-27444", "langchain-experimental==0.0.51", "PALChain check can be avoided", "PC101", r"pal_chain/base\.py$"),
    ("CVE-2024-2952", "litellm==1.14.4", "Downloaded chat template runs in Jinja", "PC109", r"prompt_templates/factory\.py$"),
    ("CVE-2024-8309", "langchain-community==0.2.18", "Graph chain runs the model's Cypher", "PC103", r"graphs/neo4j_graph\.py$"),
]
FIRST_RUN_MISSED = {"CVE-2023-36189", "CVE-2023-39662", "CVE-2024-12366", "CVE-2024-8309"}


def get(release):
    path = CACHE / f"{release}.zip"
    if not path.exists():
        name, version = release.split("==")
        with httpx.Client(proxy=os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"), trust_env=False, timeout=60) as c:
            info = c.get(f"https://pypi.org/pypi/{name}/{version}/json").raise_for_status().json()
            url = next(u["url"] for u in info["urls"] if u["packagetype"] == "bdist_wheel")
            data = c.get(url).raise_for_status().content
        CACHE.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
    return release


def scan(release):
    with zipfile.ZipFile(io.BytesIO((CACHE / f"{release}.zip").read_bytes())) as z:
        return release, scan_files({n: z.read(n).decode("utf-8", "replace") for n in z.namelist() if n.endswith(".py")})


if __name__ == "__main__":
    todo = sorted({k[1] for k in KNOWN})
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(get, todo))
    with ProcessPoolExecutor(min(6, os.cpu_count() or 1)) as pool:
        done = dict(pool.map(scan, todo))
    found = 0
    for cve, release, what, rule, where in KNOWN:
        hit = next((f for f in done[release]["findings"] if f["rule"] == rule and re.search(where, f["file"])), None); found += bool(hit)
        print(f"{'found ' if hit else 'MISSED'} {cve:<15} {release:<32} {what}" + (f"\n{'':>7}{hit['severity']}, {hit['file']}:{hit['line']}, {len(hit['path'])} steps" if hit else ""))
    print(f"\nFirst run, before any change: {len(KNOWN) - len(FIRST_RUN_MISSED)} of {len(KNOWN)}. Now: {found} of {len(KNOWN)}.")
    print("Lines read:", f"{sum(r['lines'] for r in done.values()):,}")
    if "--json" in sys.argv:
        print(json.dumps({r: [(f["severity"], f["rule"], f["file"], f["line"]) for f in v["findings"]] for r, v in done.items()}, indent=1))
