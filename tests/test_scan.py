import ast
import io
import json
import os
import subprocess
import sys
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from portcullis import cli, github
from portcullis.api import app
from portcullis.scan import scan_files
from portcullis.scan.catalog import RULES
from portcullis.scan.guide import lesson
from portcullis.scan.report import HERE, load_cases, report, sample, sarif, text

api = TestClient(app, base_url="http://localhost")
BAD = "import os\nfrom openai import OpenAI\nx = OpenAI().responses.create(model='m', input='').output_text\nos.system(x)\n"


@pytest.mark.parametrize("name,files,want", load_cases(), ids=lambda x: x if isinstance(x, str) else "")
def test_labelled_case(name, files, want):
    assert {(f["rule"], f["file"], f["line"]) for f in scan_files(files)["findings"]} == want


def test_sample_apps():
    assert len(scan_files(sample("vulnerable"))["findings"]) == 10 and scan_files(sample("fixed"))["findings"] == []


def test_same_file_names_in_two_folders_stay_apart():
    both = {f"{k}/{p}": s for k in ("vulnerable", "fixed") for p, s in sample(k).items()}; r = scan_files(both)["findings"]
    assert len(r) == 10 and all(s["file"].startswith("vulnerable/") for f in r for s in f["path"])


def test_path_starts_at_the_source_and_ends_at_the_call():
    f = next(f for f in scan_files(sample())["findings"] if f["rule"] == "PC101")
    assert "model output" in f["path"][0]["text"] and f["path"][-1]["code"].startswith("exec(") and f["path"][-1]["line"] == f["line"]


def test_scanned_code_never_runs(tmp_path):
    flag = tmp_path / "ran"; (tmp_path / "a.py").write_text(f"open({str(flag)!r}, 'w').write('x')\n" + BAD)
    assert cli.main(["scan", str(tmp_path)]) == 1 and not flag.exists()


def test_exit_codes(tmp_path, capsys):
    (tmp_path / "a.py").write_text("print(1)\n"); assert cli.main(["scan", str(tmp_path)]) == 0
    (tmp_path / "a.py").write_text(BAD); assert cli.main(["scan", str(tmp_path)]) == 1 and cli.main(["scan", str(tmp_path), "--fail-on", "never"]) == 0
    assert cli.main(["scan", str(tmp_path / "missing")]) == 2
    (tmp_path / "empty").mkdir(); assert cli.main(["scan", str(tmp_path / "empty")]) == 2


def test_baseline_survives_moved_lines_and_catches_new(tmp_path, capsys):
    a, base = tmp_path / "a.py", tmp_path / "base.json"; a.write_text(BAD); cli.main(["scan", str(tmp_path), "--write-baseline", str(base)])
    a.write_text("# moved\n\n\n" + BAD); assert cli.main(["scan", str(tmp_path), "--baseline", str(base)]) == 0
    a.write_text(BAD + "eval(x)\n"); assert cli.main(["scan", str(tmp_path), "--baseline", str(base)]) == 1
    base.write_text("[]"); assert cli.main(["scan", str(tmp_path), "--baseline", str(base)]) == 2


def test_two_identical_lines_have_different_ids():
    r = scan_files({"a.py": BAD + "os.system(x)\n"})["findings"]; assert len(r) == 2 and len({f["id"] for f in r}) == 2


def test_sarif_shape():
    s = sarif(scan_files(sample())); run = s["runs"][0]; rules = [r["id"] for r in run["tool"]["driver"]["rules"]]
    for r in run["results"]:
        assert rules[r["ruleIndex"]] == r["ruleId"] and r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 and r["codeFlows"][0]["threadFlows"][0]["locations"]


def test_terminal_output_cannot_be_driven_by_scanned_code():
    out = text(scan_files({"a\x1b[2J.py": BAD.replace("os.system(x)", "os.system(x)  # \x1b]0;owned\x07 \u202e")}), color=False)
    assert "\x1b" not in out and "\u202e" not in out


def test_secret_is_not_repeated():
    key = "sk-proj-Zk39QmPvL2xWn8RtYb4HcJd7SgFa5EuK"; r = scan_files({"a.py": f"K = '{key}'\n"}); assert r["findings"][0]["rule"] == "PC203" and key not in json.dumps(r)


def test_notebook():
    cells = [dict(cell_type="markdown", source=["# hi"]), dict(cell_type="code", source=["%pip install openai\n", "import os\n", "from openai import OpenAI\n"]), dict(cell_type="code", source=["x = OpenAI().responses.create(model='m', input='').output_text\n", "!ls\n", "os.system(x)"])]
    r = scan_files({"n.ipynb": json.dumps(dict(cells=cells))}); assert not r["errors"] and [f["rule"] for f in r["findings"]] == ["PC102"]


@pytest.mark.parametrize("src", ["(" * 5000, "x = " + "-" * 20000 + "1", "a = " + "+".join(["x"] * 20000), "\x00", "def f(:\n", "\ufeffprint(1)", "x" * 2_000_000, "if 1:\n" + " if 1:\n" * 3, "f = " + "f(" * 900 + ")" * 900, "x = " + "[" * 150 + "]" * 150], ids=range(10))
def test_hostile_source_does_not_stop_the_scan(src):
    t = time.time(); r = scan_files({"bad.py": src, "good.py": BAD}); assert [f["file"] for f in r["findings"]] == ["good.py"] and time.time() - t < 5


@pytest.mark.parametrize("src", ["{", "[]", "null", '{"mcpServers": []}', '{"mcpServers": {"a": null, "b": {"args": 5, "env": [], "url": 3}}}', "[" * 100000], ids=range(6))
def test_hostile_config(src):
    scan_files({"mcp.json": src, ".mcp.json": src, "a.ipynb": src})


def test_many_calls_stay_fast():
    chain = "".join(f"def f{i}(a, b):\n    x = f{i + 1}(a, b)\n    y = f{i + 1}(b, x)\n    return x + y\n" for i in range(300)) + "def f300(a, b):\n    return a + b\n"
    loop = "def a(x):\n    return b(x)\ndef b(x):\n    return a(x) + c(x)\ndef c(x):\n    return b(x)\n"
    wide = "def big(x):\n" + "".join(f"    if x:\n        v{i} = x\n    else:\n        v{i} = v{i - 1} if x else 1\n" for i in range(1, 1500)) + "    return v1499\n"
    t = time.time(); scan_files({"chain.py": chain, "loop.py": loop, "wide.py": wide}); assert time.time() - t < 8


def test_scanner_needs_only_the_standard_library():
    code = "import sys; import portcullis.cli, portcullis.scan.report; bad = {'fastapi', 'httpx', 'yaml', 'uvicorn'} & set(sys.modules); assert not bad, bad"
    subprocess.run([sys.executable, "-c", code], check=True, cwd=HERE.parents[1], env=os.environ | {"PYTHONPATH": str(HERE.parents[1])})


@pytest.mark.parametrize("rule", RULES)
def test_every_lesson_is_true(rule):
    """The "before" example must be reported, and the "after" example must be clean."""
    g = lesson(rule); name = "mcp.json" if rule in ("PC301", "PC302", "PC303", "PC304") else "a.py"; rules = lambda s: [f["rule"] for f in scan_files({name: s})["findings"]]
    assert rules(g["bad"]) == [rule] and rules(g["good"]) == [] and all(g.values()); ast.parse(g["good"]) if name == "a.py" else json.loads(g["good"])
    assert cli.main(["explain", rule.lower()]) == 0


def test_overview_counts_the_whole_journey():
    r = scan_files(sample()); o = r["overview"]
    assert o["source_counts"].keys() == {"llm", "tool", "user", "web"} and o["uses"] == ["FastAPI", "MCP", "OpenAI", "SQLite"] and sum(s["reached"] for s in o["sinks"]) == 7
    fixed = scan_files(sample("fixed"))["overview"]; assert sum(fixed["sink_counts"].values()) >= 4 and not any(s["reached"] for s in fixed["sinks"])


def test_folded_findings_still_count_as_reached():
    src = "import requests\npage = requests.get('https://x.example/a').text\n" + "".join(f"m{i} = {{'role': 'system', 'content': page}}\n" for i in range(3))
    r = scan_files({"a.py": src}); assert len(r["findings"]) == 1 and "2 more" in r["findings"][0]["note"] and sum(s["reached"] for s in r["overview"]["sinks"]) == 3


def test_report_reads_alone():
    out = report(scan_files(sample()), "<b>shop</b>"); assert "<b>" not in out.split("```")[0] and out.count("## ") == 10 and "Check your fix" in out and out.count("```") % 2 == 0


# ---- web
def test_api_scan_and_formats():
    assert api.post("/api/scan", json={"files": {"a.py": BAD}}).json()["findings"][0]["rule"] == "PC102"
    assert api.post("/api/scan", json={"files": {"a.py": BAD}, "format": "sarif"}).json()["version"] == "2.1.0"
    assert "PC" in json.dumps(api.get("/api/scan/sample/vulnerable").json()) and api.get("/api/scan/sample/..%2f..").status_code in (404, 422)
    assert all(c["ok"] for c in api.get("/api/scan/selftest").json())


def test_only_the_scan_address_takes_large_bodies():
    big = {"files": {"a.py": "#" * 300_000}}; assert api.post("/api/scan", json=big).status_code == 200 and api.post("/api/scan/github", json=big).status_code == 413


@pytest.mark.parametrize("name", ["", "x", "../../etc", "http://evil.example/a/b", "https://github.com.evil.example/a/b", "a/..", "a/b/c/d", "a b/c", "@evil.example/a", "https://github.com@evil.example/a/b", "https://gitlab.com/a",
                                  "https://github.com/a/b/tree/../../x", "https://github.com/a/b/tree/x y", "git@evil.example:a/b.git", "https://gitlab.com.evil.example/a/b"])
def test_other_addresses_are_refused(name, monkeypatch):
    monkeypatch.setattr(github.httpx, "Client", lambda **k: pytest.fail("no request may be made")); pytest.raises(github.Problem, github.fetch, name)


H = "https://codeload.github.com/a/b/zip/"; L = "https://gitlab.com/a/c/b/-/archive/"
@pytest.mark.parametrize("name,want", [("a/b", [(H + "HEAD", "")]), ("https://github.com/a/b.git", [(H + "HEAD", "")]), ("git clone git@github.com:a/b.git", [(H + "HEAD", "")]), ("https://github.com/a/b?tab=readme#x", [(H + "HEAD", "")]),
    ("https://github.com/a/b/tree/dev", [(H + "dev", "")]), ("https://github.com/a/b/tree/main/src/app/", [(H + "main", "src/app"), (H + "main/src/app", "")]),
    ("https://gitlab.com/a/c/b", [(L + "HEAD/b.zip", "")]), ("https://gitlab.com/a/c/b/-/tree/dev", [(L + "dev/b.zip", "")])])
def test_usual_addresses_are_understood(name, want):
    assert github.places(name)[1] == want


def zipped(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in files.items():
            z.writestr(k, v)
    return b


def test_zip_limits():
    got = github.unzip(zipped({"r/a.py": BAD, "r/node_modules/b.py": "1", "r/data.json": "{}", "r/.mcp.json": "{}", "r/logo.png": "x", "r/huge.py": "#" * 5_000_000}))[0]
    assert set(got) == {"a.py", ".mcp.json"}
    assert set(github.unzip(zipped({"r/a.py": "1", "r/src/b.py": "2", "r/src2/c.py": "3"}), "src")[0]) == {"src/b.py"}
    pytest.raises(github.Problem, github.unzip, io.BytesIO(b"not a zip")); pytest.raises(github.Problem, github.unzip, zipped({"r/readme.md": "x"}))
    bomb = zipped({f"r/{i}.py": "#" * 990_000 for i in range(40)}); assert len(bomb.getvalue()) < 100_000; pytest.raises(github.Problem, github.unzip, bomb)


def test_pasted_folder_path(tmp_path, monkeypatch):
    d = tmp_path / "my app"; d.mkdir(); (d / "a.py").write_text(BAD); (d / ".env").write_text("SECRET=1"); go = lambda p: api.post("/api/scan/local", json={"path": p})
    for p in (str(d), f"  {d}  ", f"'{d}'", "\\\\wsl.localhost\\Ubuntu" + str(d).replace("/", "\\")):
        r = go(p).json(); assert r["name"] == "my app" and list(r["files"]) == ["a.py"] and r["result"]["findings"], p
    assert [go(p).status_code for p in ("a/b", str(tmp_path / "none"), "\x00", "~nobody-here/x")] == [422] * 4
    monkeypatch.setenv("PORTCULLIS_BIND", "0.0.0.0"); assert go(str(d)).status_code == 403


# ---- settings, branches and patches
MCP = '{"mcpServers": {"a": {"command": "npx", "args": ["pkg"]}}}'


def tree(d, files):
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True); (d / k).write_bytes(v.encode())


def run(d, *args, capsys):
    capsys.readouterr(); code = cli.main(["scan", str(d), "-f", "json", *args]); out = capsys.readouterr()
    return code, json.loads(out.out) if out.out else None, out.err


def g(d, *a, data=None):
    return subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], input=data, capture_output=True, check=True, timeout=20,
                          env=os.environ | {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}).stdout       # never the developer's own settings or signing key


def test_windows_files_are_scanned():
    assert [f["rule"] for f in scan_files({"a.py": "\ufeff" + BAD.replace("\n", "\r\n"), ".mcp.json": "\ufeff" + MCP})["findings"]] == ["PC102", "PC301"]


def test_folders_can_be_left_out_but_never_silently(tmp_path, capsys):
    tree(tmp_path, {"a.py": BAD, "demo/b.py": BAD, "demo2/c.py": BAD, "x/y_gen.py": BAD}); names = lambda r: [f["file"] for f in r["findings"]]
    code, r, _ = run(tmp_path, "--exclude", "demo/", "--exclude", "*_gen.py", capsys=capsys); assert code == 1 and names(r) == ["a.py", "demo2/c.py"] and r["skipped"] == 2
    tree(tmp_path, {"pyproject.toml": '[tool.portcullis]\nexclude = ["demo", "demo2", "x"]\nfail-on = "never"\n'})
    code, r, _ = run(tmp_path, capsys=capsys); assert code == 0 and names(r) == ["a.py"] and r["skipped"] == 3
    assert run(tmp_path, "--fail-on", "low", capsys=capsys)[0] == 1 and len(run(tmp_path, "--no-config", capsys=capsys)[1]["findings"]) == 4
    cli.main(["scan", str(tmp_path)]); assert "3 files skipped by settings" in capsys.readouterr().out
    assert len(api.post("/api/scan/local", json={"path": str(tmp_path)}).json()["result"]["findings"]) == 4      # a stranger's settings can't hide code from the web page


@pytest.mark.parametrize("text", ["exclud = []", 'exclude = "a"', "exclude = [1]", 'fail-on = "hgh"', "include-tests = 1", "x = = 1"])
def test_wrong_settings_stop_the_scan(tmp_path, capsys, text):
    tree(tmp_path, {"a.py": "x = 1\n", "pyproject.toml": "[tool.portcullis]\n" + text + "\n"}); code, r, err = run(tmp_path, capsys=capsys); assert code == 2 and r is None and "pyproject.toml" in err


def test_files_too_large_are_named(tmp_path, capsys):
    tree(tmp_path, {"a.py": "x = 1\n", "big.py": "#" * 1_000_001}); assert run(tmp_path, capsys=capsys)[1]["errors"] == [{"file": "big.py", "error": "too large to scan"}]


def test_since_reports_only_what_the_branch_added(tmp_path, capsys):
    d = tmp_path; g(d, "init", "-qb", "main"); tree(d, {"app/old.py": BAD, "app/gone.py": BAD, "app/é x.py": BAD}); g(d, "add", "."); g(d, "commit", "-qm", "1"); g(d, "checkout", "-qb", "work")
    assert run(d, "--since", "main", capsys=capsys)[0] == 0
    tree(d, {"app/old.py": "# moved down\n\n" + BAD, "app/new.py": BAD, "app/gone.py": "x = 1\n"})
    code, r, _ = run(d, "--since", "main", capsys=capsys); assert code == 1 and [f["file"] for f in r["findings"]] == ["app/new.py"] and (r["since"]["same"], r["since"]["fixed"]) == (2, 1)
    assert [f["file"] for f in run(d / "app", "--since", "main", capsys=capsys)[1]["findings"]] == ["new.py"] and run(d / "app/new.py", "--since", "main", capsys=capsys)[0] == 1
    g(d, "stash", "-u"); g(d, "checkout", "-q", "main"); tree(d, {"app/old.py": "x = 1\n"}); g(d, "commit", "-qam", "2"); g(d, "checkout", "-q", "work")
    assert run(d, "--since", "main", capsys=capsys)[0] == 0                       # main moved on. That isn't this branch's doing
    assert [run(d, f"--since={x}", capsys=capsys)[0] for x in ("nope", "--output=x", "-h")] == [2, 2, 2]


def test_since_starts_nothing_from_a_hostile_project(tmp_path, capsys):
    d = tmp_path / "p"; d.mkdir(); mark = tmp_path / "ran"; g(d, "init", "-qb", "main"); tree(d, {"a.py": BAD, ".gitattributes": "*.py filter=x diff=x\n"}); g(d, "add", "."); g(d, "commit", "-qm", "1")
    for k in ("core.fsmonitor", "core.pager", "filter.x.smudge", "filter.x.clean", "diff.x.textconv", "diff.external", "core.sshCommand"):
        g(d, "config", k, f"touch {mark}; cat")
    g(d, "config", "remote.o.url", f"ext::touch {mark}"); g(d, "config", "remote.o.promisor", "true"); g(d, "config", "protocol.ext.allow", "always"); g(d, "config", "extensions.partialClone", "o")
    assert run(d, "--since", "main", capsys=capsys)[0] == 0 and not mark.exists()
    blob = g(d, "rev-parse", "main:a.py").decode().strip(); (d / ".git/objects" / blob[:2] / blob[2:]).unlink()      # a missing file would make git download it
    assert run(d, "--since", "main", capsys=capsys)[0] == 2 and not mark.exists()


def test_since_without_git(tmp_path, capsys):
    tree(tmp_path, {"a.py": BAD}); code, r, err = run(tmp_path, "--since", "main", capsys=capsys); assert code == 2 and r is None and "git" in err


def test_saved_changes_apply_with_git(tmp_path):
    old = {"a.py": "a\nb\nc\n", "my dir/b c.py": "1\r\n2\r\n3\r\n", "end.py": "x\ny", "same.py": "s\n", "日本.py": "a\n"}; new = old | {"a.py": "a\nB\nc\n", "my dir/b c.py": "1\r\n2!\r\n3\r\n", "end.py": "x\nz", "日本.py": "a\nform\x0cfeed\u2028x\n"}
    text = api.post("/api/scan/patch", json={"before": old, "after": new}).json()["text"]; assert "same.py" not in text
    for d in (tmp_path / "plain", tmp_path / "repo" / "sub"):
        d.mkdir(parents=True); tree(d, old)
        if d.name == "sub":
            g(d.parent, "init", "-q")
        g(d, "apply", "-", data=text.encode()); assert {k: (d / k).read_bytes().decode() for k in new} == new
    assert api.post("/api/scan/patch", json={"before": {"../x.py": "a\n", "a\nb.py": "a\n"}, "after": {"../x.py": "b\n", "a\nb.py": "b\n"}}).json()["text"] == ""


def test_slow_and_large_downloads_say_so(monkeypatch):
    real = github.httpx.Client; monkeypatch.setattr(github.httpx, "Client", lambda **k: real(transport=github.httpx.MockTransport(lambda r: github.httpx.Response(200, content=b"x" * 100))))
    monkeypatch.setattr(github, "MAX_TIME", -1)
    with pytest.raises(github.Problem, match="too slow"):
        github.download("https://codeload.github.com/a/b/zip/HEAD")
    monkeypatch.setattr(github, "MAX_ZIP", 10)
    with pytest.raises(github.Problem, match="too large"):
        github.download("https://codeload.github.com/a/b/zip/HEAD")
