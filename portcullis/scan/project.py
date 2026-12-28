"""What to scan: the project's own settings, and how it looked at an earlier commit."""
import os
import subprocess
import tomllib
from fnmatch import fnmatchcase
from pathlib import Path

from .catalog import ORDER
from .engine import MAX_FILE, MAX_FILES, SKIP_DIRS, wanted

KEYS = {"exclude": list, "fail-on": str, "include-tests": bool}


class Problem(Exception):
    """A message for the person at the keyboard."""


def settings(root):
    """[tool.portcullis] in the scanned folder's pyproject.toml. A misspelt setting is an error, never ignored."""
    f = Path(root) / "pyproject.toml"
    if not f.is_file():
        return {}
    try:
        got = tomllib.loads(f.read_text(encoding="utf-8-sig")).get("tool", {}).get("portcullis", {})
    except (OSError, ValueError, AttributeError) as e:
        raise Problem(f"Cannot read {f}: {e}") from e
    if not isinstance(got, dict):
        raise Problem(f"{f}: [tool.portcullis] must be a table")
    for k, v in got.items():
        if k not in KEYS:
            raise Problem(f"{f}: unknown setting '{k}'. Known: {', '.join(KEYS)}")
        if not isinstance(v, KEYS[k]) or (k == "exclude" and not all(isinstance(x, str) for x in v)) or (k == "fail-on" and v not in [*ORDER, "never"]):
            raise Problem(f"{f}: '{k}' has a value that does not fit")
    return got


def excluded(path, patterns):
    """'docs' and 'docs/' mean the whole folder. '*' matches any text, including '/'."""
    for p in patterns:
        p = p.removeprefix("./").rstrip("/")
        if p and (path == p or path.startswith(p + "/") or fnmatchcase(path, p)):
            return True
    return False


def git(folder, *args, data=None):
    # The project may be hostile, so its git settings must not start anything: no downloads, no prompts, no filters.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {"GIT_ALLOW_PROTOCOL": "none", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"}
    try:
        r = subprocess.run(["git", "--no-pager", "-C", str(folder), *args], input=data, capture_output=True, env=env, timeout=60)
    except FileNotFoundError as e:
        raise Problem("--since needs git, which is not installed") from e
    except subprocess.TimeoutExpired as e:
        raise Problem("git took longer than a minute") from e
    if r.returncode:
        raise Problem("git: " + (r.stderr.decode(errors="replace").strip().split("\n")[0] or "failed")[:300])
    return r.stdout


def before(root, ref, skip=()):
    """The files as they were where this branch left `ref`. Read from git's store, so nothing is checked out."""
    root = Path(root); folder = root if root.is_dir() else root.parent
    commit = git(folder, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    try:
        commit = git(folder, "merge-base", commit, "HEAD").decode().split()[0]
    except (Problem, IndexError):                          # a shallow clone may not hold the shared commit
        pass
    todo = []
    for row in git(folder, "ls-tree", "-r", "-z", "--long", commit).split(b"\0"):
        meta, _, name = row.partition(b"\t"); path = name.decode(errors="replace"); parts = meta.split()
        if len(parts) != 4 or parts[0] not in (b"100644", b"100755") or not wanted(path) or SKIP_DIRS & set(path.split("/")[:-1]) or excluded(path, skip):
            continue
        if not parts[3].isdigit():
            raise Problem(f"git has no copy of {path} at {commit[:10]}. Fetch the full history first")
        if (root.is_dir() or path == root.name) and int(parts[3]) <= MAX_FILE * (4 if path.endswith("ipynb") else 1) and len(todo) < MAX_FILES:
            todo.append((path, parts[2]))
    out, files, at = git(folder, "cat-file", "--batch", data=b"".join(h + b"\n" for _, h in todo)) if todo else b"", {}, 0
    for path, h in todo:
        end = out.index(b"\n", at); head = out[at:end].split()
        if len(head) != 3:
            raise Problem(f"git has no copy of {path} at {commit[:10]}. Fetch the full history first")
        size = int(head[2]); files[path] = out[end + 1:end + 1 + size].decode("utf-8", errors="replace"); at = end + size + 2
    return files, commit
