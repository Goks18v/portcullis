"""Download a public GitHub or GitLab project as a zip and keep only the files that the scanner reads. Nothing is unpacked to disk or run."""
import io
import os
import re
import time
import zipfile

import httpx

from .scan.engine import MAX_FILE, MAX_FILES, SKIP_DIRS, wanted

PART = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}"
GITHUB = re.compile(rf"(?:github\.com/)?({PART})/({PART})(?:/tree/([^?#]+?))?/?")
GITLAB = re.compile(rf"gitlab\.com/((?:{PART}/){{1,8}})({PART})(?:/-/tree/([^?#]+?))?/?")
REF = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/+@-]{0,200}")
MAX_ZIP, MAX_TEXT, MAX_TIME = 120_000_000, 25_000_000, 90


class Problem(Exception):
    pass


def places(repo):
    """Turn what people paste into (name, [(zip address, folder inside)]). Only two fixed hosts are possible."""
    text = re.sub(r"^git\s+clone\s+", "", repo.strip()).strip("'\"")
    text = re.sub(r"^(?:ssh://)?git@(github\.com|gitlab\.com)[:/]", r"\1/", text)
    text = re.sub(r"^(?:https?://)?(?:www\.)?(?=git(?:hub|lab)\.com/)", "", text)
    text = re.sub(r"[?#].*$", "", text); text = re.sub(r"\.git/?$", "", text)
    lab = GITLAB.fullmatch(text); m = lab or (None if text.startswith("gitlab.com/") else GITHUB.fullmatch(text))
    if not m or m[2] in (".", "..") or (not lab and m[1].lower() in ("github.com", "gitlab.com")):
        raise Problem("Paste a folder path, owner/project for GitHub, or a github.com or gitlab.com address.")
    owner, name, ref = m[1].rstrip("/"), m[2], m[3]
    if ref and (not REF.fullmatch(ref) or ".." in ref):
        raise Problem("The branch name in this address can't be read.")
    address = (lambda r: f"https://gitlab.com/{owner}/{name}/-/archive/{r}/{name}.zip") if lab else (lambda r: f"https://codeload.github.com/{owner}/{name}/zip/{r}")
    if not ref:
        return f"{owner}/{name}", [(address("HEAD"), "")]
    first, _, rest = ref.partition("/")              # "main/src" is a branch and a folder, but "fix/login" may be one branch
    return f"{owner}/{name}", [(address(first), rest)] + ([(address(ref), "")] if rest else [])


def fetch(repo):
    name, tries = places(repo)
    for url, folder in tries:
        buf = download(url)
        if buf:
            files, version = unzip(buf, folder)
            return name, files, version
    raise Problem(f"There is no public project called {name}, or it has no such branch. For a private project, clone it and paste the folder path.")


def download(url):
    """None when it does not exist. Redirects are refused, so the request can't be steered to another server."""
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or None
    buf, start = io.BytesIO(), time.monotonic()
    try:
        with httpx.Client(proxy=proxy, trust_env=False, timeout=20, follow_redirects=False) as c, c.stream("GET", url) as r:
            if r.status_code == 404 or 300 <= r.status_code < 400:       # GitLab sends strangers to its login page
                return None
            if r.status_code != 200:
                raise Problem(f"The server answered with status {r.status_code}. Try again in a minute.")
            for part in r.iter_bytes():
                buf.write(part)
                if buf.tell() > MAX_ZIP:
                    raise Problem("This project is too large to fetch here. Clone it and paste the folder path.")
                if time.monotonic() - start > MAX_TIME:
                    raise Problem(f"The download was too slow: {buf.tell() / 1e6:.1f} MB in {MAX_TIME} seconds. Try again later, or clone it and paste the folder path.")
    except httpx.HTTPError as e:
        raise Problem(f"Could not download the project ({type(e).__name__}). Check your connection, or paste a folder path.") from e
    return buf


def unzip(buf, folder=""):
    files, total, version = {}, 0, ""
    try:
        with zipfile.ZipFile(buf) as z:
            if re.fullmatch(rb"[0-9a-f]{40}", z.comment):     # both sites write the exact commit here
                version = z.comment.decode()
            for i in z.infolist():
                path = i.filename.partition("/")[2]
                if folder and not path.startswith(folder + "/"):
                    continue
                if i.is_dir() or not wanted(path) or SKIP_DIRS & set(path.split("/")[:-1]):
                    continue
                with z.open(i) as f:                       # read a limited amount: the size written in a zip can lie
                    data = f.read(MAX_FILE + 1)
                total += len(data)
                if len(data) > MAX_FILE:
                    continue
                if total > MAX_TEXT or len(files) >= MAX_FILES:
                    raise Problem("This project has too much code to scan here. Clone it and run: portcullis scan <folder>")
                files[path] = data.decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError) as e:
        raise Problem("The download was not a readable zip file.") from e
    if not files:
        raise Problem("There is no Python code here. Portcullis reads Python files, notebooks and MCP settings.")
    return files, version
