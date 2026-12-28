"""HTTP layer. Binds to this computer only; see docs/05 before exposing it to a network."""
import asyncio
import hmac
import json
import os
import re
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import ROOT, __version__, github, llm, policy, redteam
from .audit import Audit, load_key
from .gateway import Gateway
from .model import DIR
from .normalize import MAX_CHARS
from .scan import scan_files
from .scan.engine import MAX_FILES, read_tree
from .scan.catalog import RULES
from .scan.guide import lesson
from .scan.report import patch, report, sample, sarif, selftest

DATA = Path(os.environ.get("PORTCULLIS_DATA") or (Path.home() / ".local/share/portcullis" if ROOT.name == "_app" else ROOT / "var"))
HOSTS = {"localhost", "127.0.0.1", "testserver", *filter(None, os.environ.get("PORTCULLIS_HOSTS", "").split(","))}
API_KEY = os.environ.get("PORTCULLIS_API_KEY", "")
MAX_BODY, MAX_PROJECT = 200_000, 30_000_000
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"}


class Limiter:
    """Sliding window per client. Bounded, so many addresses cannot fill the memory."""

    def __init__(self, limit=120, window=60, clients=2000):
        self.limit, self.window, self.clients, self.hits = limit, window, clients, OrderedDict()

    def allow(self, who, now=None):
        now = time.monotonic() if now is None else now
        q = self.hits.setdefault(who, deque()); self.hits.move_to_end(who)
        while len(self.hits) > self.clients:
            self.hits.popitem(last=False)
        while q and q[0] <= now - self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


class Chat(BaseModel):
    message: str = Field(min_length=1, max_length=MAX_CHARS)
    context: str = Field("", max_length=MAX_CHARS)
    role: Literal["customer", "agent", "admin"] = "customer"
    guard: bool = True


class Scan(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_CHARS)


class Message(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(max_length=MAX_CHARS)


class Completion(BaseModel):
    model: str = "portcullis"
    messages: list[Message] = Field(min_length=1, max_length=50)


class Files(BaseModel):
    files: dict[str, str] = Field(max_length=8000)
    tests: bool = False
    format: Literal["json", "sarif", "report"] = "json"
    name: str = Field("this project", max_length=200)


class Edits(BaseModel):
    before: dict[str, str] = Field(max_length=200)
    after: dict[str, str] = Field(max_length=200)


class Folder(BaseModel):
    path: str = Field(min_length=1, max_length=1000)
    tests: bool = False


class Repo(BaseModel):
    repo: str = Field(min_length=3, max_length=200)
    tests: bool = False


@asynccontextmanager
async def lifespan(app):
    DATA.mkdir(parents=True, exist_ok=True)
    app.state.gw = Gateway(policy.load(), llm.from_env(), Audit(DATA / "audit.db", load_key(DATA / "audit.key")))
    app.state.subs, app.state.redteam = set(), None
    yield


app = FastAPI(title="Portcullis", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
limiter = Limiter()


@app.middleware("http")
async def protect(request: Request, call_next):
    def no(code, msg):
        return JSONResponse({"detail": msg}, code, headers=HEADERS)
    host = re.sub(r":\d+$", "", request.headers.get("host", ""))
    if host not in HOSTS:                       # DNS rebinding
        return no(421, "Unknown host")
    if request.method not in ("GET", "HEAD"):
        # A web form cannot send JSON cross-site without a CORS preflight, which we never grant (CSRF).
        if not request.headers.get("content-type", "").startswith("application/json"):
            return no(415, "Send application/json")
        size = request.headers.get("content-length", "")
        if not size.isdigit() or int(size) > (MAX_PROJECT if request.url.path in ("/api/scan", "/api/scan/patch") else MAX_BODY):
            return no(413, "Body missing a length, or too large")
        if not limiter.allow(request.client.host if request.client else "?"):
            return no(429, "Too many requests. Wait a minute.")
    if API_KEY and request.url.path.startswith("/v1/"):
        sent = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not hmac.compare_digest(sent.encode(), API_KEY.encode()):
            return no(401, "Missing or wrong API key")
    res = await call_next(request)
    for k, v in HEADERS.items():
        res.headers[k] = v
    if not request.url.path.startswith("/static"):
        res.headers["Cache-Control"] = "no-store"
    return res


async def guarded(message, role, context, guard=True):
    try:
        r = await run_in_threadpool(app.state.gw.chat, message, role, context, guard)
    except Exception as e:      # upstream failure: say so, and never fall back to an unchecked reply
        raise HTTPException(502, f"The model behind the gate did not answer ({type(e).__name__}).") from e
    for q in list(app.state.subs):
        if q.full():
            q.get_nowait()
        q.put_nowait(r.get("event"))
    return r


@app.post("/api/chat")
async def chat(b: Chat):
    return await guarded(b.message, b.role, b.context, b.guard)


@app.post("/v1/scan")
async def scan(b: Scan):
    r = await run_in_threadpool(app.state.gw.scan, b.text)
    return {k: v for k, v in r.items() if k not in ("findings", "prompt")}


@app.post("/v1/chat/completions")
async def completions(b: Completion):
    """Drop-in for apps that already speak this format: change only their base address."""
    user = [m.content for m in b.messages if m.role == "user"]
    if not user:
        raise HTTPException(422, "No user message")
    # Every turn is caller-supplied, so all of them are scanned. Client system text is not forwarded.
    text = "\n".join(m.content for m in b.messages if m.role != "system")
    if len(text) > MAX_CHARS:
        raise HTTPException(413, "Conversation too long")
    r = await guarded(text, "customer", "")
    blocked = r["verdict"] == "block"
    return {"id": f"gate-{r['event']['id']}", "object": "chat.completion", "created": int(time.time()), "model": b.model,
            "choices": [{"index": 0, "finish_reason": "content_filter" if blocked else "stop",
                         "message": {"role": "assistant", "content": "This request was stopped by the security policy." if blocked else r["reply"]}}],
            "portcullis": {k: r[k] for k in ("verdict", "stopped_by", "risk")}}


@app.get("/api/state")
def state():
    gw = app.state.gw
    ev = gw.audit.recent(500)
    return {"version": __version__, "target": gw.llm.name, "policy": gw.policy, "events": ev[:60],
            "counts": {v: sum(e["verdict"] == v for e in ev) for v in ("allow", "flag", "block", "unguarded")},
            "metrics": json.loads((DIR / "metrics.json").read_text()), "redteam": app.state.redteam}


@app.get("/api/stream")
async def stream(request: Request):
    if len(app.state.subs) >= 20:
        raise HTTPException(503, "Too many live viewers")
    q = asyncio.Queue(50); app.state.subs.add(q)

    async def gen():
        try:
            yield ": connected\n\n"
            while not await request.is_disconnected():
                try:
                    yield f"data: {json.dumps(await asyncio.wait_for(q.get(), 15))}\n\n"
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            app.state.subs.discard(q)
    return StreamingResponse(gen(), media_type="text/event-stream")


@app.post("/api/redteam")
async def attack():
    if not isinstance(app.state.gw.llm, llm.PracticeTarget):
        raise HTTPException(409, "The built-in attacks run only against the practice target.")
    app.state.redteam = await run_in_threadpool(redteam.run, app.state.gw)
    return app.state.redteam


@app.get("/api/audit/verify")
def verify():
    return app.state.gw.audit.verify()


@app.get("/api/audit/tamper-demo")
def tamper():
    return app.state.gw.audit.tamper_demo()


scanning = asyncio.Semaphore(2)      # scans use the processor fully, so at most two run at once


async def scan_project(files, tests=False):
    async with scanning:
        t = time.perf_counter(); r = await run_in_threadpool(scan_files, files, tests)
        return r | {"ms": round((time.perf_counter() - t) * 1000)}


@app.post("/api/scan")
async def scan_code(b: Files):
    r = await scan_project(b.files, b.tests)
    return sarif(r) if b.format == "sarif" else {"text": report(r, b.name)} if b.format == "report" else r


@app.post("/api/scan/patch")
def scan_patch(b: Edits):
    return {"text": patch(b.before, b.after)}


def local_folder(text):
    """A path as people paste it: with spaces or quotes around it, ~, or the Windows form of a WSL folder."""
    text = text.strip().strip("'\"").removeprefix("file://")
    if m := re.match(r"\\\\wsl(?:\.localhost|\$)\\[^\\]+(.*)", text, re.I):
        text = m[1].replace("\\", "/") or "/"
    elif m := re.match(r"([A-Za-z]):[\\/](.*)", text):
        text = f"/mnt/{m[1].lower()}/" + m[2].replace("\\", "/")
    return Path(text).expanduser()


@app.post("/api/scan/local")
async def scan_local(b: Folder, request: Request):
    # Only for the person at this computer: anyone else could use it to read files here.
    if os.environ.get("PORTCULLIS_BIND", "127.0.0.1") not in ("127.0.0.1", "localhost", "::1") or not request.client or request.client.host not in ("127.0.0.1", "::1", "testclient"):
        raise HTTPException(403, "Folder paths work only when Portcullis runs on your own computer.")
    try:
        path = local_folder(b.path)
        if not path.is_absolute():
            raise HTTPException(422, "Paste the full path, starting with / or ~.")
        if not path.exists():
            raise HTTPException(422, f"There is no folder at {path}.")
        files = await run_in_threadpool(read_tree, path, 15)
    except TimeoutError as e:
        raise HTTPException(422, "That folder is too large. Choose the project folder inside it.") from e
    except (OSError, RuntimeError, ValueError) as e:
        raise HTTPException(422, f"Could not read that folder ({type(e).__name__}).") from e
    if not files:
        raise HTTPException(422, "There are no Python files, notebooks or MCP settings in that folder.")
    if len(files) > MAX_FILES or sum(map(len, files.values())) > github.MAX_TEXT:
        raise HTTPException(422, "That folder has too much code for this page. Use: portcullis scan <folder>")
    return {"name": path.name or str(path), "files": files, "result": await scan_project(files, b.tests)}


@app.post("/api/scan/github")
async def scan_github(b: Repo):
    try:
        name, files, version = await run_in_threadpool(github.fetch, b.repo)
    except github.Problem as e:
        raise HTTPException(422, str(e)) from e
    return {"name": name, "version": version, "files": files, "result": await scan_project(files, b.tests)}


@app.get("/api/scan/guide")
def scan_guide():
    return {k: lesson(k) | {"title": v[0]} for k, v in RULES.items()}


@app.get("/api/scan/sample/{which}")
async def scan_sample(which: Literal["vulnerable", "fixed"]):
    files = sample(which)
    return {"name": f"Shop app, {which}", "files": files, "result": await scan_project(files)}


@app.get("/api/scan/selftest")
async def scan_selftest():
    async with scanning:
        return await run_in_threadpool(selftest)


@app.get("/api/docs")
def docs():
    return [{"slug": p.stem, "title": p.read_text().split("\n", 1)[0].lstrip("# ")} for p in sorted((ROOT / "docs").glob("*.md"))]


@app.get("/api/docs/{slug}")
def doc(slug: str):
    found = {p.stem: p for p in (ROOT / "docs").glob("*.md")}   # look up, never build a path from input
    if slug not in found:
        raise HTTPException(404, "No such page")
    return {"slug": slug, "text": found[slug].read_text()}


app.mount("/static", StaticFiles(directory=ROOT / "web/dist", check_dir=False), "static")


@app.get("/")
def home():
    return FileResponse(ROOT / "web/dist/scan.html")


@app.get("/everyday")
def everyday():
    return FileResponse(ROOT / "web/dist/everyday.html")


@app.get("/gateway")
def gateway():
    return FileResponse(ROOT / "web/dist/index.html")


def main():
    import uvicorn
    uvicorn.run(app, host=os.environ.get("PORTCULLIS_BIND", "127.0.0.1"), port=int(os.environ.get("PORT", 8787)), log_level="warning",
                server_header=False)


if __name__ == "__main__":
    main()
