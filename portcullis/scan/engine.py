"""Taint analysis over Python syntax trees.

Each function is read once per round and turned into a summary: which parameters reach its return value, and which
reach a dangerous call. Callers use the summary, so a path can cross functions, classes and files. Rounds repeat until
nothing changes. The code under test is parsed, never imported or run.
"""
import ast
import hashlib
import json
import os
import re
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from .catalog import (CLEAN, EMBED, DANGER_FLAGS, DB_OBJ, DANGER_TOOLS, DULL_ATTR, FAKE, GUARD, HTML_FLAG, KIND, LLM_CALL, LLM_CLASS, LLM_METHOD, LLM_OBJ, MUTATE,
                      ORDER, POISON, ROUTE, RULES, SAFE_PARAM, SAFE_TYPES, SECRET, SINKS, TOOL_DECOR, USER_ATTR, USER_CALL, WEB_CALL)

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", "dist", "build", ".tox", ".mypy_cache", ".eggs"}
TEST = re.compile(r"(?:^|/)(?:tests?|testing|__tests__|fixtures|benchmarks?)/|(?:^|/)(?:test_[^/]*|[^/]*_test|conftest)\.py$")
MAX_FILE, MAX_FILES, MAX_STEPS, ROUNDS = 1_000_000, 8000, 14, 8


@dataclass(frozen=True)
class Taint:
    steps: tuple = ()               # ((file, line, what happened), ...)
    clean: frozenset = frozenset()  # rules this value is already safe for
    guard: str = ""                 # a check that we saw but cannot judge
    fixed_host: bool = False        # "https://api.example.com/" + value: the host is not under outside control

    def step(self, file, line, text):
        if len(self.steps) >= MAX_STEPS or (self.steps and self.steps[-1][:2] == (file, line)):
            return self
        return Taint(self.steps + ((file, line, text),), self.clean, self.guard, self.fixed_host)

    def having(self, **kw):
        return Taint(**({"steps": self.steps, "clean": self.clean, "guard": self.guard, "fixed_host": self.fixed_host} | kw))


def merge(*vals):
    """Union. When a value is dirty on two routes, keep the route with fewer safeguards."""
    out = {}
    for v in vals:
        for k, t in v.items():
            o = out.get(k)
            if o is None:
                out[k] = t
            elif (t.clean < o.clean) or (o.guard and not t.guard) or (o.fixed_host and not t.fixed_host):
                out[k] = Taint(t.steps, o.clean & t.clean, o.guard and t.guard, o.fixed_host and t.fixed_host)
            elif o.clean != t.clean:
                out[k] = o.having(clean=o.clean & t.clean)
    return out


@dataclass
class Func:
    name: str
    node: ast.AST
    mod: "Module"
    cls: str | None
    outer: "Func | None" = None
    params: list = field(default_factory=list)
    ret: dict = field(default_factory=dict)
    hits: dict = field(default_factory=dict)     # (param, rule, file, line) -> Taint after entering here
    local: dict = field(default_factory=dict)    # functions defined inside this one
    closure: dict = field(default_factory=dict)

    def key(self):
        return (tuple(sorted((k, t.clean, t.guard, t.fixed_host) for k, t in self.ret.items())), tuple(sorted((k, t.clean, t.guard) for k, t in self.hits.items())))


class Module:
    def __init__(self, path, src, tree, notebook=False):
        self.path, self.lines, self.tree, self.notebook = path, src.split("\n"), tree, notebook
        self.name = path.rsplit(".", 1)[0].replace("/", ".").removesuffix(".__init__")
        self.names, self.funcs, self.classes, self.types, self.env, self.fixed_urls = {}, {}, {}, {}, {}, set()
        pkg = self.name if path.endswith("__init__.py") else self.name.rpartition(".")[0]
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                if n.level:
                    up = pkg.split(".")[:len(pkg.split(".")) - n.level + 1] if pkg else []
                    base = ".".join([*up, *([base] if base else [])])
                for a in n.names:
                    self.names[a.asname or a.name] = f"{base}.{a.name}" if base else a.name


def dotted(n):
    parts = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr); n = n.value
    if isinstance(n, ast.Name):
        return ".".join([n.id, *parts[::-1]])
    return None


def chain(n):
    """Like dotted(), but keeps calls and indexes in the middle: OpenAI().chat.create, rows[0].run."""
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return f"{chain(n.value)}.{n.attr}"
    if isinstance(n, ast.Call):
        return chain(n.func) + "()"
    return chain(n.value) if isinstance(n, (ast.Subscript, ast.Await)) else "?"


FIXED_URL = re.compile(r"https?://[^/%{]+[/?]")


def plain_type(n):
    """Optional[X], "X" and X | None all mean X."""
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value if re.fullmatch(r"[\w.]+", n.value) else None
    if isinstance(n, ast.Subscript) and (dotted(n.value) or "").endswith("Optional"):
        return plain_type(n.slice)
    if isinstance(n, ast.BinOp) and isinstance(n.right, ast.Constant) and n.right.value is None:
        return plain_type(n.left)
    return dotted(n)


COLUMN_TEST = {"like", "ilike", "in_", "not_in", "notin_", "contains", "startswith", "endswith", "between", "is_", "is_not", "and_", "or_", "not_"}


def bound_value(n):
    """Is this a comparison on a column, with no raw SQL text inside?"""
    if any(isinstance(x, ast.Call) and (chain(x.func).split(".")[-1] in ("text", "literal_column", "raw", "RawSQL")) for x in ast.walk(n)):
        return False
    if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.BitOr, ast.BitAnd)):
        return bound_value(n.left) and bound_value(n.right)
    if isinstance(n, ast.UnaryOp):
        return bound_value(n.operand)
    return isinstance(n, ast.Compare) or isinstance(n, ast.Call) and chain(n.func).split(".")[-1] in COLUMN_TEST


def raises(node):
    return any(isinstance(n, ast.Raise) for n in ast.walk(node))


def ends(body):
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))


class Project:
    def __init__(self):
        self.mods, self.funcs, self.by_name, self.attrs, self.attr_types, self.found, self.errors = [], [], {}, {}, {}, {}, []
        self.sources, self.sinks, self.rounds = {}, {}, 0      # everything seen on the way, for the overview
        self.classes = {}

    # ---- loading
    def add(self, path, src):
        notebook = path.endswith(".ipynb")
        try:
            if notebook:
                src = notebook_source(src)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(src)
        except (SyntaxError, ValueError, RecursionError, MemoryError, KeyError, TypeError, AttributeError) as e:
            self.errors.append((path, f"{type(e).__name__}: {e}"[:160])); return
        m = Module(path, src, tree, notebook); self.mods.append(m)

        def collect(body, cls=None, outer=None):
            for n in body:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    a = n.args; f = Func(f"{cls}.{n.name}" if cls else n.name, n, m, cls, outer)
                    f.params = [x.arg for x in [*a.posonlyargs, *a.args]] + [x.arg for x in a.kwonlyargs] + [x.arg for x in (a.vararg, a.kwarg) if x]
                    self.funcs.append(f)
                    if outer:
                        outer.local[n.name] = f
                    else:
                        m.funcs[f.name] = f; self.by_name[f"{m.name}.{f.name}"] = f
                    collect(n.body, None if not cls else cls, f)
                elif isinstance(n, ast.ClassDef):
                    if not outer:
                        m.classes[n.name] = n; self.classes[f"{m.name}.{n.name}"] = (m, n)
                    collect(n.body, n.name, None)
                else:
                    for part in ("body", "orelse", "finalbody"):
                        collect(getattr(n, part, []) or [], cls, outer)
                    for h in getattr(n, "handlers", []) or []:
                        collect(h.body, cls, outer)
        collect(tree.body)
        top = Func("<module>", tree, m, None); self.funcs.insert(0, top)

    def lookup(self, table, full, depth=0):
        """Exact name, or the same name under a source folder such as src/."""
        if full in table:
            return table[full]
        if "." not in full:
            return None
        hits = self.suffix.get((id(table), full.rsplit(".", 1)[-1]), ())
        hits = [k for k in hits if k.endswith("." + full)]
        if len(hits) == 1:
            return table[hits[0]]
        # Not defined there, so perhaps imported there: "from pkg import Thing" where pkg/__init__.py re-exports it.
        head, rest = full, ""
        while depth < 5 and "." in head:
            head, _, last = head.rpartition("."); m = self.module(head)
            if m:
                real = m.names.get(last)
                return self.lookup(table, real + rest, depth + 1) if real and real + rest != full else None
            rest = f".{last}{rest}"
        return None

    def neighbours(self):
        """"import store" in a plain folder means the store.py next to it, even when another folder has one too."""
        known = {".".join(p[:i]) for m in self.mods for p in [m.name.split(".")] for i in range(1, len(p) + 1)}
        packages = {m.path.rpartition("/")[0] for m in self.mods if m.path.endswith("__init__.py")}
        for m in self.mods:
            folder = m.path.rpartition("/")[0]
            while folder:
                if folder not in packages:                  # inside a package, "import openai" means the library
                    base = folder.replace("/", ".")
                    for k, full in m.names.items():
                        if (near := f"{base}.{full.split('.')[0]}") in known and near != m.name and full.split(".")[0] not in known:
                            m.names[k] = f"{base}.{full}"
                folder = folder.rpartition("/")[0]

    def module(self, name):
        if name in self.by_mod:
            return self.by_mod[name]
        hits = [k for k in self.mod_suffix.get(name.rsplit(".", 1)[-1], ()) if k.endswith("." + name)]
        return self.by_mod[hits[0]] if len(hits) == 1 else None

    def method(self, cls_full, name, seen=()):
        c = self.lookup(self.classes, cls_full)
        if not c or cls_full in seen:
            return None
        m, node = c
        if f := m.funcs.get(f"{node.name}.{name}"):
            return f
        for b in node.bases:
            d = dotted(b)
            if d and (f := self.method(self.resolve(m, d), name, (*seen, cls_full))):
                return f
        return None

    def overrides(self, f):
        """Other versions of a method in subclasses. A call through the base class may land in any of them."""
        if not f.cls or f.node.name.startswith("__"):
            return []
        return [g for c in self.children.get(f"{f.mod.name}.{f.cls}", ()) if (g := self.by_name.get(f"{c}.{f.node.name}"))][:25]

    def family(self):
        parents = {}
        for full, (m, node) in self.classes.items():
            for b in node.bases:
                if (d := dotted(b)) and (c := self.lookup(self.classes, self.resolve(m, d))):
                    parents.setdefault(full, []).append(f"{c[0].name}.{c[1].name}")
        self.children = {}
        for full in self.classes:
            todo, seen = list(parents.get(full, [])), set()
            while todo:
                x = todo.pop()
                if x not in seen:
                    seen.add(x); self.children.setdefault(x, []).append(full); todo += parents.get(x, [])

    def resolve(self, m, name):
        head, _, rest = name.partition(".")
        if head in m.names:
            full = m.names[head]
        elif head in m.classes or head in m.funcs:
            full = f"{m.name}.{head}"
        else:
            full = head
        return f"{full}.{rest}" if rest else full

    # ---- analysis
    def run(self):
        self.suffix, self.by_mod, self.mod_suffix = {}, {m.name: m for m in self.mods}, {}
        for m in self.mods:
            self.mod_suffix.setdefault(m.name.rsplit(".", 1)[-1], []).append(m.name)
        for table in (self.by_name, self.classes):
            for k in table:
                self.suffix.setdefault((id(table), k.rsplit(".", 1)[-1]), []).append(k)
        self.neighbours()
        self.family()
        for m, node in self.classes.values():               # class Chain(BaseModel): database: SQLDatabase
            for n in node.body:
                if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and (d := plain_type(n.annotation)):
                    if d.rsplit(".", 1)[-1][:1].isupper():
                        self.attr_types.setdefault((m.path, node.name, n.target.id), self.resolve(m, d))
        for _ in range(ROUNDS):
            before = self.size(); changed = False; self.rounds += 1
            for f in self.funcs:
                k = f.key()
                try:
                    Walker(self, f).go()
                except RecursionError:
                    self.errors.append((f.mod.path, f"{f.name}: nested too deeply"))
                changed |= f.key() != k
            if not changed and before == self.size():
                break
        for m in self.mods:
            patterns(self, m)

    def size(self):
        return (sum(len(v) for v in self.attrs.values()), len(self.attr_types), sum(len(m.types) + sum(map(len, m.env.values())) for m in self.mods))

    def report(self, rule, file, line, steps, kind=None, guard="", note="", func=""):
        sev = RULES[rule][1]
        if kind == "web" and rule in ("PC104", "PC105"):
            sev = "low"                                    # following a link from an API that the author chose
        if guard:
            sev = ORDER[max(0, ORDER.index(sev) - 2)]; note = f"{guard} is used first. Check that it really covers this case."
        k = (rule, file, line); old = self.found.get(k)
        rank = {"llm": 3, "tool": 3, "user": 2, "web": 1}.get(kind, 0)
        if not old or (ORDER.index(sev), rank, -len(steps)) > (ORDER.index(old["severity"]), old["_rank"], -len(old["path"])):
            self.found[k] = dict(rule=rule, severity=sev, file=file, line=line, source=KIND.get(kind), path=[dict(file=a, line=b, text=c) for a, b, c in steps], note=note, function=func, _rank=rank)


class Walker:
    """Reads one function, statement by statement, tracking which names hold untrusted data."""

    def __init__(self, project, f):
        self.p, self.f, self.m, self.file = project, f, f.mod, f.mod.path
        self.env, self.types, self.fixed_urls = {**self.m.env, **f.closure}, dict(self.m.types), set(self.m.fixed_urls) | self.class_urls()
        for name, node in zip(f.params, self.arg_nodes()):
            note = ast.unparse(node.annotation) if node is not None and node.annotation else ""
            self.types.pop(name, None); self.env.pop(name, None); self.fixed_urls.discard(name)
            if SAFE_TYPES.match(note):
                continue
            self.env[name] = {f"param:{name}": Taint()}
            kind = self.entry_kind()
            if kind and not SAFE_PARAM.match(name) and not self.has_depends(node):
                what = "chosen by the model" if kind == "tool" else "comes from the web request"
                self.p.sources[(kind, self.file, f.node.lineno, name)] = f"'{name}' {what}"
                self.env[name] = self.env[name] | {kind: Taint(((self.file, f.node.lineno, f"'{name}' {what}"),))}
            d = note.strip("'\"").removesuffix(" | None")
            if d and re.fullmatch(r"[\w.]+", d):
                self.types[name] = self.p.resolve(self.m, d)

    def class_urls(self):
        c = self.m.classes.get(self.f.cls)
        return {f"self.{t.id}" for n in (c.body if c else []) if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(n.value, ast.Constant) and FIXED_URL.match(str(n.value.value))
                for t in (n.targets if isinstance(n, ast.Assign) else [n.target]) if isinstance(t, ast.Name)}

    def arg_nodes(self):
        if isinstance(self.f.node, ast.Module):
            return []
        a = self.f.node.args
        return [*a.posonlyargs, *a.args, *a.kwonlyargs, *[x for x in (a.vararg, a.kwarg) if x]]

    def has_depends(self, node):
        a = self.f.node.args; pos = [*a.posonlyargs, *a.args]; d = dict(zip([x.arg for x in pos[::-1]], a.defaults[::-1])) | {x.arg: v for x, v in zip(a.kwonlyargs, a.kw_defaults) if v}
        v = d.get(node.arg); return isinstance(v, ast.Call) and (dotted(v.func) or "").split(".")[-1] in ("Depends", "Security")

    def entry_kind(self):
        n = self.f.node
        for d in getattr(n, "decorator_list", []):
            name = dotted(d.func if isinstance(d, ast.Call) else d) or ""
            full = self.p.resolve(self.m, name)
            if TOOL_DECOR.search(full) and not full.startswith("pytest"):
                return "tool"
            if isinstance(d, ast.Call) and ROUTE.search(name) and d.args and (isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str)):
                return "user"
        if self.f.cls and n.name in ("_run", "_arun", "forward") and self.f.cls in self.m.classes:
            if any("Tool" in (dotted(b) or "") for b in self.m.classes[self.f.cls].bases):
                return "tool"
        return None

    def go(self):
        self.block(self.f.node.body)
        if isinstance(self.f.node, ast.Module):             # what functions in this file can see
            self.m.env = {k: v for k, v in self.env.items() if v and "." not in k}
            self.m.types = dict(self.types); self.m.fixed_urls = set(self.fixed_urls)

    # ---- statements
    def block(self, body):
        for s in body:
            self.stmt(s)

    def branch(self, *bodies):
        start, outs = (dict(self.env), dict(self.types)), []
        for body, prep in bodies:
            self.env, self.types = dict(start[0]), dict(start[1])
            prep and prep()
            self.block(body)
            if not ends(body):
                outs.append((self.env, self.types))
        if not outs:
            self.env, self.types = dict(start[0]), dict(start[1]); return
        keys = set().union(*(o[0] for o in outs))
        one = outs[0][0]                                    # most names are untouched by a branch: don't merge those
        self.env = {k: one[k] if k in one and all(o[0].get(k) is one[k] for o in outs) else merge(*(o[0].get(k, {}) for o in outs)) for k in keys}
        self.types = {k: v for o in outs for k, v in o[1].items()}

    def stmt(self, s):
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if g := self.f.local.get(s.name):
                g.closure = {k: v for k, v in self.env.items() if k not in g.params}
            return
        if isinstance(s, ast.ClassDef):
            return
        if isinstance(s, ast.Return):
            if s.value:
                v = self.ev(s.value); self.f.ret = merge(self.f.ret, v)
        elif isinstance(s, ast.Assign):
            v = self.ev(s.value)
            for t in s.targets:
                self.bind(t, v, s.value)
        elif isinstance(s, ast.AnnAssign):
            if s.value:
                self.bind(s.target, self.ev(s.value), s.value)
        elif isinstance(s, ast.AugAssign):
            new = self.ev(s.value)
            if dotted(s.target) in self.fixed_urls:         # url = "https://host/"; url += x
                new = {k: t.having(fixed_host=True) for k, t in new.items()}; keep = {dotted(s.target)}
            else:
                keep = set()
            self.bind(s.target, merge(self.ev(s.target), new), None); self.fixed_urls |= keep
        elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
            self.ev(s.value); self.validated(s.value)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            v = self.ev(s.iter)
            for _ in range(2):
                self.branch((s.body, lambda: self.bind(s.target, v, None)), ([], None))
            self.block(s.orelse)
        elif isinstance(s, ast.While):
            self.ev(s.test)
            for _ in range(2):
                self.branch((s.body, None), ([], None))
            self.block(s.orelse)
        elif isinstance(s, ast.If):
            self.ev(s.test); yes, no = self.guards(s.test)
            self.branch((s.body, yes), (s.orelse, no))
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for i in s.items:
                v = self.ev(i.context_expr)
                if i.optional_vars:
                    self.bind(i.optional_vars, v, i.context_expr)
            self.block(s.body)
        elif isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            self.block(s.body); end = ends(s.body)
            if s.handlers:
                keep = (dict(self.env), dict(self.types))
                self.branch(*[(h.body, None) for h in s.handlers], ([], None)); _ = keep, end
            self.block(s.orelse); self.block(s.finalbody)
        elif isinstance(s, ast.Match):
            v = self.ev(s.subject)
            def prep(c):
                def go():
                    for n in ast.walk(c.pattern):
                        if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                            self.env[n.name] = v
                    if isinstance(c.pattern, (ast.MatchValue, ast.MatchOr)) and (d := dotted(s.subject)):
                        self.env[d] = {}
                return go
            self.branch(*[(c.body, prep(c)) for c in s.cases], ([], None))
        elif isinstance(s, ast.Expr):
            self.ev(s.value)
        elif isinstance(s, ast.Assert):
            self.ev(s.test); yes, _ = self.guards(s.test); yes and yes()
        elif isinstance(s, (ast.Raise, ast.Delete)):
            for c in ast.iter_child_nodes(s):
                isinstance(c, ast.expr) and self.ev(c)

    def validated(self, call):
        """validate_url(url) on a line of its own: the check stops bad input by raising, so note it on the name."""
        name = dotted(call.func) or ""; last = name.split(".")[-1]
        if not GUARD.search(last):
            return
        g, _ = self.find(name, self.expand(name))
        if g and not raises(g.node):
            return
        for a in [*call.args, *[k.value for k in call.keywords]]:
            if (d := dotted(a)) and d in self.env:
                self.env[d] = {k: t.having(guard=t.guard or f"{last}()") for k, t in self.env[d].items()}

    def guards(self, test):
        """Which names does this test make safer, when true and when false?"""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            a, b = self.guards(test.operand); return b, a
        if isinstance(test, ast.BoolOp):
            parts = [self.guards(v) for v in test.values]; i = 0 if isinstance(test.op, ast.And) else 1
            run = [p[i] for p in parts if p[i]]
            both = (lambda: [r() for r in run]) if run else None
            return (both, None) if i == 0 else (None, both)
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and (names := self.checked(test.left)):
            op, right = test.ops[0], test.comparators[0]
            # "x in ALLOWED" is an allow-list. '"DROP" in x' is a deny-list and proves nothing, so it is not handled here.
            if isinstance(op, (ast.In, ast.NotIn)) and not (isinstance(right, ast.Constant) and isinstance(right.value, str)) and not self.ev(right):
                safe = lambda: [self.env.__setitem__(n, {}) for n in names]
                return (safe, None) if isinstance(op, ast.In) else (None, safe)
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(right, ast.Constant) and dotted(test.left):
                safe = lambda: self.env.__setitem__(dotted(test.left), {})
                return (safe, None) if isinstance(op, ast.Eq) else (None, safe)
        if isinstance(test, ast.Call):
            name = dotted(test.func) or (test.func.attr if isinstance(test.func, ast.Attribute) else ""); last = name.split(".")[-1]
            names = [d for a in [*test.args, *[k.value for k in test.keywords]] if (d := dotted(a))] + ([".".join(name.split(".")[:-1])] if "." in name else [])
            full = re.search(r"fullmatch$", last)
            if last == "is_relative_to":
                mark = lambda: [self.env.__setitem__(n, {k: t.having(clean=t.clean | {"PC105"}) for k, t in self.env[n].items()}) for n in names if n in self.env]
                return mark, None
            if GUARD.search(last) or full:
                mark = lambda: [self.env.__setitem__(n, {k: t.having(guard=t.guard or f"{last}()") for k, t in self.env[n].items()}) for n in names if n in self.env]
                return mark, None
        return None, None

    def checked(self, n):
        """Names that an allow-list test covers: x, x.host, x.split()[0] for the part itself only."""
        d = dotted(n)
        if d:
            head = d.split(".")[0]
            return [d] + ([head] if d.endswith((".hostname", ".netloc", ".suffix")) else [])
        return []

    def bind(self, t, v, src):
        if isinstance(t, (ast.Tuple, ast.List)):
            each = src.elts if isinstance(src, (ast.Tuple, ast.List)) and len(src.elts) == len(t.elts) else None
            for i, e in enumerate(t.elts):
                self.bind(e.value if isinstance(e, ast.Starred) else e, self.ev(each[i]) if each else v, each[i] if each else None)
            return
        name = dotted(t)
        if name:
            line = getattr(t, "lineno", 0)
            v = {k: x.step(self.file, line, f"stored in '{name}'") if x.steps or k.startswith("param:") else x for k, x in v.items()}
            self.env[name] = v
            (self.fixed_urls.add if isinstance(src, ast.Constant) and FIXED_URL.match(str(src.value)) else self.fixed_urls.discard)(name)
            for k in [k for k in self.env if k.startswith(name + ".")]:
                del self.env[k]
            typ = self.type_of(src)
            if typ:
                self.types[name] = typ
            else:
                self.types.pop(name, None)
            if name.startswith("self.") and self.f.cls and name.count(".") == 1:
                key = (self.file, self.f.cls, name[5:]); solid = {k: x for k, x in v.items() if not k.startswith("param:")}
                self.p.attrs[key] = merge(self.p.attrs.get(key, {}), solid)
                if typ:
                    self.p.attr_types[key] = typ
        elif isinstance(t, ast.Subscript):
            self.ev(t.slice); base = dotted(t.value)
            if base and v:
                self.env[base] = merge(self.env.get(base, self.ev(t.value)), v)

    def type_of(self, n):
        if isinstance(n, ast.Await):
            n = n.value
        if isinstance(n, ast.Call) and (d := dotted(n.func)):
            full = self.expand(d); last = full.split(".")[-1]
            if last[:1].isupper() or full in ("requests.session", "sqlite3.connect"):
                return full
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div):
            return self.type_of(n.left)
        if isinstance(n, (ast.Name, ast.Attribute)) and (d := dotted(n)):
            t = self.types.get(d) or (self.p.attr_types.get((self.file, self.f.cls, d[5:])) if d.startswith("self.") else None)
            if not t and d not in self.env and not d.startswith("self.") and (g := self.p.lookup(self.p.by_name, self.p.resolve(self.m, d))):
                return f"{g.mod.name}.{g.name}"             # a function kept in a variable, to be called later
            return t
        if isinstance(n, ast.BoolOp):
            return next((t for v in n.values if (t := self.type_of(v))), None)
        return None

    def expand(self, name):
        """Replace a variable by its class, and an alias by its full import name."""
        parts = name.split(".")
        for i in range(len(parts) - 1, 0, -1):
            head = ".".join(parts[:i])
            t = self.types.get(head) or (self.p.attr_types.get((self.file, self.f.cls, parts[1])) if i == 2 and parts[0] == "self" else None)
            if t:
                return ".".join([t, *parts[i:]])
        return name if parts[0] in self.env and parts[0] not in self.m.names else self.p.resolve(self.m, name)

    # ---- expressions: return {kind: Taint}
    def ev(self, n):
        if n is None or isinstance(n, ast.Constant):
            return {}
        if isinstance(n, ast.Name):
            return self.env.get(n.id, {})
        if isinstance(n, ast.Attribute):
            return self.attribute(n)
        if isinstance(n, ast.Call):
            return self.call(n)
        if isinstance(n, ast.JoinedStr):
            v = merge(*(self.ev(x.value) for x in n.values if isinstance(x, ast.FormattedValue)))
            return self.host_fixed(n, v)
        if isinstance(n, ast.BinOp):
            v = merge(self.ev(n.left), self.ev(n.right))
            return self.host_fixed(n, v) if isinstance(n.op, (ast.Add, ast.Mod)) else v
        if isinstance(n, ast.Dict):
            vals = [self.ev(v) for v in n.values]
            role = next((v.value for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and k.value == "role" and isinstance(v, ast.Constant)), None)
            if role in ("system", "developer"):
                for k, v, x in zip(n.keys, n.values, vals):
                    if isinstance(k, ast.Constant) and k.value == "content":
                        self.sink("PC110", {a: b for a, b in x.items() if a not in ("llm",)}, v, "placed in the system prompt")
            return merge(*vals)
        if isinstance(n, ast.Subscript):
            idx = self.ev(n.slice)
            if isinstance(n.value, ast.Call) and dotted(n.value.func) in ("globals", "locals", "vars") and idx:
                self.sink("PC108", idx, n, "used to look up a function by name")
            return self.ev(n.value)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            keep = dict(self.env)
            for g in n.generators:
                self.bind(g.target, self.ev(g.iter), None)
                for c in g.ifs:
                    self.ev(c); yes, _ = self.guards(c); yes and yes()
            v = merge(self.ev(n.key), self.ev(n.value)) if isinstance(n, ast.DictComp) else self.ev(n.elt)
            self.env = keep; return v
        if isinstance(n, ast.IfExp):
            self.ev(n.test); yes, no = self.guards(n.test); keep = dict(self.env)
            yes and yes(); a = self.ev(n.body); self.env = dict(keep); no and no(); b = self.ev(n.orelse); self.env = keep
            return merge(a, b)
        if isinstance(n, ast.NamedExpr):
            v = self.ev(n.value); self.bind(n.target, v, n.value); return v
        if isinstance(n, ast.Compare):
            for c in [n.left, *n.comparators]:
                self.ev(c)
            return {}
        if isinstance(n, ast.Lambda):
            return {}
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            v = self.ev(n.value) if n.value else {}; self.f.ret = merge(self.f.ret, v); return {}
        return merge(*(self.ev(c) for c in ast.iter_child_nodes(n) if isinstance(c, ast.expr)))

    def host_fixed(self, n, v):
        """Is the start of this text a constant that already ends the host name?"""
        first, after = n, None
        while isinstance(first, ast.BinOp):
            first, after = first.left, first.right
        # BASE_URL + "/path/" + x, where BASE_URL itself is clean
        if isinstance(after, ast.JoinedStr) and after.values:
            after = after.values[0]
        if dotted(first) and not self.ev(first) and (dotted(first) in self.fixed_urls or isinstance(after, ast.Constant) and str(after.value).startswith(("/", "?"))):
            return {k: t.having(fixed_host=True) for k, t in v.items()}
        if isinstance(first, ast.JoinedStr) and first.values:
            first = first.values[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str) and FIXED_URL.match(first.value):
            return {k: t.having(fixed_host=True) for k, t in v.items()}
        if isinstance(first, ast.FormattedValue) and dotted(first.value) in self.fixed_urls and not self.ev(first.value):
            return {k: t.having(fixed_host=True) for k, t in v.items()}
        # f"{BASE_URL}/path/{x}": the changing part comes after the start, and the start itself is clean
        if isinstance(first, ast.FormattedValue) and not self.ev(first.value) and isinstance(n, ast.JoinedStr) and len(n.values) > 1 and isinstance(n.values[1], ast.Constant) and str(n.values[1].value).startswith(("/", "?")):
            return {k: t.having(fixed_host=True) for k, t in v.items()}
        return v

    def attribute(self, n):
        d = dotted(n)
        if n.attr in DULL_ATTR:
            self.ev(n.value); return {}
        if d:
            if d in self.env:
                return self.env[d]
            full = self.p.resolve(self.m, d)
            if USER_ATTR.match(full):
                self.p.sources[("user", self.file, n.lineno, d)] = f"{d} comes from the web request"
                return {"user": Taint(((self.file, n.lineno, f"{d} comes from the web request"),))}
            if d.startswith("self.") and self.f.cls and d.count(".") == 1:
                return self.p.attrs.get((self.file, self.f.cls, n.attr), {})
            if d.split(".")[0] in ("self", "cls"):
                return self.ev(n.value)
        return self.ev(n.value)

    def find(self, name, full):
        """The project function behind a call, if there is one."""
        head, _, rest = name.partition(".")
        f = self.f
        while f:
            if name in f.local:
                return f.local[name], False
            f = f.outer
        kept = self.types.get(name) or (self.p.attr_types.get((self.file, self.f.cls, rest)) if head == "self" else None)
        if kept and (g := self.p.by_name.get(kept)):
            return g, bool(g.cls)
        if head in ("self", "cls") and self.f.cls and rest and "." not in rest:
            g = self.p.method(f"{self.m.name}.{self.f.cls}", rest); return g, True
        if head == "super()" or (head in self.env and full == name and "." in name):
            return None, False
        if g := self.p.lookup(self.p.by_name, full):
            return g, bool(g.cls)
        if "." in full:
            cls, _, meth = full.rpartition(".")
            if g := self.p.method(cls, meth):
                return g, True
        if g := self.p.method(full, "__init__"):
            return g, True
        return None, False

    def call(self, n):
        name = dotted(n.func); inner = None
        if name is None:
            inner = self.ev(n.func.value) if isinstance(n.func, ast.Attribute) else self.ev(n.func)
            typ = self.type_of(n.func.value) if isinstance(n.func, ast.Attribute) else None
            name = chain(n.func)
            full = f"{typ}.{n.func.attr}" if typ else self.expand(name) if not name.startswith("?") else name
            if isinstance(n.func, ast.Call) and dotted(n.func.func) == "getattr" and len(n.func.args) > 1:
                self.sink("PC108", self.ev(n.func.args[1]), n, "used to look up a method by name, which is then called")
        else:
            full = self.expand(name)
        args = [self.ev(a.value if isinstance(a, ast.Starred) else a) for a in n.args]
        kw = {k.arg: self.ev(k.value) for k in n.keywords}
        line, short = n.lineno, name if len(name) < 60 else name[-57:]
        recv = inner if inner is not None else (self.attribute(n.func) if isinstance(n.func, ast.Attribute) and "." in name and not self.env.get(name) else {}) if isinstance(n.func, ast.Attribute) else {}
        const = {k.arg: k.value.value for k in n.keywords if isinstance(k.value, ast.Constant)}

        if "system" in kw and (LLM_CALL.search(full) or LLM_CALL.search(name)):
            self.sink("PC110", {a: b for a, b in kw["system"].items() if a != "llm"}, n, "placed in the system prompt")
        # known calls first
        target, bound = self.find(name, full)
        for rule, pat, pos, names in SINKS:
            if target or not pat.search(full):
                continue
            if rule == "PC107" and full.startswith("yaml.load") and any("Safe" in ast.unparse(k.value) for k in n.keywords if k.arg == "Loader") or full.startswith("yaml.load") and len(n.args) > 1 and "Safe" in ast.unparse(n.args[1]):
                continue
            if full == "torch.load" and const.get("weights_only") is True:
                continue
            if rule == "PC103" and name.rpartition(".")[2].startswith("execute") and not (DB_OBJ.search(name.rpartition(".")[0]) or DB_OBJ.search(full.rpartition(".")[0])):
                continue
            hit = [args[i] for i in pos if i < len(args)] + [kw[k] for k in names if k in kw]
            if full.startswith("pathlib.Path."):
                hit = [recv]
            node = n.args[pos[0]] if len(n.args) > pos[0] else None
            v = merge(*hit)
            if rule == "PC102" and isinstance(node, (ast.List, ast.Tuple)) and const.get("shell") is not True:
                prog = self.ev(node.elts[0]) if node.elts else {}
                shell_c = len(node.elts) > 2 and all(isinstance(e, ast.Constant) for e in node.elts[:2]) and str(node.elts[1].value) in ("-c", "/c", "-lc") and re.search(r"(?:^|[/\\])(?:\w*sh|cmd|powershell|python|node|perl|ruby)[\d.]*(?:\.exe)?$", str(node.elts[0].value))
                interp = shell_c and re.search(r"python|node|perl|ruby", str(node.elts[0].value))
                v = merge(*(self.ev(e) for e in node.elts[2:])) if shell_c else prog
                if interp:
                    self.sink("PC101", v, n, f"run by {node.elts[0].value} -c"); continue
            if rule == "PC103" and isinstance(node, ast.Call) and re.match(r"(?:\w+\.)?(?:select|insert|update|delete)(?:\(\)|$)", chain(node.func)):
                continue
            self.sink(rule, v, n, f"passed to {short}()")
        if HTML_FLAG.search(full) and const.get("unsafe_allow_html") is True and args:
            self.sink("PC106", args[0], n, "shown with HTML switched on")
        if full == "getattr" or full == "builtins.getattr":
            return merge(*args[:1])

        # where untrusted data begins
        owner = name.rpartition(".")[0]; last = name.rpartition(".")[2]
        typ = self.types.get(owner) or full.rpartition(".")[0]
        if LLM_CALL.search(full) or LLM_CALL.search(name) or (not target and last in LLM_METHOD and owner and (LLM_OBJ.search(owner) or LLM_CLASS.search(typ))) or (not target and (LLM_OBJ.search(name) and not name[:1].isupper() and (name in self.env or name.startswith("self.") or LLM_CLASS.search(self.types.get(name, ""))))):
            self.p.sources[("llm", self.file, line, name)] = f"{short}() returns model output"
            return {"llm": Taint(((self.file, line, f"{short}() returns model output"),))}
        if USER_CALL.search(full) or USER_ATTR.match(full):
            self.p.sources[("user", self.file, line, name)] = f"{short}() returns what a visitor sent"
            return {"user": Taint(((self.file, line, f"{short}() returns what a visitor sent"),))}
        if WEB_CALL.search(full):
            self.p.sources[("web", self.file, line, name)] = f"{short}() returns outside content"
            return {"web": Taint(((self.file, line, f"{short}() returns outside content"),))}

        everything = merge(recv, *args, *kw.values())
        for pat, rules in CLEAN:
            if pat.search(full):
                return {} if rules == "*" else {k: t.having(clean=t.clean | rules) for k, t in everything.items()}
        if last in ("execute", "executemany") and not target:
            everything = {}                                # rows from a database are not the text of the query

        # a function in this project: use its summary
        if target:
            everything, out = {}, {}
        if target and EMBED.search(target.node.name):
            return {}                                      # an embedding is a list of numbers
        for target in [target, *self.p.overrides(target)] if target else []:
            check = f"{target.name}()" if GUARD.search(target.node.name) and raises(target.node) else ""
            params = target.params[1:] if bound and target.params[:1] in (["self"], ["cls"]) else target.params
            if target.cls is None or not bound:
                params = target.params
            got = dict(zip(params, args)); got.update({k: v for k, v in kw.items() if k})
            for (param, rule, file, sl), t in list(target.hits.items()):
                for kind, a in got.get(param, {}).items():
                    joined = a.step(self.file, line, f"passed to {target.name}() as '{param}'")
                    self.land(rule, kind, Taint((joined.steps + t.steps)[:MAX_STEPS + 6], a.clean | t.clean, a.guard or t.guard, a.fixed_host or t.fixed_host), file, sl, target.name)
            for kind, t in target.ret.items():
                if kind.startswith("param:"):
                    for k2, a in got.get(kind[6:], {}).items():
                        joined = a.step(self.file, line, f"goes through {target.name}()")
                        out = merge(out, {k2: joined.having(clean=a.clean | t.clean, guard=a.guard or t.guard or check, fixed_host=a.fixed_host or t.fixed_host)})
                else:
                    out = merge(out, {kind: t.step(self.file, line, f"returned by {target.name}()")})
            if target.node.name == "__init__":
                out = {}
        if target:
            return out

        if last in MUTATE and owner and (args or kw):
            v = merge(*args, *kw.values())
            if v:
                self.env[owner] = merge(self.env.get(owner, {}), v)
                if owner.startswith("self.") and self.f.cls and owner.count(".") == 1:
                    key = (self.file, self.f.cls, owner[5:])
                    self.p.attrs[key] = merge(self.p.attrs.get(key, {}), {k: x for k, x in v.items() if not k.startswith("param:")})
            return {}
        # A query builder sends compared values separately: .where(User.name == x), .where(User.name.like(x)), .limit(x)
        if last in ("where", "filter", "filter_by", "having", "limit", "offset") and isinstance(n.func, ast.Attribute):
            bound = [v if not (last in ("limit", "offset") or bound_value(a)) else {k: t.having(clean=t.clean | {"PC103"}) for k, t in v.items()} for a, v in zip(n.args, args)]
            safe = [{k: t.having(clean=t.clean | {"PC103"}) for k, t in v.items()} if last == "filter_by" else v for v in kw.values()]
            return merge(recv, *bound, *safe)
        # Unknown library call: assume that its answer still carries its input. A check by name lowers the certainty.
        if GUARD.search(last):
            return {k: t.having(guard=t.guard or f"{last}()") for k, t in everything.items()}
        return everything

    # ---- results
    def sink(self, rule, v, node, text):
        self.p.sinks[(rule, self.file, node.lineno)] = text
        for kind, t in v.items():
            self.land(rule, kind, t.having(steps=t.steps + ((self.file, node.lineno, text),)), self.file, node.lineno, self.f.name)

    def land(self, rule, kind, t, file, line, func):
        if rule in t.clean or (rule == "PC104" and t.fixed_host) or (rule == "PC110" and kind == "llm"):
            return
        if kind.startswith("param:"):
            k = (kind[6:], rule, file, line)
            if len(self.f.hits) < 200:
                old = self.f.hits.get(k)
                if old is None or (old.guard and not t.guard):
                    self.f.hits[k] = t
            return
        self.p.report(rule, file, line, t.steps, kind, t.guard, func=func)


# ---------- checks that need no data flow
def patterns(p, m):
    say = lambda rule, n, text, note="": p.report(rule, m.path, n.lineno, [(m.path, n.lineno, text)], note=note)
    for n in ast.walk(m.tree):
        if isinstance(n, ast.Call):
            full = p.resolve(m, dotted(n.func) or "")
            for k in n.keywords:
                v = k.value.value if isinstance(k.value, ast.Constant) else None
                if k.arg in DANGER_FLAGS and v is True:
                    say("PC201", k.value, f"{k.arg}=True")
                if k.arg == "trust_remote_code" and v is True:
                    say("PC202", k.value, "trust_remote_code=True")
                if k.arg == "weights_only" and v is False:
                    say("PC202", k.value, "weights_only=False")
                if k.arg == "verify" and v is False and re.match(r"(?:requests|httpx|aiohttp)\b|.*(?:[Ss]ession|[Cc]lient)", full):
                    say("PC204", k.value, "verify=False")
            if DANGER_TOOLS.search(full):
                say("PC205", n, f"{full.split('.')[-1]}() is created here")
            if full.split(".")[-1] == "load_tools" and n.args and isinstance(n.args[0], (ast.List, ast.Tuple)):
                bad = [e.value for e in n.args[0].elts if isinstance(e, ast.Constant) and e.value in ("terminal", "python_repl", "requests_all")]
                bad and say("PC205", n, f"load_tools({bad})")
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 4000:
            s = SECRET.search(n.value)
            if s and not FAKE.search(s.group()) and len(set(s.group())) > 12:
                say("PC203", n, f"key starting with {s.group()[:6]}…")
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            tool = any(TOOL_DECOR.search(p.resolve(m, dotted(d.func if isinstance(d, ast.Call) else d) or "")) for d in n.decorator_list)
            doc = ast.get_docstring(n) or ""
            if tool and (h := POISON.search(doc)):
                say("PC305", n, f"tool '{n.name}' says: {' '.join(h.group().split())[:90]}")


def mcp_config(p, path, src):
    try:
        cfg = json.loads(src)
    except (ValueError, RecursionError):
        return
    servers = cfg.get("mcpServers") or cfg.get("servers") if isinstance(cfg, dict) else None
    if not isinstance(servers, dict):
        return
    lines = src.split("\n")

    def at(*needles):
        return next((i for x in needles for i, l in enumerate(lines, 1) if str(x) in l), 1)
    for name, s in servers.items():
        if not isinstance(s, dict) or not ("command" in s or "url" in s):
            continue
        listed, env, headers = (s.get(k) if isinstance(s.get(k), t) else t() for k, t in (("args", list), ("env", dict), ("headers", dict)))
        args = [str(a) for a in listed if isinstance(a, (str, int))]; cmd = os.path.basename(str(s.get("command", "")))
        say = lambda rule, line, text: p.report(rule, path, line, [(path, line, text)], func=str(name))
        if cmd in ("npx", "uvx", "bunx", "pipx", "pnpm"):
            pkg = next((a for a in args if not a.startswith("-") and a not in ("run", "dlx", "exec")), "")
            if pkg and not pkg.startswith((".", "/")) and not re.search(r"(?<=.)@\d|==\d|@[0-9a-f]{40}", pkg):
                say("PC301", at(pkg), f"{cmd} installs the newest {pkg}")
        for k, v in [*env.items(), *headers.items(), *(("args", a) for a in args)]:
            if isinstance(v, str) and (x := SECRET.search(v)) and not FAKE.search(x.group()):
                say("PC302", at(v), f"{k} holds a key starting with {x.group()[:6]}…")
        if any("filesystem" in a for a in args) and (w := [a for a in args if a in ("/", "~", "/home", "/Users", "C:\\", "C:/", "/root", "/etc", "$HOME", "${HOME}")]):
            say("PC303", at(f'"{w[0]}"'), f"the filesystem server can use {w[0]}")
        url = str(s.get("url", ""))
        if url.startswith("http://") and not re.match(r"http://(?:localhost|127\.|\[::1\])", url):
            say("PC304", at(url), url[:120])


def notebook_source(src):
    """Join the code cells. Shell and magic lines become comments, so that the rest still parses."""
    out = []
    for i, c in enumerate(json.loads(src)["cells"], 1):
        if c.get("cell_type") != "code":
            continue
        body = c["source"] if isinstance(c["source"], str) else "".join(c["source"])
        block = [f"# --- cell {i}"] + [("pass  # " + l if re.match(r"\s*[%!]", l) else l) for l in body.split("\n")]
        if body.lstrip().startswith("%%"):
            continue
        try:
            ast.parse("\n".join(block)); out += block
        except SyntaxError:
            try:
                ast.parse("async def _():\n" + "\n".join("  " + l for l in block)); out += block
            except SyntaxError:
                pass
    return "\n".join(out)


def finish(p, texts):
    out, ignored, first, keep, twins = [], 0, {}, [], {}
    for f in sorted(p.found.values(), key=lambda f: (f["file"], f["line"])):
        if f["rule"] == "PC110":                           # one source that reaches many prompts is one thing to fix
            root = (f["path"][0]["file"], f["path"][0]["line"])
            if root in first:
                first[root]["more"] = first[root].get("more", 0) + 1; continue
            first[root] = f
        keep.append(f)
    for f in keep:
        lines = texts.get(f["file"], [])
        here = lines[f["line"] - 1] if 0 < f["line"] <= len(lines) else ""
        above = lines[f["line"] - 2] if f["line"] > 1 and f["line"] - 2 < len(lines) else ""
        m = re.search(r"#\s*portcullis:\s*ignore(?:\[([\w, ]+)\])?", here) or re.search(r"^\s*#\s*portcullis:\s*ignore(?:\[([\w, ]+)\])?", above)
        if m and (not m.group(1) or f["rule"] in m.group(1)):
            ignored += 1; continue
        f = {k: v for k, v in f.items() if k != "_rank"}
        for s in [f, *f["path"]]:
            src = texts.get(s["file"], []); s["code"] = src[s["line"] - 1].strip()[:200] if 0 < s["line"] <= len(src) else ""
            if f["rule"] in ("PC203", "PC302"):
                s["code"] = SECRET.sub(lambda x: x.group()[:6] + "…", s["code"])
        title, _, cwe, owasp, why, fix = RULES[f["rule"]]
        # The identity ignores line numbers, so a finding stays the same when code above it moves.
        ident = "|".join([f["rule"], f["file"], f["function"], re.sub(r"\s+", "", f["code"])])
        twins[ident] = twins.get(ident, 0) + 1              # the same line twice in one place is two findings
        ident = hashlib.sha256(f"{ident}|{twins[ident]}".encode()).hexdigest()[:16]
        if n := f.pop("more", 0):
            f["note"] = (f["note"] + f" The same source reaches {n} more system prompt{'s' if n > 1 else ''}.").strip()
        out.append(f | dict(title=title, cwe=cwe, owasp=owasp, why=why, fix=fix, id=ident))
    out.sort(key=lambda f: (-ORDER.index(f["severity"]), f["file"], f["line"]))
    return out, ignored


LIBRARIES = {k: v for v, ks in {
    "OpenAI": "openai", "Anthropic": "anthropic", "LangChain": "langchain langchain_core langchain_community langchain_openai langchain_experimental langgraph", "LlamaIndex": "llama_index", "LiteLLM": "litellm",
    "Ollama": "ollama", "Google Gemini": "google", "Transformers": "transformers", "MCP": "mcp fastmcp", "CrewAI": "crewai", "AutoGen": "autogen autogen_agentchat", "Pydantic AI": "pydantic_ai", "PyTorch": "torch",
    "FastAPI": "fastapi", "Flask": "flask", "Django": "django", "Streamlit": "streamlit", "Gradio": "gradio", "SQLAlchemy": "sqlalchemy", "SQLite": "sqlite3"}.items() for k in ks.split()}


def overview(p, found, left_out):
    """The whole journey, including the calls that turned out to be fine."""
    shown = {f["rule"] for f in found}                     # findings folded into one cause still count as reached
    hit = {k for k in p.found if k[0] in shown}
    sources = [dict(kind=k, file=f, line=l, text=t) for (k, f, l, _), t in sorted(p.sources.items())]
    sinks = [dict(rule=r, file=f, line=l, text=t, reached=(r, f, l) in hit) for (r, f, l), t in sorted(p.sinks.items())]
    count = lambda xs, k: {v: sum(x[k] == v for x in xs) for v in sorted({x[k] for x in xs})}
    return dict(uses=sorted({LIBRARIES[h] for m in p.mods for full in m.names.values() if (h := full.split(".")[0]) in LIBRARIES}), rounds=p.rounds, left_out=left_out,
                source_counts=count(sources, "kind"), sink_counts=count(sinks, "rule"), sources=sources[:400], sinks=sorted(sinks, key=lambda s: not s["reached"])[:400])


def scan_files(files, tests=False):
    """files: {relative path: text}. Returns a plain dict, ready for JSON."""
    p, texts, n, left_out = Project(), {}, 0, 0
    for path, src in files.items():
        src = src.removeprefix("\ufeff")                   # Windows editors may start a file with this invisible mark
        if len(src) > MAX_FILE or (not tests and TEST.search(path)):
            left_out += 1; continue
        if path.endswith((".py", ".ipynb")):
            n += 1; p.add(path, src)
        elif path.endswith(".json"):
            mcp_config(p, path, src); texts[path] = src.split("\n")
    texts |= {m.path: m.lines for m in p.mods}
    p.run()
    found, ignored = finish(p, texts)
    return dict(files=n, lines=sum(len(m.lines) for m in p.mods), functions=len(p.funcs) - len(p.mods), findings=found, ignored=ignored, errors=[dict(file=a, error=b) for a, b in p.errors], overview=overview(p, found, left_out))


def wanted(path):
    return path.endswith((".py", ".ipynb")) or (path.endswith(".json") and bool(re.search(r"mcp|claude|cursor|settings", path.rsplit("/", 1)[-1], re.I)))


def read_tree(root, seconds=None, skip=None, notes=None):
    """skip(path) leaves a file out. notes is a dict that collects what was not read, so nothing goes missing silently."""
    notes = {} if notes is None else notes; notes.update(skipped=0, large=[], cut=False)
    root = Path(root); end = time.monotonic() + seconds if seconds else None
    if root.is_file():
        with root.open(encoding="utf-8", errors="replace", newline="") as h:
            return {root.name: h.read()}
    files = {}
    for d, dirs, names in os.walk(root):                    # links are not followed, so a scan stays inside its folder
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not (Path(d) / x / "pyvenv.cfg").exists())
        for x in sorted(names):
            f = Path(d) / x
            if not wanted(x) or f.is_symlink():
                continue
            path = f.relative_to(root).as_posix()
            if skip and skip(path):
                notes["skipped"] += 1
            elif f.stat().st_size > MAX_FILE * (4 if x.endswith("ipynb") else 1):
                notes["large"].append(path)
            else:
                with f.open(encoding="utf-8", errors="replace", newline="") as h:      # keep line endings, so a patch fits
                    files[path] = h.read()
        if len(files) > MAX_FILES:
            notes["cut"] = True; break
        if end and time.monotonic() > end:
            raise TimeoutError
    return files


def scan_path(root, tests=False):
    return scan_files(read_tree(root), tests)
