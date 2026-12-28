"""Charts and downloads."""


def draw(code, rows):
    scope = {"rows": rows}
    exec(code, scope)
    return scope.get("figure")


def load(name):
    with open(f"exports/{name}") as f:
        return f.read()
