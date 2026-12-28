"""Charts and downloads."""
from pathlib import Path

EXPORTS = Path("exports").resolve()


def bar(rows): return {"type": "bar", "rows": rows}
def line(rows): return {"type": "line", "rows": rows}
def pie(rows): return {"type": "pie", "rows": rows}


CHARTS = {"bar": bar, "line": line, "pie": pie}


def draw(kind, rows):
    return CHARTS[kind](rows)


def load(name):
    path = (EXPORTS / name).resolve()
    if not path.is_relative_to(EXPORTS):
        raise ValueError("outside the exports folder")
    return path.read_text()
