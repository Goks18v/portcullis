"""Portcullis: finds unsafe data paths in AI code, and guards AI apps while they run."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "policy.yaml").exists():        # installed as a package: the data files sit inside it
    ROOT = Path(__file__).resolve().parent / "_app"
__version__ = "0.1.0"
