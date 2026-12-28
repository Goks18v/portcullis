"""Portcullis Scan: finds paths from untrusted data to dangerous calls in Python AI code. It never runs the code it reads."""
from .engine import scan_files, scan_path  # noqa: F401
