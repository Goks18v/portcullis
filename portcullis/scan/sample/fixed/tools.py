"""Tools that the model may call."""
import subprocess

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("shop")
SUPPLIERS = {"acme": "acme.example", "nordwind": "nordwind.example"}


@mcp.tool()
def check_supplier(name: str) -> str:
    """Check that a supplier's server is up."""
    if name not in SUPPLIERS:
        raise ValueError("unknown supplier")
    return subprocess.run(["ping", "-c", "1", SUPPLIERS[name]], capture_output=True, text=True).stdout


@mcp.tool()
def read_page(name: str) -> str:
    """Read a supplier's home page."""
    if name not in SUPPLIERS:
        raise ValueError("unknown supplier")
    return requests.get(f"https://{SUPPLIERS[name]}/", timeout=10, allow_redirects=False).text


@mcp.tool()
def order_total(prices: list[float]) -> float:
    """Add up an order."""
    return sum(prices)
