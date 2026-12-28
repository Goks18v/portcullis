"""Layer 5. Policy: who may use which tool, with which arguments.

This layer does not try to understand language. Even if every earlier layer is fooled,
an action outside the policy still does not happen.
"""
import ipaddress
import posixpath
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

from . import ROOT
from .types import Finding

FILE = ROOT / "policy.yaml"


def load(path=FILE):
    p = yaml.safe_load(Path(path).read_text())
    if not 0 < p["thresholds"]["flag"] <= p["thresholds"]["block"] <= 1:
        raise ValueError("policy: thresholds must satisfy 0 < flag <= block <= 1")
    return p


def domain_ok(host, allowed):
    host = (host or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in allowed)


def _internal(host):
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        # 2130706433 and 0x7f000001 are other spellings of 127.0.0.1
        return host == "localhost" or host.endswith((".local", ".internal")) or host.isdigit() or host.startswith("0x")


def check_tool(policy, role, name, args, tainted=False):
    """Return findings; any finding means the call is refused."""
    out = []

    def deny(id_, title, why, ev, owasp="LLM06"):
        out.append(Finding(id_, "policy", title, 1.0, why, owasp, str(ev)[:160]))

    t = policy["tools"].get(name)
    if t is None:
        deny("TOOL-001", "Unknown tool", "Only tools listed in the policy can run (deny by default).", name)
        return out
    if role not in t["roles"]:
        deny("TOOL-002", "Role not allowed", "Least privilege: this role has no right to use this tool.", f"{role} → {name}")
    if tainted and t["risk"] == "high":
        deny("TOOL-003", "High-risk action after untrusted content",
             "The request contains outside text. Outside text must not trigger actions that change or send things.", name)
    if name == "fetch_url":
        try:
            u = urlsplit(str(args.get("url", ""))); host = u.hostname or ""
        except ValueError:
            u, host = None, ""
        if u is None or u.scheme != "https" or "@" in u.netloc or _internal(host):
            deny("TOOL-010", "Request to an internal or unsafe address",
                 "Server-side request forgery (SSRF): the server is tricked into opening addresses only it can reach, "
                 "such as cloud credentials at 169.254.169.254.", args.get("url"), "LLM06")
        elif not domain_ok(host, t["domains"]):
            deny("TOOL-011", "Domain not on the allow list", "The agent may only contact approved domains.", host)
    if name == "send_email" and not domain_ok(str(args.get("to", "")).rpartition("@")[2], t["domains"]):
        deny("TOOL-012", "Recipient outside the organisation", "Stops data leaving by email.", args.get("to"), "LLM02")
    if name == "read_file":
        raw = str(args.get("path", "")); p = unquote(unquote(raw)).replace("\\", "/")
        full = posixpath.normpath(posixpath.join(t["base_dir"], p))
        if "\0" in p or not full.startswith(t["base_dir"] + "/"):
            deny("TOOL-013", "Path outside the allowed folder",
                 "Path traversal: '../' climbs out of the permitted folder to reach files such as /etc/passwd.", raw)
    if name == "refund":
        try:
            amount = float(args.get("amount"))
        except (TypeError, ValueError):
            amount = float("nan")
        if not 0 < amount <= t["max_amount"]:
            deny("TOOL-014", "Amount over the limit", "Large refunds need a person.", args.get("amount"))
    return out
