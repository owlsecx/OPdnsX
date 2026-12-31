from __future__ import annotations

from typing import Any, List, Optional, Tuple
import ipaddress
import re

from .config import CONFIG
from .fs_context import is_reference
from .knowledge_base import _OPEN_ACL, _WEAK_SECRETS

# ═══════════════════════════════════════════════════════════════
# GENERIC HELPERS
# ═══════════════════════════════════════════════════════════════


def is_hashed(s: str) -> bool:
    return str(s or "").startswith(("$scrypt$", "$argon2", "$pbkdf2"))

def weak_secret(s: str, min_len: Optional[int] = None) -> str:
    """Return a reason string when the secret is weak, '' otherwise."""
    s = str(s or "").strip()
    if not s or is_hashed(s) or is_reference(s):
        return ""
    ml = int(min_len or CONFIG.get("min_secret_length", 16))
    low = s.lower()
    if low in _WEAK_SECRETS or any(low.startswith(w) and len(low) <= len(w) + 3 for w in _WEAK_SECRETS
                                   if len(w) >= 4):
        return "dictionary / placeholder value"
    if len(s) < ml:
        return "too short (" + str(len(s)) + " chars < " + str(ml) + ")"
    if len(set(s)) < 6:
        return "low character variety"
    return ""

def acl_eval(entries: List[str]) -> Tuple[str, List[str]]:
    """Classify an ACL: ('open'|'broad'|'ok', offending entries)."""
    opens: List[str] = []
    broad: List[str] = []
    for e in entries:
        e = e.strip().strip("'\"")
        if not e or e.startswith("!"):
            continue
        if e.lower() in _OPEN_ACL:
            opens.append(e)
            continue
        try:
            net = ipaddress.ip_network(e, strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0:
            opens.append(e)
        elif net.is_loopback or net.is_private or net.is_link_local:
            if net.version == 4 and net.prefixlen < 8:
                broad.append(e)
        else:
            if net.prefixlen < (24 if net.version == 4 else 48):
                broad.append(e)
    if opens:
        return "open", opens
    if broad:
        return "broad", broad
    return "ok", []

def acl_loopback_only(entries: List[str]) -> bool:
    seen = False
    for e in entries:
        e = e.strip()
        if not e or e.startswith("!"):
            continue
        try:
            if not ipaddress.ip_network(e, strict=False).is_loopback:
                return False
            seen = True
        except ValueError:
            return False
    return seen

def addr_host(a: str) -> str:
    """Strip a :port suffix from an address (IPv4, [IPv6]:port, bare IPv6)."""
    a = a.strip().strip("'\"")
    if a.startswith("["):
        return a[1:a.find("]")] if "]" in a else a[1:]
    if a.count(":") == 1:
        return a.split(":")[0]
    return a

def to_int(v: Any) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None

def fz_parse(v: str) -> List[Tuple[str, List[str]]]:
    """Parse forward-zones syntax: zone=addr;addr, zone2=addr."""
    out: List[Tuple[str, List[str]]] = []
    for part in re.split(r"[,\n]+", str(v or "")):
        part = part.strip()
        if not part or "=" not in part:
            continue
        z, addrs = part.split("=", 1)
        out.append((z.strip().lstrip("+"), [a.strip() for a in re.split(r"[;\s]+", addrs) if a.strip()]))
    return out
