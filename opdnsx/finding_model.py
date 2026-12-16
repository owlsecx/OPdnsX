from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "api":       "API & Webserver",
    "xfr":       "Zone Transfer, NOTIFY & Autoprimary",
    "update":    "Dynamic DNS UPDATE",
    "backend":   "Backend Credentials & Transport",
    "recursion": "Recursion & Client ACLs",
    "dnssec":    "DNSSEC",
    "forward":   "Forward Zones",
    "cache":     "Cache & Resource Limits",
    "lua":       "Lua Records & Scripts",
    "console":   "dnsdist Console & Keys",
    "dnsdist":   "dnsdist Frontends & Policy",
    "privilege": "Privileges & Sandboxing",
    "disclosure": "Information Disclosure",
    "logging":   "Logging & Privacy",
    "perms":     "File Ownership & Permissions",
    "parser":    "Configuration Hygiene",
}

PRODUCTS: Dict[str, str] = {"auth": "PowerDNS Authoritative", "recursor": "PowerDNS Recursor",
                            "dnsdist": "dnsdist"}

_PROD_LABEL: Dict[str, str] = {"all": "Auth / Recursor / dnsdist", "pdns": "Auth + Recursor",
                               "auth": "Authoritative", "recursor": "Recursor", "dnsdist": "dnsdist"}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
