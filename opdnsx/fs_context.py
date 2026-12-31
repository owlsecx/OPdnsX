from __future__ import annotations

from pathlib import Path
from typing import Any, List, Optional
import ipaddress
import re
import stat

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# FILESYSTEM CONTEXT & VALUE HELPERS
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled"):
        return True
    if s in ("false", "0", "no", "off", "disabled", ""):
        return False
    return None

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if "{{" in h:
        return "template"
    if h.startswith("unix:"):
        return "unix"
    if h.lower() == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def addr_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        out: List[str] = []
        for x in v:
            out.extend(addr_list(x))
        return out
    return [p for p in re.split(r"[\s,]+", str(v).strip()) if p]

def is_network(h: str) -> bool:
    return host_scope(h) not in ("loopback", "unix")

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def is_reference(v: Any) -> bool:
    """Values pulled from env / files / templates are not inline secrets."""
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\{\{|env\(|file\(|@|vault:|<)", s)) or s.lower() in ("", "anonymous")
