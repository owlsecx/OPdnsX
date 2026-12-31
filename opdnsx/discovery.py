from __future__ import annotations

from .presence import path_entries, path_is_dir, path_is_file
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import os
import re

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════


_WALK_DIRS: Tuple[str, ...] = ("etc", "opt", "srv", "usr/local/etc", "usr/local/powerdns", "var/lib/powerdns")
_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__", "zones"}

_AUTH_NAME_RE = re.compile(r"^pdns(-[A-Za-z0-9_.]+)?\.conf$")
_REC_NAME_RE = re.compile(r"^recursor(-[A-Za-z0-9_.]+)?\.(conf|ya?ml)$")
_DNSDIST_NAME_RE = re.compile(r"^dnsdist(-[A-Za-z0-9_.]+)?\.conf$")

def classify_path(p: Path) -> Optional[str]:
    n = p.name
    if _AUTH_NAME_RE.match(n):
        return "auth"
    if _REC_NAME_RE.match(n):
        return "recursor"
    if _DNSDIST_NAME_RE.match(n):
        return "dnsdist"
    return None

def sniff_product(p: Path) -> str:
    c = classify_path(p)
    if c:
        return c
    try:
        head = p.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        return "auth"
    if re.search(r"\b(newServer|setKey|addLocal|controlSocket|setACL)\s*\(", head):
        return "dnsdist"
    if re.search(r"^\s*(incoming|recordcache|dnssec)\s*:", head, re.M) or \
            re.search(r"^\s*(allow-from|dnssec|forward-zones|lua-dns-script|max-cache-entries)\s*=", head, re.M):
        return "recursor"
    return "auth"

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    limit = limit or int(CONFIG.get("max_files", 400))
    maxd = int(CONFIG.get("max_depth", 8))
    found: Dict[str, List[Path]] = {"auth": [], "recursor": [], "dnsdist": []}
    bases = [root / d for d in _WALK_DIRS if path_is_dir(root / d)]
    n = 0
    seen: Set[str] = set()
    for base in bases:
        bdepth = len(base.parts)
        for dp, dn, fn in os.walk(base, followlinks=False):
            if len(Path(dp).parts) - bdepth >= maxd:
                dn[:] = []
            dn[:] = sorted(x for x in dn if x not in _SKIP_DIRS and not x.endswith(".d"))
            for name in sorted(fn):
                p = Path(dp) / name
                kind = classify_path(p)
                if not kind or not path_is_file(p) or str(p) in seen:
                    continue
                seen.add(str(p))
                found[kind].append(p)
                n += 1
                if n >= limit:
                    return found
    return found

def expand_input(p: Path) -> Dict[str, List[Path]]:
    """A directory given on the command line: find main config files inside (non-recursive)."""
    out: Dict[str, List[Path]] = {"auth": [], "recursor": [], "dnsdist": []}
    for f in sorted(path_entries(p)):
        k = classify_path(f)
        if k and path_is_file(f):
            out[k].append(f)
    return out
