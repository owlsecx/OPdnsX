from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit_helpers import _safe_run
from .checks_shared import _ev, _script_path, check_booleans, check_disclosure, check_logging, check_privilege, check_scripts, check_webserver
from .config import CONFIG
from .document_model import Doc
from .fs_context import addr_list, host_scope
from .generic_helpers import acl_eval, addr_host, fz_parse, to_int
from .knowledge_base import _DEFAULT_DONT_QUERY

# ═══════════════════════════════════════════════════════════════
# CHECKS — RECURSOR (recursor.conf / recursor.yml)
# ═══════════════════════════════════════════════════════════════


def _read_list_file(d: Doc, k: str) -> Optional[List[str]]:
    p = _script_path(d, k)
    if p is None:
        return None
    if not path_is_file(p):
        return []
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [x.split("#", 1)[0].strip() for x in lines if x.split("#", 1)[0].strip()]

def check_rec_acl(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    raw = d.get("allow-from")
    entries = addr_list(raw) if raw is not None else []
    if d.has("allow-from-file"):
        fl = _read_list_file(d, "allow-from-file")
        if fl == [] and not path_is_file(_script_path(d, "allow-from-file") or Path("")):
            ff.append(d.f("OPX-065", "allow-from-file", _ev("allow-from-file", d.get("allow-from-file"))))
        entries += fl or []
    if raw is None and not d.has("allow-from-file"):
        la = addr_list(d.get("local-address", "127.0.0.1"))
        if any(host_scope(addr_host(a)) == "wildcard" for a in la):
            ff.append(d.f("OPX-051", "local-address", "local-address=" + ",".join(la) + ", allow-from default"))
        return ff
    cls, bad = acl_eval(entries)
    k = "allow-from" if raw is not None else "allow-from-file"
    if cls == "open":
        ff.append(d.f("OPX-044", k, "allow-from=" + ",".join(bad)))
    elif cls == "broad":
        ff.append(d.f("OPX-045", k, "allow-from=" + ",".join(bad)))
    elif entries:
        ff.append(d.f("OPX-046", k, "allow-from=" + ",".join(entries)[:60]))
    anf = d.get("allow-notify-from")
    if anf:
        c2, b2 = acl_eval(addr_list(anf))
        if c2 == "open":
            ff.append(d.f("OPX-052", "allow-notify-from", "allow-notify-from=" + ",".join(b2)))
    return ff

def check_rec_dnssec(d: Doc) -> List[Dict[str, Any]]:
    v = (d.get("dnssec", "") or "").strip().lower()
    k = "dnssec"
    if v == "off":
        return [d.f("OPX-047", k, "dnssec=off")]
    if v == "process-no-validate":
        return [d.f("OPX-048", k, "dnssec=process-no-validate")]
    if v in ("process", ""):
        return [d.f("OPX-048", k, "dnssec=process" + ("" if v else " (default)"), severity="low",
                    title="DNSSEC validated only on client request (dnssec=process)")]
    if v == "log-fail":
        return [d.f("OPX-049", k, "dnssec=log-fail")]
    if v == "validate":
        return [d.f("OPX-050", k, "dnssec=validate")]
    return []

def check_rec_outgoing(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if d.has("dont-query"):
        dq = addr_list(d.get("dont-query"))
        missing = [n for n in _DEFAULT_DONT_QUERY if n not in dq]
        if not dq or missing:
            ff.append(d.f("OPX-053", "dont-query", "dont-query missing " + (",".join(missing) or "all ranges")))
    ecs = d.get("edns-subnet-allow-list")
    if ecs:
        cls, bad = acl_eval(addr_list(ecs))
        if cls == "open":
            ff.append(d.f("OPX-054", "edns-subnet-allow-list", "edns-subnet-allow-list=" + ",".join(bad)))
    if (d.get("spoof-nearmiss-max", "") or "").strip() == "0":
        ff.append(d.f("OPX-055", "spoof-nearmiss-max", "spoof-nearmiss-max=0"))
    q = to_int(d.get("max-qperq"))
    if q is not None and q > 100:
        ff.append(d.f("OPX-056", "max-qperq", "max-qperq=" + str(q)))
    if (d.get("max-ns-per-resolve", "") or "").strip() == "0":
        ff.append(d.f("OPX-056", "max-ns-per-resolve", "max-ns-per-resolve=0 (unlimited)"))
    return ff

def check_rec_cache(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    mc = to_int(d.get("max-cache-entries"))
    if mc is not None:
        if mc < int(CONFIG.get("min_cache_entries", 10000)):
            ff.append(d.f("OPX-057", "max-cache-entries", "max-cache-entries=" + str(mc)))
        elif mc > int(CONFIG.get("max_cache_entries", 50000000)):
            ff.append(d.f("OPX-058", "max-cache-entries", "max-cache-entries=" + str(mc)))
    if d.on("disable-packetcache"):
        ff.append(d.f("OPX-059", "disable-packetcache", "disable-packetcache=yes"))
    return ff

def check_rec_forward(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    zones: List[Tuple[str, List[str], bool, str]] = []
    for k, rec in (("forward-zones", False), ("forward-zones-recurse", True)):
        for z, addrs in fz_parse(d.get(k, "") or ""):
            zones.append((z, addrs, rec, k))
    if d.has("forward-zones-file"):
        p = _script_path(d, "forward-zones-file")
        if p is not None and not path_is_file(p):
            ff.append(d.f("OPX-065", "forward-zones-file", _ev("forward-zones-file", d.get("forward-zones-file"))))
        for line in _read_list_file(d, "forward-zones-file") or []:
            for z, addrs in fz_parse(line):
                zones.append((z, addrs, line.startswith("+"), "forward-zones-file"))
    for z, addrs, rec, k in zones:
        pub = [a for a in addrs if host_scope(addr_host(a)) == "public"]
        if z.strip() in (".", ""):
            ff.append(d.f("OPX-062", k, "zone '.' → " + ";".join(addrs)))
        if pub and rec:
            ff.append(d.f("OPX-061", k, z + " → " + ";".join(pub) + " (recurse)"))
        if pub:
            ff.append(d.f("OPX-060", k, z + " → " + ";".join(pub)))
    return ff

def recursor_summary(d: Doc) -> Dict[str, Any]:
    return {
        "role": "Recursor (" + ("YAML" if d.fmt == "yaml" else "recursor.conf") + ")",
        "local-address": d.get("local-address", "127.0.0.1 (default)"),
        "allow-from": d.get("allow-from", "RFC1918 + loopback (default)"),
        "dnssec": d.get("dnssec", "process (default)"),
        "webserver": d.get("webserver-address", "127.0.0.1") if d.on("webserver") else "disabled",
        "lua-dns-script": d.get("lua-dns-script", "-"),
        "forward-zones": str(len(fz_parse(d.get("forward-zones", "") or "")) +
                             len(fz_parse(d.get("forward-zones-recurse", "") or ""))),
        "max-cache-entries": d.get("max-cache-entries", "1000000 (default)"),
        "files": len(d.paths),
    }

def audit_recursor(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_booleans, check_rec_acl, check_rec_dnssec, check_webserver, check_rec_outgoing,
               check_rec_cache, check_rec_forward, check_privilege, check_disclosure, check_logging,
               lambda x: check_scripts(x, ("lua-dns-script", "lua-config-file"))):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    return ff
