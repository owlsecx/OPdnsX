from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .config import CONFIG
from .document_model import Doc, _MAX_READ
from .fs_context import addr_list, host_scope, is_group_writable, is_reference, is_world_writable, mask_secret, mode_str, tb
from .generic_helpers import acl_eval, addr_host, is_hashed, to_int, weak_secret
from .knowledge_base import _BOOL_KEYS
from .lua_helpers import lua_scan
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — SHARED (Authoritative + Recursor)
# ═══════════════════════════════════════════════════════════════


def _ev(k: str, v: Any) -> str:
    return k + "=" + str(v)

def check_booleans(d: Doc) -> List[Dict[str, Any]]:
    ff = []
    for k in sorted(_BOOL_KEYS):
        v = d.get(k)
        if v is not None and v != "" and tb(v) is None:
            ff.append(d.f("OPX-099", k, _ev(k, v[:24])))
    return ff

def check_webserver(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    auth = d.product == "auth"
    key = d.get("api-key", "") or ""
    ws = d.on("webserver")
    api = d.on("api") if auth else bool(key) and ws
    hash_all = d.on("webserver-hash-plaintext-credentials")
    if auth and api and not key:
        ff.append(d.f("OPX-001", "api", "api=yes, api-key empty"))
    if key and not is_reference(key):
        why = weak_secret(key)
        if why:
            ff.append(d.f("OPX-002", "api-key", "api-key=" + mask_secret(key) + " — " + why))
        if not is_hashed(key) and not hash_all:
            ff.append(d.f("OPX-003", "api-key", "api-key=" + mask_secret(key)))
    if not (ws or api):
        return ff
    addr = d.get("webserver-address", "127.0.0.1") or "127.0.0.1"
    scope = host_scope(addr_host(addr) if addr.count(":") == 1 or addr.startswith("[") else addr)
    exposed = scope != "loopback"
    if exposed:
        ff.append(d.f("OPX-005" if api else "OPX-004", "webserver-address",
                      "webserver-address=" + addr + " (" + scope + ")" + (", API enabled" if api else "")))
    else:
        ff.append(d.f("OPX-014", "webserver-address", "webserver-address=" + addr))
    allow = addr_list(d.get("webserver-allow-from", "127.0.0.1,::1"))
    if exposed:
        cls, bad = acl_eval(allow)
        if cls == "open":
            ff.append(d.f("OPX-006", "webserver-allow-from", "webserver-allow-from=" + ",".join(bad)))
        elif cls == "broad":
            ff.append(d.f("OPX-007", "webserver-allow-from", "webserver-allow-from=" + ",".join(bad)))
    pw = d.get("webserver-password", "") or ""
    if not pw and exposed:
        ff.append(d.f("OPX-008", "webserver", "webserver-password empty, listening on " + addr))
    if pw and not is_reference(pw):
        if not is_hashed(pw) and not hash_all:
            ff.append(d.f("OPX-009", "webserver-password", "webserver-password=" + mask_secret(pw)))
        why = weak_secret(pw)
        if why:
            ff.append(d.f("OPX-010", "webserver-password", mask_secret(pw) + " — " + why))
    if key and pw and key == pw:
        ff.append(d.f("OPX-013", "webserver-password", "api-key == webserver-password"))
    if (d.get("webserver-loglevel", "") or "").lower() == "detailed":
        ff.append(d.f("OPX-011", "webserver-loglevel", "webserver-loglevel=detailed"))
    if auth and d.on("webserver-print-arguments"):
        ff.append(d.f("OPX-012", "webserver-print-arguments", "webserver-print-arguments=yes"))
    return ff

def check_privilege(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for k in ("setuid", "setgid"):
        v = (d.get(k, "") or "").strip()
        if not v:
            ff.append(d.f("OPX-034", k, k + " not set"))
        elif v.lower() in ("root", "0", "wheel"):
            ff.append(d.f("OPX-035", k, _ev(k, v)))
    if not (d.get("chroot", "") or "").strip():
        ff.append(d.f("OPX-036", "chroot", "chroot not set"))
    return ff

def check_disclosure(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    vs = d.get("version-string")
    if vs is None:
        ff.append(d.f("OPX-038", "version-string", "version-string unset (default reveals version)"))
    else:
        low = vs.strip().lower()
        if low in ("full", "powerdns") or re.search(r"\d+\.\d+", vs) or "powerdns" in low:
            ff.append(d.f("OPX-038", "version-string", _ev("version-string", vs[:40])))
    if d.has("security-poll-suffix") and not (d.get("security-poll-suffix") or "").strip():
        ff.append(d.f("OPX-039", "security-poll-suffix", "security-poll-suffix= (empty)"))
    return ff

def check_logging(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if d.product == "auth":
        for k in ("log-dns-queries", "log-dns-details"):
            if d.on(k):
                ff.append(d.f("OPX-043", k, _ev(k, "yes")))
    else:
        if d.has("quiet") and tb(d.get("quiet")) is False:
            ff.append(d.f("OPX-043", "quiet", "quiet=no"))
        tr = (d.get("trace", "") or "").lower()
        if tr in ("yes", "true", "on", "fail"):
            ff.append(d.f("OPX-063", "trace", _ev("trace", tr)))
    lv = to_int(d.get("loglevel"))
    if lv is not None and lv >= 7:
        ff.append(d.f("OPX-043", "loglevel", "loglevel=" + str(lv), severity="low"))
    return ff

def _script_path(d: Doc, k: str) -> Optional[Path]:
    v = (d.get(k, "") or "").strip()
    if not v:
        return None
    fl, _ln = d.at(k)
    base = d.main.parent
    return d.ctx.real(v, base)

def check_scripts(d: Doc, keys: Tuple[str, ...]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for k in keys:
        p = _script_path(d, k)
        if p is None:
            continue
        if not path_is_file(p):
            ff.append(d.f("OPX-068", k, _ev(k, d.get(k))))
            continue
        disp = d.disp(p)
        if is_world_writable(p) or is_group_writable(p):
            ff.append(finding("OPX-069", file=disp, evidence="mode " + mode_str(p) + " (" + k + ")"))
        if CONFIG.get("scan_lua", True):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")[:_MAX_READ]
            except OSError as e:
                ff.append(finding("OPX-102", file=disp, evidence=str(e)))
                continue
            ff.extend(lua_scan(text, disp))
    return ff
