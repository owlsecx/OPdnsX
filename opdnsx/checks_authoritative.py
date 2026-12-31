from __future__ import annotations

from .presence import path_exists
from typing import Any, Dict, List, Tuple
import re

from .audit_helpers import _safe_run
from .checks_shared import _ev, check_booleans, check_disclosure, check_logging, check_privilege, check_scripts, check_webserver
from .config import CONFIG
from .document_model import Doc
from .fs_context import addr_list, host_scope, is_reference, is_world_readable, is_world_writable, mask_secret, mode_str
from .generic_helpers import acl_eval, addr_host, to_int, weak_secret
from .knowledge_base import _RSA_ALGOS, _SUPERUSERS, _WEAK_DNSSEC_ALGOS
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — AUTHORITATIVE (pdns.conf)
# ═══════════════════════════════════════════════════════════════


def check_xfr(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    disabled = d.on("disable-axfr")
    ips = addr_list(d.get("allow-axfr-ips", "127.0.0.0/8,::1"))
    if disabled:
        ff.append(d.f("OPX-017", "disable-axfr", "disable-axfr=yes"))
    else:
        cls, bad = acl_eval(ips)
        if cls == "open":
            ff.append(d.f("OPX-015", "allow-axfr-ips", "allow-axfr-ips=" + ",".join(bad)))
        elif cls == "broad":
            ff.append(d.f("OPX-016", "allow-axfr-ips", "allow-axfr-ips=" + ",".join(bad)))
        else:
            ff.append(d.f("OPX-017", "allow-axfr-ips", "allow-axfr-ips=" + ",".join(ips)[:60]))
    secondary = d.on("secondary")
    autosec = d.on("autosecondary")
    if secondary or autosec:
        raw = d.get("allow-notify-from")
        ent = addr_list(raw) if raw is not None else ["0.0.0.0/0", "::/0"]
        cls, bad = acl_eval(ent)
        if cls == "open":
            ff.append(d.f("OPX-018", "allow-notify-from" if raw is not None else "secondary",
                          "allow-notify-from=" + ",".join(bad) + ("" if raw is not None else " (default)")))
        if d.on("allow-unsigned-notify", True):
            ff.append(d.f("OPX-020", "allow-unsigned-notify" if d.has("allow-unsigned-notify") else "secondary",
                          "allow-unsigned-notify=yes" + ("" if d.has("allow-unsigned-notify") else " (default)")))
    if autosec:
        ff.append(d.f("OPX-021", "autosecondary", "autosecondary=yes"))
        if d.on("allow-unsigned-autoprimary", True):
            k = "allow-unsigned-autoprimary"
            ff.append(d.f("OPX-019", k if d.has(k) else "autosecondary",
                          k + "=yes" + ("" if d.has(k) else " (default)")))
    return ff

def check_update(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not d.on("dnsupdate"):
        return ff
    ent = addr_list(d.get("allow-dnsupdate-from", "127.0.0.0/8,::1"))
    cls, bad = acl_eval(ent)
    if cls == "open":
        ff.append(d.f("OPX-023", "allow-dnsupdate-from", "allow-dnsupdate-from=" + ",".join(bad)))
    elif cls == "broad":
        ff.append(d.f("OPX-024", "allow-dnsupdate-from", "allow-dnsupdate-from=" + ",".join(bad)))
    ff.append(d.f("OPX-025", "dnsupdate", "dnsupdate=yes"))
    if d.on("forward-dnsupdate", True):
        k = "forward-dnsupdate"
        ff.append(d.f("OPX-026", k if d.has(k) else "dnsupdate", k + "=yes" + ("" if d.has(k) else " (default)")))
    return ff

_SQL_PREFIX_RE = re.compile(r"^(gmysql|gpgsql|godbc)(-[a-z0-9_]+)?-(password|host|user|dbname|ssl|"
                            r"extra-connection-parameters|port|socket)$")

def _sql_instances(d: Doc) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for k in d.kv:
        m = _SQL_PREFIX_RE.match(k)
        if m:
            inst = (m.group(1), m.group(1) + (m.group(2) or ""))
            if inst not in out:
                out.append(inst)
    return out

def check_backends(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for kind, pre in _sql_instances(d):
        pwk, hk, uk = pre + "-password", pre + "-host", pre + "-user"
        pw = d.get(pwk, "") or ""
        host = (d.get(hk, "") or "").strip()
        hscope = host_scope(addr_host(host)) if host else "unix"
        remote = host and hscope not in ("loopback", "unix") and not d.get(pre + "-socket")
        if pw and not is_reference(pw):
            ff.append(d.f("OPX-027", pwk, pwk + "=" + mask_secret(pw)))
            why = weak_secret(pw, int(CONFIG.get("min_db_password_len", 12)))
            if why:
                ff.append(d.f("OPX-028", pwk, mask_secret(pw) + " — " + why))
        elif not pw and remote:
            ff.append(d.f("OPX-029", hk, hk + "=" + host + ", no password"))
        user = (d.get(uk, "") or "").strip()
        if user.lower() in _SUPERUSERS:
            ff.append(d.f("OPX-030", uk, _ev(uk, user)))
        if remote:
            if kind == "gmysql" and not d.on(pre + "-ssl"):
                ff.append(d.f("OPX-031", hk, hk + "=" + host + ", " + pre + "-ssl not enabled"))
            elif kind == "gpgsql":
                extra = (d.get(pre + "-extra-connection-parameters", "") or "").lower()
                if not re.search(r"sslmode\s*=\s*(require|verify-ca|verify-full)", extra):
                    ff.append(d.f("OPX-031", hk, hk + "=" + host + ", sslmode not require/verify"))
    lh = (d.get("ldap-host", "") or "").strip()
    if lh:
        uris = addr_list(lh)
        plain = [u for u in uris if u.lower().startswith("ldap://") and
                 host_scope(re.sub(r"^ldap://", "", u, flags=re.I).split("/")[0].split(":")[0]) != "loopback"]
        if plain and not d.on("ldap-starttls"):
            ff.append(d.f("OPX-032", "ldap-host", "ldap-host=" + ",".join(plain)))
        sec = d.get("ldap-secret", "") or ""
        if sec and not is_reference(sec):
            ff.append(d.f("OPX-027", "ldap-secret", "ldap-secret=" + mask_secret(sec)))
    for k in ("gsqlite3-database", "lmdb-filename", "bind-config", "bind-dnssec-db"):
        v = (d.get(k, "") or "").strip()
        if not v:
            continue
        p = d.ctx.real(v, d.main.parent)
        if path_exists(p) and (is_world_readable(p) or is_world_writable(p)):
            ff.append(finding("OPX-033", file=d.disp(p), evidence=k + " mode " + mode_str(p)))
    return ff

def check_auth_misc(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for k in ("recursor", "allow-recursion"):
        if d.has(k) and (d.get(k) or "").strip():
            ff.append(d.f("OPX-040", k, _ev(k, (d.get(k) or "")[:40])))
    lr = (d.get("enable-lua-records", "") or "").lower()
    if lr in ("yes", "true", "shared", "1"):
        ff.append(d.f("OPX-037", "enable-lua-records", "enable-lua-records=" + lr))
    for k in ("default-ksk-algorithm", "default-zsk-algorithm"):
        v = (d.get(k, "") or "").strip().lower()
        if v and v in _WEAK_DNSSEC_ALGOS:
            ff.append(d.f("OPX-041", k, _ev(k, v)))
    for k, ak in (("default-ksk-size", "default-ksk-algorithm"), ("default-zsk-size", "default-zsk-algorithm")):
        sz = to_int(d.get(k))
        alg = (d.get(ak, "ecdsa256") or "").strip().lower()
        if sz and sz < 2048 and alg in _RSA_ALGOS:
            ff.append(d.f("OPX-042", k, k + "=" + str(sz) + " (" + alg + ")"))
    return ff

def auth_summary(d: Doc) -> Dict[str, Any]:
    roles = [r for r, k in (("primary", "primary"), ("secondary", "secondary"),
                            ("autosecondary", "autosecondary")) if d.on(k)]
    return {
        "role": "Authoritative" + (" (" + "+".join(roles) + ")" if roles else ""),
        "launch": d.get("launch", "-"),
        "local-address": d.get("local-address", "0.0.0.0, :: (default)"),
        "api": "enabled" if d.on("api") else "disabled",
        "webserver": (d.get("webserver-address", "127.0.0.1") if d.on("webserver") or d.on("api")
                      else "disabled"),
        "axfr": "disabled" if d.on("disable-axfr") else d.get("allow-axfr-ips", "127.0.0.0/8,::1 (default)"),
        "dnsupdate": ("allow " + (d.get("allow-dnsupdate-from") or "127.0.0.0/8,::1")) if d.on("dnsupdate")
        else "disabled",
        "setuid": d.get("setuid", "-"),
        "files": len(d.paths),
    }

def audit_auth(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_booleans, check_webserver, check_xfr, check_update, check_backends,
               check_privilege, check_disclosure, check_logging, check_auth_misc,
               lambda x: check_scripts(x, ("lua-prequery-script", "lua-axfr-script",
                                           "lua-dnsupdate-policy-script"))):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    return ff
