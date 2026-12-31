from __future__ import annotations

from typing import Any, Dict, List
import base64
import binascii

from .audit_helpers import _safe_run
from .document_model import Doc
from .fs_context import addr_list, host_scope, is_reference, mask_secret, tb
from .generic_helpers import acl_eval, addr_host, is_hashed, weak_secret
from .knowledge_base import _DOC_DNSDIST_KEYS
from .lua_helpers import _LUA_DANGER, lua_fields, lua_strings
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — DNSDIST (dnsdist.conf, Lua)
# ═══════════════════════════════════════════════════════════════


def _addr_of_call(args: str, default: str) -> str:
    ss = lua_strings(args)
    return ss[0] if ss else default

def dnsdist_key_issue(key: str) -> str:
    if key in _DOC_DNSDIST_KEYS:
        return "example key published in the dnsdist documentation"
    try:
        raw = base64.b64decode(key, validate=True)
    except (binascii.Error, ValueError):
        return "not valid base64 (makeKey() output expected)"
    if len(raw) != 32:
        return "decodes to " + str(len(raw)) + " bytes (expected 32)"
    if len(set(raw)) < 12:
        return "low entropy key material"
    return ""

def check_dnsdist_console(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    socks = d.call("controlSocket")
    keys = d.call("setKey")
    good_key = False
    for _n, args, fl, ln in keys:
        ss = lua_strings(args)
        k = ss[0] if ss else ""
        why = dnsdist_key_issue(k) if k else "empty key"
        if why:
            ff.append(finding("OPX-073", file=fl, line=ln, evidence="setKey(" + mask_secret(k) + ") — " + why))
        else:
            good_key = True
    loop_ok = True
    for _n, args, fl, ln in socks:
        a = _addr_of_call(args, "127.0.0.1:5199")
        sc = host_scope(addr_host(a))
        if sc != "loopback":
            loop_ok = False
            ff.append(finding("OPX-072", file=fl, line=ln, evidence="controlSocket(\"" + a + "\") " + sc))
        if not keys:
            ff.append(finding("OPX-071", file=fl, line=ln, evidence="controlSocket(\"" + a + "\") and no setKey()"))
    for _n, args, fl, ln in d.call("setConsoleACL", "addConsoleACL"):
        cls, bad = acl_eval(lua_strings(args))
        if cls == "open":
            ff.append(finding("OPX-074", file=fl, line=ln, evidence=",".join(bad)))
    if socks and good_key and loop_ok:
        s = socks[0]
        ff.append(finding("OPX-087", file=s[2], line=s[3], evidence="controlSocket loopback + valid setKey"))
    return ff

def check_dnsdist_web(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    wss = d.call("webserver")
    cfgs = d.call("setWebserverConfig")
    if not wss:
        return ff
    fields: Dict[str, str] = {}
    for _n, args, _f, _l in cfgs:
        fields.update(lua_fields(args))
    loc_f, loc_l = (cfgs[-1][2], cfgs[-1][3]) if cfgs else (wss[0][2], wss[0][3])
    for _n, args, fl, ln in wss:
        ss = lua_strings(args)
        a = ss[0] if ss else "127.0.0.1:8083"
        if len(ss) > 1 and "password" not in fields:
            fields["password"] = ss[1]
        if len(ss) > 2 and "apiKey" not in fields:
            fields["apiKey"] = ss[2]
        sc = host_scope(addr_host(a))
        if sc != "loopback":
            ff.append(finding("OPX-075", file=fl, line=ln, evidence="webserver(\"" + a + "\") " + sc))
    pw = fields.get("password", "")
    if not pw:
        ff.append(finding("OPX-076", file=wss[0][2], line=wss[0][3], evidence="no password configured"))
    hashed_all = tb(fields.get("hashPlaintextCredentials")) is True
    for k in ("password", "apiKey"):
        v = fields.get(k, "")
        if not v or v.startswith("hashPassword") or is_reference(v):
            continue
        if not is_hashed(v) and not hashed_all:
            ff.append(finding("OPX-078", file=loc_f, line=loc_l, evidence=k + "=" + mask_secret(v)))
        why = weak_secret(v)
        if why:
            ff.append(finding("OPX-079", file=loc_f, line=loc_l, evidence=k + "=" + mask_secret(v) + " — " + why))
    acl = fields.get("acl")
    if acl:
        cls, bad = acl_eval(addr_list(acl.strip("{}").replace('"', " ").replace("'", " ")))
        if cls == "open":
            ff.append(finding("OPX-077", file=loc_f, line=loc_l, evidence="acl=" + ",".join(bad)))
    for k in ("apiRequiresAuthentication", "dashboardRequiresAuthentication", "statsRequireAuthentication"):
        if tb(fields.get(k)) is False:
            ff.append(finding("OPX-080", file=loc_f, line=loc_l, evidence=k + "=false"))
    if tb(fields.get("apiReadWrite")) is True:
        ff.append(finding("OPX-081", file=loc_f, line=loc_l, evidence="apiReadWrite=true"))
    return ff

def check_dnsdist_frontend(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for _n, args, fl, ln in d.call("setACL", "addACL"):
        cls, bad = acl_eval(lua_strings(args))
        if cls == "open":
            ff.append(finding("OPX-082", file=fl, line=ln, evidence=_n + "(" + ",".join(bad) + ")"))
    for _n, args, fl, ln in d.call("addTLSLocal", "addDOHLocal"):
        f = lua_fields(args)
        mv = (f.get("minTLSVersion", "") or "").lower()
        if mv in ("tls1.0", "tls1.1", "tls1", "ssl3"):
            ff.append(finding("OPX-084", file=fl, line=ln, evidence=_n + " minTLSVersion=" + mv))
    if not d.call("MaxQPSIPRule", "MaxQPSRule", "dynBlockRulesGroup", "addDynBlocks", "exceedQRate",
                  "setDynBlocksAction"):
        ff.append(finding("OPX-083", file=d.display, evidence="no MaxQPSIPRule / dynBlockRulesGroup"))
    for _n, args, fl, ln in d.call("setSecurityPollSuffix"):
        ss = lua_strings(args)
        if ss and not ss[0].strip():
            ff.append(finding("OPX-085", file=fl, line=ln, evidence="setSecurityPollSuffix(\"\")"))
    for _n, args, fl, ln in d.call("setVerbose", "LogAction"):
        if _n == "LogAction" or "true" in args:
            ff.append(finding("OPX-086", file=fl, line=ln, evidence=_n + "(" + args.strip()[:30] + ")"))
    for disp, body in d.lua_bodies.items():
        for rid, rx in _LUA_DANGER[:2]:
            for m in rx.finditer(body):
                ff.append(finding(rid, file=disp, line=body.count("\n", 0, m.start()) + 1,
                                  evidence=m.group(0).rstrip("( ").strip()))
    return ff

def dnsdist_summary(d: Doc) -> Dict[str, Any]:
    locs = [_addr_of_call(a, "?") for _n, a, _f, _l in d.call("addLocal", "setLocal", "addTLSLocal",
                                                              "addDOHLocal")]
    return {
        "role": "dnsdist",
        "frontends": ", ".join(locs) or "127.0.0.1:53 (default)",
        "backends": str(len(d.call("newServer"))),
        "console": ", ".join(_addr_of_call(a, "127.0.0.1:5199") for _n, a, _f, _l in d.call("controlSocket"))
        or "disabled",
        "setKey": "present" if d.call("setKey") else "absent",
        "webserver": ", ".join(_addr_of_call(a, "?") for _n, a, _f, _l in d.call("webserver")) or "disabled",
        "files": len(d.paths),
    }

def audit_dnsdist(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_dnsdist_console, check_dnsdist_web, check_dnsdist_frontend):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    return ff
