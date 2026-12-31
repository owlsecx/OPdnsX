from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import base64
import json
import os
import shutil
import tempfile

from .config import CONFIG
from .discovery import discover
from .exports import EXPORTERS
from .fs_context import Ctx, mask_secret
from .hardened_templates import _TPL_AUTH, _TPL_DNSDIST, _TPL_RECURSOR, _fill
from .rendering import render_result
from .rule_catalogue import RULES
from .scoring import audit_targets
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = ["Sup3rS3cretPgPassw0rd!x", "bindpassword-demo-1234"]

_DEMO_AUTH_WEAK = """# OPdnsX demo — deliberately insecure PowerDNS Authoritative
launch=gmysql,gpgsql,ldap
gmysql-host=10.0.0.20
gmysql-user=root
gmysql-password=pdns123
gmysql-dbname=pdns
api=yes
api-key=changeme
webserver=yes
webserver-address=0.0.0.0
webserver-allow-from=0.0.0.0/0
webserver-loglevel=detailed
webserver-print-arguments=yes
disable-axfr=no
allow-axfr-ips=0.0.0.0/0,::/0
master=yes
slave=yes
superslave=yes
dnsupdate=yes
allow-dnsupdate-from=0.0.0.0/0
setuid=root
security-poll-suffix=
version-string=full
enable-lua-records=yes
default-ksk-algorithm=rsasha1
default-ksk-size=1024
log-dns-queries=yes
allow-recursion=0.0.0.0/0
lua-prequery-script=/etc/powerdns/prequery.lua
gsqlite3-database=/var/lib/powerdns/pdns.sqlite3
ldap-host=ldap://10.0.0.30
ldap-secret=bindpassword-demo-1234
daemon=perhaps
this line is broken
version-string=PowerDNS 4.8.3
include-dir=/etc/powerdns/pdns.d
"""

_DEMO_AUTH_INC = """# drop-in: remote PostgreSQL backend
gpgsql-host=db.example.net
gpgsql-user=postgres
gpgsql-password=Sup3rS3cretPgPassw0rd!x
gpgsql-dbname=pdns
"""

_DEMO_PREQUERY = """-- demo prequery hook
function prequery(dq)
  os.execute("logger " .. dq.qname:toString())
  local f = loadstring("return 1")
  return false
end
"""

_DEMO_REC_WEAK = """# OPdnsX demo — insecure recursor.conf
local-address=0.0.0.0
allow-from=0.0.0.0/0
dnssec=off
webserver=yes
webserver-address=0.0.0.0
webserver-allow-from=0.0.0.0/0
api-key=secret
max-cache-entries=500
lua-dns-script=/etc/powerdns/recursor.lua
forward-zones=corp.example=10.0.0.2
forward-zones-recurse=.=8.8.8.8;1.1.1.1
dont-query=
edns-subnet-whitelist=0.0.0.0/0
spoof-nearmiss-max=0
max-qperq=500
quiet=no
trace=yes
allow-notify-from=0.0.0.0/0
disable-packetcache=yes
setuid=0
"""

_DEMO_REC_LUA = """-- demo recursor hook
local http = require("socket.http")
function preresolve(dq)
  local h = io.popen("hostname")
  return false
end
"""

_DEMO_REC_YAML = """# OPdnsX demo — insecure recursor.yml (Recursor 5.x)
incoming:
  listen:
    - 0.0.0.0
    - '::'
  allow_from: [0.0.0.0/0, '::/0']
dnssec:
  validation: log-fail
webservice:
  webserver: true
  address: 0.0.0.0:8082
  allow_from:
    - 0.0.0.0/0
  password: admin
  api_key: apikey
  loglevel: detailed
recursor:
  forward_zones:
    - zone: example.org
      forwarders:
        - 9.9.9.9
      recurse: true
  security_poll_suffix: ''
  version_string: PowerDNS Recursor 5.1.2
recordcache:
  max_entries: 900000000
outgoing:
  max_ns_per_resolve: 0
"""

_DEMO_DNSDIST_WEAK = """-- OPdnsX demo — insecure dnsdist
addLocal("0.0.0.0:53")
setACL({"0.0.0.0/0", "::/0"})
newServer({address="10.0.0.53"})
controlSocket("0.0.0.0:5199")
setConsoleACL("0.0.0.0/0")
webserver("0.0.0.0:8083")
setWebserverConfig({password="dnsdist", apiKey="1234", acl="0.0.0.0/0", apiRequiresAuthentication=false, apiReadWrite=true})
addTLSLocal("0.0.0.0:853", "/etc/dnsdist/cert.pem", "/etc/dnsdist/key.pem", {minTLSVersion="tls1.0"})
setSecurityPollSuffix("")
addAction(AllRule(), LogAction("/var/log/dnsdist.log"))
function maintenance() os.execute("logger tick") end
--[[ setKey("commented-out keys are ignored") ]]
"""

_DEMO_DNSDIST_DOC = """-- dnsdist instance using the documentation example key
controlSocket("127.0.0.1:5199")
setKey("MXNeLFWHUe4363BBKrY06cAsH8NWNb+Se2eXU5+Bb74=")
addAction(MaxQPSIPRule(20), DropAction())
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "/etc/powerdns/pdns.conf": [
        ("OPX-002", "placeholder api-key"), ("OPX-003", "plaintext api-key"), ("OPX-005", "API on 0.0.0.0"),
        ("OPX-006", "webserver ACL open"), ("OPX-008", "no webserver password"), ("OPX-011", "detailed log"),
        ("OPX-012", "print-arguments"), ("OPX-015", "AXFR open"), ("OPX-018", "notify open"),
        ("OPX-019", "unsigned autoprimary"), ("OPX-020", "unsigned notify"), ("OPX-021", "autosecondary"),
        ("OPX-022", "legacy master/slave"), ("OPX-023", "UPDATE open"), ("OPX-025", "dnsupdate"),
        ("OPX-026", "forward-dnsupdate"), ("OPX-027", "plaintext DB password"), ("OPX-028", "weak DB password"),
        ("OPX-030", "DB superuser"), ("OPX-031", "DB without TLS"), ("OPX-032", "LDAP without TLS"),
        ("OPX-033", "sqlite file mode"), ("OPX-035", "setuid root"), ("OPX-034", "setgid unset"),
        ("OPX-036", "no chroot"), ("OPX-037", "Lua records"), ("OPX-038", "version-string"),
        ("OPX-039", "secpoll off"), ("OPX-040", "allow-recursion"), ("OPX-041", "RSASHA1"),
        ("OPX-042", "1024-bit RSA"), ("OPX-043", "query log"), ("OPX-066", "os.execute in Lua"),
        ("OPX-067", "loadstring"), ("OPX-069", "writable Lua"), ("OPX-088", "world-writable drop-in"),
        ("OPX-089", "secrets world-readable"), ("OPX-093", "include-dir writable"), ("OPX-096", "duplicate"),
        ("OPX-097", "malformed line"), ("OPX-098", "removed setting"), ("OPX-099", "invalid boolean"),
    ],
    "/etc/powerdns/recursor.conf": [
        ("OPX-044", "open resolver"), ("OPX-047", "dnssec off"), ("OPX-005", "API on 0.0.0.0"),
        ("OPX-006", "webserver ACL open"), ("OPX-008", "no password"), ("OPX-002", "weak api-key"),
        ("OPX-052", "notify open"), ("OPX-053", "dont-query emptied"), ("OPX-054", "ECS everywhere"),
        ("OPX-055", "nearmiss off"), ("OPX-056", "max-qperq"), ("OPX-057", "tiny cache"),
        ("OPX-059", "packetcache off"), ("OPX-060", "public forwarder"), ("OPX-061", "recurse forward"),
        ("OPX-062", "root forwarded"), ("OPX-063", "trace"), ("OPX-043", "quiet=no"),
        ("OPX-035", "setuid 0"), ("OPX-066", "io.popen"), ("OPX-070", "socket.http"),
        ("OPX-098", "renamed setting"), ("OPX-089", "secrets world-readable"),
    ],
    "/etc/pdns-recursor/recursor.yml": [
        ("OPX-044", "open resolver (YAML)"), ("OPX-049", "log-fail"), ("OPX-005", "API exposed"),
        ("OPX-006", "webserver ACL open"), ("OPX-010", "weak password"), ("OPX-009", "plaintext password"),
        ("OPX-011", "detailed log"), ("OPX-002", "weak api_key"), ("OPX-061", "recurse forward"),
        ("OPX-039", "secpoll off"), ("OPX-038", "version-string"), ("OPX-058", "huge cache"),
        ("OPX-056", "max-ns-per-resolve 0"), ("OPX-064", "conf + yml"), ("OPX-034", "no setuid"),
    ],
    "/etc/dnsdist/dnsdist.conf": [
        ("OPX-071", "console without key"), ("OPX-072", "console on 0.0.0.0"), ("OPX-074", "console ACL open"),
        ("OPX-075", "webserver exposed"), ("OPX-077", "web ACL open"), ("OPX-078", "plaintext creds"),
        ("OPX-079", "weak creds"), ("OPX-080", "auth disabled"), ("OPX-081", "apiReadWrite"),
        ("OPX-082", "frontend ACL open"), ("OPX-084", "TLS 1.0"), ("OPX-083", "no rate limit"),
        ("OPX-085", "secpoll off"), ("OPX-086", "LogAction"), ("OPX-066", "os.execute"),
        ("OPX-089", "secrets world-readable"),
    ],
    "/etc/dnsdist/dnsdist-doc.conf": [("OPX-073", "documentation key")],
}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {
    "auth": ["OPX-014", "OPX-017"], "recursor": ["OPX-046", "OPX-050", "OPX-014"], "dnsdist": ["OPX-087"],
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_hash() -> str:
    salt = base64.b64encode(os.urandom(16)).decode()
    h = base64.b64encode(os.urandom(32)).decode()
    return "$scrypt$ln=10,p=1,r=8$" + salt + "$" + h

def _demo_build(tmp: Path) -> Tuple[Path, Path]:
    w, h = tmp / "weak", tmp / "hard"
    _demo_write(w / "etc/powerdns/pdns.conf", _DEMO_AUTH_WEAK, 0o644)
    _demo_write(w / "etc/powerdns/pdns.d/zz-backend.conf", _DEMO_AUTH_INC, 0o666)
    os.chmod(w / "etc/powerdns/pdns.d", 0o777)
    _demo_write(w / "etc/powerdns/prequery.lua", _DEMO_PREQUERY, 0o666)
    _demo_write(w / "var/lib/powerdns/pdns.sqlite3", "SQLite format 3\n", 0o666)
    _demo_write(w / "etc/powerdns/recursor.conf", _DEMO_REC_WEAK, 0o644)
    _demo_write(w / "etc/powerdns/recursor.lua", _DEMO_REC_LUA, 0o644)
    _demo_write(w / "etc/pdns-recursor/recursor.yml", _DEMO_REC_YAML, 0o640)
    _demo_write(w / "etc/pdns-recursor/recursor.conf", "dnssec=validate\nallow-from=10.0.0.0/8\n", 0o640)
    _demo_write(w / "etc/dnsdist/dnsdist.conf", _DEMO_DNSDIST_WEAK, 0o644)
    _demo_write(w / "etc/dnsdist/dnsdist-doc.conf", _DEMO_DNSDIST_DOC, 0o640)
    vals = {"@APIKEY@": _demo_hash(), "@WEBPW@": _demo_hash(),
            "@DDKEY@": base64.b64encode(os.urandom(32)).decode()}
    _DEMO_SECRETS.extend(vals.values())
    _demo_write(h / "etc/powerdns/pdns.conf", _fill(_TPL_AUTH, vals), 0o640)
    _demo_write(h / "etc/powerdns/recursor.yml", _fill(_TPL_RECURSOR, vals), 0o640)
    _demo_write(h / "etc/dnsdist/dnsdist.conf", _fill(_TPL_DNSDIST, vals), 0o640)
    for base in (w, h):
        for dp, _dn, _fn in os.walk(base):
            if not dp.endswith("pdns.d"):
                os.chmod(dp, 0o755 if base == w else 0o750)
    return w, h

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="opdnsx-demo-"))
    rc = 0
    n_secrets = len(_DEMO_SECRETS)
    try:
        os.chmod(tmp, 0o700)
        w, h = _demo_build(tmp)
        cw, ch = Ctx(str(w)), Ctx(str(h))
        res_w = audit_targets(discover(cw.root or w), cw)
        res_h = audit_targets(discover(ch.root or h), ch)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by = {r["target"]: r for r in res_w["reports"]}
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            r = by.get(key)
            _demo_check(r, exp, missed)
            if r and not key.endswith("-doc.conf") and r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened set (Authoritative + Recursor + dnsdist)")
        kinds = {r["kind"] for r in res_h["reports"]}
        for k in ("auth", "recursor", "dnsdist"):
            if k not in kinds:
                err("hardened " + k + " not discovered"); missed.append("hardened-missing-" + k)
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(8) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened set clean.")
    finally:
        del _DEMO_SECRETS[n_secrets:]
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
