from __future__ import annotations

from typing import Dict, Optional, Tuple
import re
import textwrap

from .finding_model import CATEGORIES, _PROD_LABEL
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


_TPL_AUTH = """# OPdnsX hardened PowerDNS Authoritative baseline — pdns.conf
# Owner root:pdns, mode 0640. Replace the @...@ placeholders.
setuid=pdns
setgid=pdns
chroot=/var/lib/powerdns
launch=lmdb
lmdb-filename=/var/lib/powerdns/pdns.lmdb
local-address=192.0.2.53, 2001:db8::53
primary=yes
secondary=no
autosecondary=no
disable-axfr=no
allow-axfr-ips=192.0.2.54/32, 2001:db8::54/128
also-notify=192.0.2.54
dnsupdate=no
api=yes
api-key=@APIKEY@
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1,::1
webserver-password=@WEBPW@
webserver-loglevel=normal
webserver-print-arguments=no
version-string=anonymous
enable-lua-records=no
default-ksk-algorithm=ecdsa256
default-zsk-algorithm=ecdsa256
log-dns-queries=no
loglevel=4
"""

_TPL_RECURSOR = """# OPdnsX hardened PowerDNS Recursor 5.x baseline — recursor.yml
# Owner root:pdns-recursor, mode 0640. Replace the @...@ placeholders.
incoming:
  listen:
    - 10.0.0.53
    - 127.0.0.1
  allow_from:
    - 127.0.0.0/8
    - 10.0.0.0/8
    - '::1/128'
dnssec:
  validation: validate
webservice:
  webserver: true
  address: 127.0.0.1
  port: 8082
  allow_from:
    - 127.0.0.1
    - '::1'
  password: '@WEBPW@'
  api_key: '@APIKEY@'
  loglevel: normal
recursor:
  setuid: pdns-recursor
  setgid: pdns-recursor
  chroot: /var/lib/pdns-recursor
  version_string: anonymous
  forward_zones:
    - zone: corp.example
      forwarders:
        - 10.0.0.2
recordcache:
  max_entries: 1000000
logging:
  quiet: true
"""

_TPL_DNSDIST = """-- OPdnsX hardened dnsdist baseline — dnsdist.conf
-- Owner root:_dnsdist, mode 0640. Generate the key with makeKey(), hashes with hashPassword().
addLocal("10.0.0.53:53")
setACL({"10.0.0.0/8", "127.0.0.0/8"})
newServer({address="10.0.0.54:53", name="rec1"})
controlSocket("127.0.0.1:5199")
setConsoleACL("127.0.0.1/32")
setKey("@DDKEY@")
webserver("127.0.0.1:8083")
setWebserverConfig({password="@WEBPW@", apiKey="@APIKEY@", acl="127.0.0.1/32, ::1/128", hashPlaintextCredentials=true})
addTLSLocal("10.0.0.53:853", "/etc/dnsdist/tls/cert.pem", "/etc/dnsdist/tls/key.pem", {minTLSVersion="tls1.2"})
addAction(MaxQPSIPRule(50), DropAction())
local dbr = dynBlockRulesGroup()
dbr:setQueryRate(100, 10, "Exceeded query rate", 60)
function maintenance() dbr:apply() end
"""

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "auth":     ("pdns.conf", _TPL_AUTH),
    "recursor": ("recursor.yml", _TPL_RECURSOR),
    "dnsdist":  ("dnsdist.conf", _TPL_DNSDIST),
}

_TPL_PLACEHOLDERS: Dict[str, str] = {
    "@APIKEY@": "$scrypt$ln=10,p=1,r=8$REPLACE_SALT$REPLACE_HASH_FROM_pdnsutil_hash-password",
    "@WEBPW@": "$scrypt$ln=10,p=1,r=8$REPLACE_SALT$REPLACE_HASH_FROM_hash-password",
    "@DDKEY@": "REPLACE_WITH_makeKey()_OUTPUT",
}

def _fill(text: str, values: Dict[str, str]) -> str:
    for k, v in values.items():
        text = text.replace(k, v)
    return text

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return _fill(HARDENED_TEMPLATES[which][1], _TPL_PLACEHOLDERS)
    return "\n".join(_fill(HARDENED_TEMPLATES[k][1], _TPL_PLACEHOLDERS) for k in ("auth", "recursor", "dnsdist"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OPX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + _PROD_LABEL.get(r["product"], r["product"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
