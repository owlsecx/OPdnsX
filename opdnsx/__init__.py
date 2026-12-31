# OPdnsX — PowerDNS Configuration Hardening Auditor
# Audits PowerDNS off disk and read-only across the Authoritative
# server (pdns.conf), the Recursor (recursor.conf / recursor.yml) and
# dnsdist (dnsdist.conf, Lua). A YAML-lite parser and static Lua
# helpers build a per-daemon document model (following include-dir),
# then check API exposure, AXFR / DNS UPDATE, DNSSEC, ACLs / allow-from,
# backend credentials, webserver / control sockets, secrets and file
# ownership & permissions — mapping findings to CWE and MITRE ATT&CK
# with a score, an A–F grade, hardened templates and TXT / MD / JSON /
# CSV / SARIF export. Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
