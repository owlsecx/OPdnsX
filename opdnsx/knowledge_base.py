from __future__ import annotations

from typing import Dict, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


_WEAK_SECRETS: Set[str] = {
    "changeme", "change-me", "changethis", "secret", "secretkey", "mysecret", "password", "passw0rd",
    "admin", "pdns", "powerdns", "recursor", "dnsdist", "api", "apikey", "api-key", "test", "testing",
    "example", "default", "123456", "12345678", "letmein", "root", "toor", "geheim", "supersecret",
    "qwerty", "pdnsapikey", "my-api-key", "verysecret", "foobar",
}

# Example console key shown in the dnsdist documentation / quickstart.
_DOC_DNSDIST_KEYS: Set[str] = {"MXNeLFWHUe4363BBKrY06cAsH8NWNb+Se2eXU5+Bb74="}

_OPEN_ACL: Set[str] = {"0.0.0.0/0", "::/0", "0/0", "*", "any", "0.0.0.0", "::"}

_DEFAULT_DONT_QUERY: Tuple[str, ...] = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")

_WEAK_DNSSEC_ALGOS: Set[str] = {"rsamd5", "1", "dsa", "3", "rsasha1", "5", "dsa-nsec3-sha1", "6",
                                "rsasha1-nsec3-sha1", "7", "eccgost", "12"}
_RSA_ALGOS: Set[str] = {"rsasha1", "rsasha1-nsec3-sha1", "rsasha256", "rsasha512", "5", "7", "8", "10"}

_SUPERUSERS: Set[str] = {"root", "postgres", "sa", "admin", "mysql"}

# old name → (new name, products where it applies)
_ALIASES: Dict[str, str] = {
    "master": "primary", "slave": "secondary", "superslave": "autosecondary",
    "allow-unsigned-supermaster": "allow-unsigned-autoprimary",
    "experimental-webserver": "webserver", "experimental-webserver-address": "webserver-address",
    "experimental-webserver-port": "webserver-port", "experimental-webserver-password": "webserver-password",
    "experimental-api-key": "api-key", "experimental-json-interface": "api",
    "edns-subnet-whitelist": "edns-subnet-allow-list",
}
_LEGACY_TERMS: Set[str] = {"master", "slave", "superslave", "allow-unsigned-supermaster"}
_REMOVED: Dict[str, str] = {
    "recursor": "removed in Authoritative 4.1 (recursion dropped)",
    "allow-recursion": "removed in Authoritative 4.1 (recursion dropped)",
    "lazy-recursion": "removed in Authoritative 4.1",
    "out-of-zone-additional-processing": "removed in Authoritative 4.2",
    "experimental-json-interface": "renamed to api",
    "experimental-api-key": "renamed to api-key",
    "experimental-webserver": "renamed to webserver",
    "experimental-webserver-address": "renamed to webserver-address",
    "experimental-webserver-port": "renamed to webserver-port",
    "experimental-webserver-password": "renamed to webserver-password",
    "api-readonly": "removed in Authoritative 4.1",
    "api-logfile": "removed in Authoritative 4.1",
    "edns-subnet-whitelist": "renamed to edns-subnet-allow-list (Recursor 4.5)",
}

_BOOL_KEYS: Set[str] = {
    "api", "webserver", "disable-axfr", "dnsupdate", "primary", "secondary", "autosecondary",
    "log-dns-queries", "log-dns-details", "enable-lua-records", "webserver-print-arguments",
    "allow-unsigned-notify", "allow-unsigned-autoprimary", "quiet", "disable-packetcache",
    "forward-dnsupdate", "gmysql-ssl", "ldap-starttls", "webserver-hash-plaintext-credentials",
    "daemon", "guardian", "any-to-tcp", "serve-rfc1918",
}

# recursor.yml (Recursor 5.x) section.key → old-style setting name
_YAML_MAP: Dict[str, str] = {
    "incoming.listen": "local-address", "incoming.port": "local-port",
    "incoming.allow_from": "allow-from", "incoming.allow_from_file": "allow-from-file",
    "incoming.allow_notify_from": "allow-notify-from", "incoming.max_tcp_clients": "max-tcp-clients",
    "webservice.webserver": "webserver", "webservice.address": "webserver-address",
    "webservice.port": "webserver-port", "webservice.allow_from": "webserver-allow-from",
    "webservice.password": "webserver-password", "webservice.api_key": "api-key",
    "webservice.loglevel": "webserver-loglevel", "webservice.hash_plaintext_credentials":
    "webserver-hash-plaintext-credentials",
    "dnssec.validation": "dnssec", "dnssec.log_bogus": "dnssec-log-bogus",
    "recursor.lua_dns_script": "lua-dns-script", "recursor.lua_config_file": "lua-config-file",
    "recursor.forward_zones": "forward-zones", "recursor.forward_zones_recurse": "forward-zones-recurse",
    "recursor.forward_zones_file": "forward-zones-file", "recursor.version_string": "version-string",
    "recursor.security_poll_suffix": "security-poll-suffix", "recursor.setuid": "setuid",
    "recursor.setgid": "setgid", "recursor.chroot": "chroot", "recursor.include_dir": "include-dir",
    "recursor.spoof_nearmiss_max": "spoof-nearmiss-max", "recursor.serve_rfc1918": "serve-rfc1918",
    "recordcache.max_entries": "max-cache-entries", "packetcache.max_entries": "max-packetcache-entries",
    "packetcache.disable": "disable-packetcache", "outgoing.dont_query": "dont-query",
    "outgoing.max_qperq": "max-qperq", "outgoing.max_ns_per_resolve": "max-ns-per-resolve",
    "outgoing.edns_subnet_allow_list": "edns-subnet-allow-list",
    "logging.loglevel": "loglevel", "logging.quiet": "quiet", "logging.trace": "trace",
}

_SECRET_KEY_RE = re.compile(r"(^api-key$|password$|secret$|^ldap-secret$|-pass$)")
