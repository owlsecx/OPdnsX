from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── API & webserver (Authoritative + Recursor) ─────────────────────────────
    _rule('OPX-001', 'api', 'high', 'REST API enabled without an api-key', 'CWE-306', 'T1190',
          'api=yes is set but api-key is empty. The API is the full zone / record management plane; without a key'
          ' it is either unusable or, behind a reverse proxy that injects nothing, a misconfiguration waiting to'
          ' be "fixed" by disabling authentication.',
          'Set api-key to a long random value, ideally hashed: `pdnsutil hash-password` (4.6+) and paste the'
          ' $scrypt$ string as api-key.', 'pdns'),
    _rule('OPX-002', 'api', 'high', 'api-key is weak, short or a placeholder', 'CWE-521', 'T1110',
          'The API key is short, low-entropy or a well-known placeholder (changeme, secret, ...). Anyone who can'
          ' reach the webserver can brute-force or guess it and then create, alter or delete zones.',
          'Generate at least 32 random characters (e.g. `openssl rand -base64 32`) and store only the scrypt hash.',
          'pdns'),
    _rule('OPX-003', 'api', 'low', 'api-key stored in plaintext', 'CWE-256', 'T1552.001',
          'PowerDNS 4.6+ / Recursor 4.6+ accept a salted scrypt hash for api-key. A plaintext key leaks to anyone'
          ' who can read the configuration, backups or config-management repositories.',
          'Replace the value with the output of `pdnsutil hash-password` / `rec_control hash-password`, or set'
          ' webserver-hash-plaintext-credentials=yes.', 'pdns'),
    _rule('OPX-004', 'api', 'medium', 'Webserver listens on a non-loopback address', 'CWE-668', 'T1046',
          'The built-in webserver (statistics, metrics, optionally the API) is bound to a routable or wildcard'
          ' address and is reachable from the network.',
          'Bind webserver-address to 127.0.0.1 / ::1 and publish it, if needed, through an authenticated TLS'
          ' reverse proxy.', 'pdns'),
    _rule('OPX-005', 'api', 'high', 'REST API exposed on a network address', 'CWE-284', 'T1190',
          'The API is enabled and the webserver is bound to a non-loopback address, so the zone management plane'
          ' (and its key brute-force surface) is exposed to the network over plain HTTP.',
          'Set webserver-address=127.0.0.1, restrict webserver-allow-from and terminate TLS on a reverse proxy.',
          'pdns'),
    _rule('OPX-006', 'api', 'high', 'webserver-allow-from permits any address', 'CWE-284', 'T1190',
          'webserver-allow-from contains 0.0.0.0/0 or ::/0: every host on the Internet may talk to the webserver'
          ' and API.',
          'Restrict webserver-allow-from to the management hosts (e.g. 127.0.0.1,::1,10.0.0.10/32).', 'pdns'),
    _rule('OPX-007', 'api', 'medium', 'webserver-allow-from contains broad / public ranges', 'CWE-284', 'T1190',
          'The webserver ACL allows large or public networks rather than specific management hosts.',
          'Narrow webserver-allow-from to /32 (IPv4) or /128 (IPv6) management addresses.', 'pdns'),
    _rule('OPX-008', 'api', 'medium', 'Network-exposed webserver has no password', 'CWE-306', 'T1078',
          'webserver-password is empty while the webserver listens on the network. Statistics, configuration'
          ' dumps and metrics are readable without authentication.',
          'Set webserver-password (hashed) or keep the webserver on loopback only.', 'pdns'),
    _rule('OPX-009', 'api', 'low', 'webserver-password stored in plaintext', 'CWE-256', 'T1552.001',
          'The webserver password is stored as cleartext instead of a salted scrypt hash.',
          'Store the `pdnsutil hash-password` output, or set webserver-hash-plaintext-credentials=yes.', 'pdns'),
    _rule('OPX-010', 'api', 'medium', 'webserver-password is weak', 'CWE-521', 'T1110',
          'The webserver password is short, low-entropy or a placeholder and can be guessed online.',
          'Use a random password of at least 16 characters and store only its hash.', 'pdns'),
    _rule('OPX-011', 'api', 'medium', 'webserver-loglevel=detailed logs credentials', 'CWE-532', 'T1552',
          'With detailed logging the webserver logs full request headers and bodies, including X-API-Key and'
          ' Authorization headers, into syslog / journald.',
          'Use webserver-loglevel=normal (or none) in production.', 'pdns'),
    _rule('OPX-012', 'api', 'medium', 'webserver-print-arguments exposes the configuration', 'CWE-200', 'T1592',
          'webserver-print-arguments=yes prints every command-line / configuration setting on the webserver,'
          ' including backend passwords, to anyone able to reach it.',
          'Set webserver-print-arguments=no.', 'auth'),
    _rule('OPX-013', 'api', 'low', 'api-key and webserver-password are identical', 'CWE-521', 'T1078',
          'The same secret is used for the read-only webserver and the read-write API, so leaking the less'
          ' protected one grants full API access.',
          'Use two independent random secrets.', 'pdns'),
    _rule('OPX-014', 'api', 'pass', 'API / webserver restricted to loopback', '', 'T1190',
          'The webserver (and API) is bound to a loopback address.', '—', 'pdns'),
    # ── zone transfer, notify, autoprimary (Authoritative) ────────────────────
    _rule('OPX-015', 'xfr', 'critical', 'AXFR allowed from any address', 'CWE-200', 'T1590.002',
          'allow-axfr-ips contains 0.0.0.0/0 or ::/0 and AXFR is not disabled. Anyone can download complete'
          ' zones, enumerating every host name, internal service and mail route.',
          'Set allow-axfr-ips to the secondaries only (and require TSIG via TSIG-ALLOW-AXFR metadata), or'
          ' disable-axfr=yes on servers that are not primaries.', 'auth'),
    _rule('OPX-016', 'xfr', 'medium', 'allow-axfr-ips contains broad / public ranges', 'CWE-200', 'T1590.002',
          'Zone transfers are allowed from large or public networks rather than from named secondaries.',
          'List secondary addresses individually and enforce TSIG per zone.', 'auth'),
    _rule('OPX-017', 'xfr', 'pass', 'Zone transfers restricted', '', 'T1590.002',
          'AXFR is disabled or limited to loopback / specific secondaries.', '—', 'auth'),
    _rule('OPX-018', 'xfr', 'medium', 'Secondary accepts NOTIFY from any address', 'CWE-346', 'T1584.002',
          'secondary / slave mode is enabled and allow-notify-from is unset (default 0.0.0.0/0,::/0) or open.'
          ' Any host can trigger refresh storms and probe primaries through this server.',
          'Set allow-notify-from to the primaries\' addresses.', 'auth'),
    _rule('OPX-019', 'xfr', 'high', 'Unsigned autoprimary (supermaster) zone provisioning', 'CWE-345', 'T1584.002',
          'autosecondary / superslave is enabled while allow-unsigned-autoprimary (allow-unsigned-supermaster)'
          ' is yes (the default). Anyone spoofing a listed autoprimary NS can make this server create and serve'
          ' arbitrary zones.',
          'Set allow-unsigned-autoprimary=no and configure TSIG for autoprimaries, or disable autosecondary.',
          'auth'),
    _rule('OPX-020', 'xfr', 'low', 'Unsigned NOTIFY accepted', 'CWE-345', 'T1584.002',
          'allow-unsigned-notify=yes (default) on a secondary: NOTIFY messages are not required to carry TSIG.',
          'Set allow-unsigned-notify=no and configure TSIG for every secondary zone.', 'auth'),
    _rule('OPX-021', 'xfr', 'medium', 'Autosecondary (superslave) provisioning enabled', 'CWE-284', 'T1584.002',
          'Any configured autoprimary can create new zones on this server. Combined with a weak trust setup this'
          ' allows zone injection.',
          'Disable autosecondary unless required; restrict the autoprimaries table and require TSIG.', 'auth'),
    _rule('OPX-022', 'xfr', 'info', 'Legacy master / slave terminology', 'CWE-477', 'T1562.001',
          'master, slave, superslave and allow-unsigned-supermaster were renamed in 4.5 (primary, secondary,'
          ' autosecondary, allow-unsigned-autoprimary) and will be removed.',
          'Rename the settings to their current names.', 'auth'),
    # ── DNS UPDATE ────────────────────────────────────────────────────────────
    _rule('OPX-023', 'update', 'critical', 'DNS UPDATE allowed from any address', 'CWE-284', 'T1584.002',
          'dnsupdate=yes and allow-dnsupdate-from contains 0.0.0.0/0 or ::/0. Unless every zone carries'
          ' TSIG-ALLOW-DNSUPDATE metadata, anyone can add, change or delete records (hijacking mail / web).',
          'Restrict allow-dnsupdate-from to the update clients and require TSIG for every updatable zone.', 'auth'),
    _rule('OPX-024', 'update', 'high', 'DNS UPDATE allowed from broad / public ranges', 'CWE-284', 'T1584.002',
          'allow-dnsupdate-from includes large or public networks.',
          'List the DHCP / automation hosts individually and require TSIG.', 'auth'),
    _rule('OPX-025', 'update', 'low', 'RFC 2136 dynamic updates enabled', 'CWE-306', 'T1584.002',
          'dnsupdate=yes. Updates are authorised by source address unless TSIG-ALLOW-DNSUPDATE is set per zone.',
          'Ensure every updatable zone has TSIG-ALLOW-DNSUPDATE metadata; disable dnsupdate if unused.', 'auth'),
    _rule('OPX-026', 'update', 'low', 'DNS UPDATE forwarding to primary enabled', 'CWE-441', 'T1584.002',
          'forward-dnsupdate=yes (default): a secondary relays updates to the primary, which then sees this'
          ' server as the source address and may trust it.',
          'Set forward-dnsupdate=no unless the relaying is intended.', 'auth'),
    # ── backends ──────────────────────────────────────────────────────────────
    _rule('OPX-027', 'backend', 'medium', 'Backend credential stored in plaintext', 'CWE-260', 'T1552.001',
          'A database / LDAP backend password is written in cleartext in the configuration file.',
          'Keep the credential in a 0640 root:pdns file (include-dir), use socket / peer authentication, or a'
          ' secrets manager that renders the file at deploy time.', 'auth'),
    _rule('OPX-028', 'backend', 'high', 'Backend password is weak or default', 'CWE-521', 'T1110.001',
          'The gmysql / gpgsql / godbc password is short or a well-known default.',
          'Rotate to a long random password and restrict the DB account to the pdns schema.', 'auth'),
    _rule('OPX-029', 'backend', 'high', 'Remote database backend without password', 'CWE-306', 'T1078',
          'The backend connects to a network database host with an empty password.',
          'Configure a strong password or certificate authentication for the backend account.', 'auth'),
    _rule('OPX-030', 'backend', 'medium', 'Backend connects as a database superuser', 'CWE-250', 'T1078',
          'The backend user is root / postgres / sa. A SQL injection or credential leak yields full control of'
          ' the database server.',
          'Create a dedicated least-privilege account (SELECT/INSERT/UPDATE/DELETE on the pdns schema).', 'auth'),
    _rule('OPX-031', 'backend', 'medium', 'Remote database connection without TLS', 'CWE-319', 'T1040',
          'The backend talks to a remote MySQL / PostgreSQL host without TLS; credentials and zone data cross'
          ' the network in cleartext.',
          'gmysql: set gmysql-ssl=yes; gpgsql: add sslmode=verify-full to gpgsql-extra-connection-parameters.',
          'auth'),
    _rule('OPX-032', 'backend', 'medium', 'LDAP backend without TLS', 'CWE-319', 'T1040',
          'ldap-host uses ldap:// to a remote server without ldap-starttls; bind credentials travel in cleartext.',
          'Use ldaps:// or set ldap-starttls=yes.', 'auth'),
    _rule('OPX-033', 'backend', 'high', 'Backend database file has unsafe permissions', 'CWE-732', 'T1565.001',
          'A gsqlite3 / LMDB / BIND-backend file is world-readable or writable: local users can read or tamper'
          ' with zone data and DNSSEC private keys stored in it.',
          'chown pdns:pdns and chmod 0640 (files) / 0750 (directories).', 'auth'),
    # ── privileges & sandboxing ───────────────────────────────────────────────
    _rule('OPX-034', 'privilege', 'medium', 'No setuid / setgid — daemon may keep root', 'CWE-250', 'T1068',
          'setuid / setgid are not set. Unless the systemd unit uses User= / Group=, the daemon keeps root'
          ' privileges after binding port 53 and any memory-safety bug becomes root code execution.',
          'Set setuid=pdns and setgid=pdns (pdns-recursor for the Recursor) or confirm User= in the unit.', 'pdns'),
    _rule('OPX-035', 'privilege', 'high', 'setuid / setgid set to root', 'CWE-250', 'T1068',
          'The daemon is explicitly told to run as root / uid 0.',
          'Use the dedicated service account.', 'pdns'),
    _rule('OPX-036', 'privilege', 'low', 'No chroot configured', 'CWE-693', 'T1068',
          'chroot is not set; a compromised process sees the whole filesystem (systemd ProtectSystem= is an'
          ' acceptable alternative).',
          'Set chroot=/var/lib/powerdns (or use systemd sandboxing: ProtectSystem=strict, PrivateTmp=yes).', 'pdns'),
    _rule('OPX-037', 'lua', 'medium', 'Lua records enabled (enable-lua-records)', 'CWE-94', 'T1059.011',
          'LUA records execute code stored in zone data. Anyone able to write records (API, DNS UPDATE, DB) can'
          ' run Lua inside the authoritative server.',
          'Set enable-lua-records=no unless required; if needed, use enable-lua-records=shared and tightly'
          ' control who can write zones.', 'auth'),
    # ── disclosure / hygiene shared ───────────────────────────────────────────
    _rule('OPX-038', 'disclosure', 'low', 'version-string reveals software version', 'CWE-200', 'T1592.002',
          'version-string is unset (default full / "PowerDNS Recursor x.y") or contains a version number;'
          ' `dig CH TXT version.bind` reveals the exact release to attackers.',
          'Set version-string=anonymous (or a neutral string).', 'pdns'),
    _rule('OPX-039', 'disclosure', 'low', 'Security status polling disabled', 'CWE-1104', 'T1190',
          'security-poll-suffix is empty, so the daemon never warns about known vulnerable versions.',
          'Remove the empty override so the default secpoll.powerdns.com is used (or point it at a mirror).',
          'pdns'),
    _rule('OPX-040', 'recursion', 'high', 'Legacy recursion enabled on the Authoritative', 'CWE-406', 'T1498.002',
          'recursor= / allow-recursion= (removed in 4.1) are present. Older builds act as a recursive resolver'
          ' and, combined with broad allow-recursion, an open resolver usable for amplification.',
          'Remove recursion from the Authoritative; deploy the Recursor or dnsdist in front.', 'auth'),
    _rule('OPX-041', 'dnssec', 'medium', 'Weak default DNSSEC algorithm', 'CWE-327', 'T1557',
          'default-ksk-algorithm / default-zsk-algorithm selects RSAMD5 / DSA / RSASHA1 which are deprecated'
          ' (RFC 8624) and treated as insecure by validators.',
          'Use ecdsa256 (13) or ed25519 (15).', 'auth'),
    _rule('OPX-042', 'dnssec', 'medium', 'Short default RSA DNSSEC key size', 'CWE-326', 'T1557',
          'default-ksk-size / default-zsk-size is below 2048 bits for an RSA algorithm.',
          'Use 2048+ bit RSA, or switch to ecdsa256 / ed25519.', 'auth'),
    _rule('OPX-043', 'logging', 'low', 'Per-query logging enabled', 'CWE-532', 'T1005',
          'Every query (client IP + name) is logged (log-dns-queries=yes, quiet=no or loglevel >= 7). This'
          ' creates a privacy-sensitive data set and a disk-filling vector under load.',
          'Disable query logging in production or send it to a protected, rotated sink (dnstap / protobuf).',
          'pdns'),
    # ── Recursor ──────────────────────────────────────────────────────────────
    _rule('OPX-044', 'recursion', 'critical', 'Open resolver — allow-from permits any address', 'CWE-406',
          'T1498.002',
          'allow-from contains 0.0.0.0/0 or ::/0. The resolver answers the whole Internet and is abused for DNS'
          ' amplification DDoS and cache-poisoning attempts.',
          'Limit allow-from to your client networks (e.g. 127.0.0.0/8, 10.0.0.0/8, ::1/128).', 'recursor'),
    _rule('OPX-045', 'recursion', 'high', 'allow-from includes broad / public networks', 'CWE-406', 'T1498.002',
          'The recursor ACL includes large public prefixes.',
          'Restrict allow-from to the exact client prefixes you operate.', 'recursor'),
    _rule('OPX-046', 'recursion', 'pass', 'Recursor client ACL restricted', '', 'T1498.002',
          'allow-from is explicitly limited to private / specific networks.', '—', 'recursor'),
    _rule('OPX-047', 'dnssec', 'high', 'DNSSEC validation disabled (dnssec=off)', 'CWE-345', 'T1557',
          'The resolver never validates DNSSEC; spoofed or poisoned answers for signed zones are accepted.',
          'Set dnssec=validate (YAML: dnssec.validation: validate).', 'recursor'),
    _rule('OPX-048', 'dnssec', 'medium', 'DNSSEC processed but not enforced', 'CWE-345', 'T1557',
          'dnssec=process-no-validate / process: clients that do not set DO/AD do not get validated answers,'
          ' so bogus data is served to most stub resolvers.',
          'Set dnssec=validate.', 'recursor'),
    _rule('OPX-049', 'dnssec', 'medium', 'DNSSEC log-fail mode serves bogus answers', 'CWE-345', 'T1557',
          'dnssec=log-fail validates and logs failures but still returns the bogus data.',
          'Use log-fail only during migration; switch to dnssec=validate.', 'recursor'),
    _rule('OPX-050', 'dnssec', 'pass', 'DNSSEC validation enforced', '', 'T1557',
          'dnssec=validate.', '—', 'recursor'),
    _rule('OPX-051', 'recursion', 'low', 'Wildcard listener relies on the default ACL', 'CWE-668', 'T1046',
          'local-address binds all interfaces and allow-from is not set explicitly; protection depends on the'
          ' built-in RFC1918 default which may not match your networks.',
          'Bind specific addresses and set allow-from explicitly.', 'recursor'),
    _rule('OPX-052', 'recursion', 'medium', 'allow-notify-from open on the Recursor', 'CWE-346', 'T1499',
          'Any host can send NOTIFY to wipe cache entries for the configured zones, enabling cache-flush DoS and'
          ' assisting poisoning races.',
          'Limit allow-notify-from to the authoritative primaries.', 'recursor'),
    _rule('OPX-053', 'recursion', 'medium', 'dont-query no longer blocks internal ranges', 'CWE-918', 'T1090',
          'dont-query was emptied or no longer contains RFC1918 / loopback ranges. Malicious delegations can make'
          ' the resolver send queries to internal hosts (SSRF / DNS rebinding pivot).',
          'Restore the default dont-query list (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, ...).',
          'recursor'),
    _rule('OPX-054', 'logging', 'medium', 'EDNS Client Subnet sent for all destinations', 'CWE-359', 'T1040',
          'edns-subnet-allow-list (edns-subnet-whitelist) contains 0.0.0.0/0 or ::/0 — client subnets are leaked'
          ' to every authoritative server on the Internet.',
          'Send ECS only to the specific CDNs that need it, or not at all.', 'recursor'),
    _rule('OPX-055', 'recursion', 'low', 'Spoofing near-miss protection disabled', 'CWE-345', 'T1557',
          'spoof-nearmiss-max=0 disables detection of Kaminsky-style spoofing attempts.',
          'Leave spoof-nearmiss-max at its default (1).', 'recursor'),
    _rule('OPX-056', 'cache', 'low', 'NXNSAttack / amplification limits relaxed', 'CWE-400', 'T1498.002',
          'max-qperq is very high or max-ns-per-resolve is 0, so one client query can fan out into hundreds of'
          ' outgoing queries (NXNSAttack).',
          'Keep max-qperq at 50-60 and max-ns-per-resolve at 13 (defaults).', 'recursor'),
    _rule('OPX-057', 'cache', 'low', 'Record cache size very small', 'CWE-400', 'T1499',
          'max-cache-entries is below the configured floor; a tiny cache makes the resolver easier to overload'
          ' and increases exposure to poisoning races because entries are fetched more often.',
          'Size max-cache-entries to the workload (default 1,000,000).', 'recursor'),
    _rule('OPX-058', 'cache', 'low', 'Record cache size excessive', 'CWE-770', 'T1499',
          'max-cache-entries is above the configured ceiling; attackers can drive memory exhaustion by filling'
          ' the cache with random names.',
          'Cap max-cache-entries according to available RAM.', 'recursor'),
    _rule('OPX-059', 'cache', 'low', 'Packet cache disabled', 'CWE-400', 'T1499',
          'disable-packetcache=yes removes the cheapest DoS buffer of the resolver.',
          'Re-enable the packet cache unless debugging.', 'recursor'),
    _rule('OPX-060', 'forward', 'low', 'Forwarding to a public resolver in cleartext', 'CWE-319', 'T1040',
          'A forward zone sends queries to a public IP over plain UDP/TCP 53; queries can be observed and'
          ' answers spoofed on path.',
          'Forward to internal resolvers, use DoT forwarding (5.x) or validate with DNSSEC.', 'recursor'),
    _rule('OPX-061', 'forward', 'low', 'Recursive forwarding to external resolvers', 'CWE-345', 'T1557',
          'forward-zones-recurse delegates trust for those names to a third-party recursive resolver.',
          'Prefer forward-zones to authoritative servers; keep DNSSEC validation enabled.', 'recursor'),
    _rule('OPX-062', 'forward', 'medium', 'Root zone forwarded — all resolution delegated', 'CWE-345', 'T1557',
          'The root "." is forwarded, so every lookup is answered by the forwarder; its compromise poisons all'
          ' clients.',
          'Forward only specific internal zones; resolve the rest iteratively with DNSSEC.', 'recursor'),
    _rule('OPX-063', 'logging', 'low', 'trace=yes logs full resolution traces', 'CWE-532', 'T1005',
          'Tracing logs every resolution step and floods logs with client data.',
          'Set trace=no (use rec_control trace-regex temporarily instead).', 'recursor'),
    _rule('OPX-064', 'parser', 'low', 'Both recursor.conf and recursor.yml present', 'CWE-1188', 'T1562.001',
          'Recursor 5.x prefers recursor.yml when both exist; the old-style file is silently ignored and may'
          ' mislead reviewers.',
          'Convert with `rec_control show-yaml` and remove the obsolete file.', 'recursor'),
    _rule('OPX-065', 'recursion', 'low', 'Referenced ACL / zone file missing', 'CWE-703', 'T1562.001',
          'allow-from-file / forward-zones-file points to a file that does not exist; the daemon will fail to'
          ' start or run with an unexpected ACL.',
          'Fix the path or remove the setting.', 'recursor'),
    # ── Lua scripts (shared) ──────────────────────────────────────────────────
    _rule('OPX-066', 'lua', 'high', 'Lua code executes OS commands', 'CWE-78', 'T1059.011',
          'A Lua script / configuration uses os.execute or io.popen. Query-controlled data reaching these calls is'
          ' command injection inside the DNS daemon.',
          'Remove shell execution from DNS-path Lua; use native APIs and pre-computed data.'),
    _rule('OPX-067', 'lua', 'medium', 'Lua code loads code dynamically', 'CWE-94', 'T1059.011',
          'loadstring / load / dofile / loadfile execute code read at runtime; if that source is writable or'
          ' query-derived, an attacker gains code execution.',
          'Ship static Lua only; load trusted, root-owned files.'),
    _rule('OPX-068', 'lua', 'low', 'Lua script file missing', 'CWE-703', 'T1562.001',
          'A configured Lua script does not exist on disk.',
          'Fix the path or remove the setting.'),
    _rule('OPX-069', 'lua', 'high', 'Lua script writable by others', 'CWE-732', 'T1574',
          'A Lua script loaded by the daemon is group- or world-writable; anyone with that access gets code'
          ' execution as the DNS service.',
          'chown root:pdns and chmod 0640.'),
    _rule('OPX-070', 'lua', 'low', 'Lua code performs network or file I/O', 'CWE-918', 'T1071',
          'The script opens sockets / HTTP requests or arbitrary files, adding latency and SSRF / data-exfiltration'
          ' paths to the query path.',
          'Avoid I/O from DNS hooks; precompute data outside the daemon.'),
    # ── dnsdist ───────────────────────────────────────────────────────────────
    _rule('OPX-071', 'console', 'critical', 'dnsdist controlSocket without setKey', 'CWE-306', 'T1059',
          'A console socket is opened but no setKey() is configured; anyone reaching the port gets a Lua console'
          ' that can rewrite policy and run code.',
          'Add setKey() with a key generated by makeKey(), and bind controlSocket to 127.0.0.1.', 'dnsdist'),
    _rule('OPX-072', 'console', 'high', 'dnsdist controlSocket on a network address', 'CWE-668', 'T1021',
          'The console listens on a non-loopback address, exposing the most powerful interface to the network.',
          'Use controlSocket("127.0.0.1:5199") and SSH for remote administration.', 'dnsdist'),
    _rule('OPX-073', 'console', 'high', 'dnsdist console key weak or invalid', 'CWE-326', 'T1110',
          'setKey() is not a 32-byte base64 key from makeKey(), or is the example key from the documentation.',
          'Run makeKey() in the console and use the generated setKey() line.', 'dnsdist'),
    _rule('OPX-074', 'console', 'high', 'dnsdist console ACL open', 'CWE-284', 'T1021',
          'setConsoleACL / addConsoleACL allows 0.0.0.0/0 or ::/0.',
          'Restrict the console ACL to 127.0.0.1/32 and ::1/128.', 'dnsdist'),
    _rule('OPX-075', 'dnsdist', 'medium', 'dnsdist webserver on a network address', 'CWE-668', 'T1046',
          'The dnsdist webserver / API is bound to a non-loopback address.',
          'Bind to 127.0.0.1 and front it with an authenticated TLS proxy if remote access is needed.', 'dnsdist'),
    _rule('OPX-076', 'dnsdist', 'high', 'dnsdist webserver without password', 'CWE-306', 'T1078',
          'The webserver is enabled but no password is configured.',
          'setWebserverConfig({password=hashPassword("..."), hashPlaintextCredentials=true}).', 'dnsdist'),
    _rule('OPX-077', 'dnsdist', 'high', 'dnsdist webserver ACL open', 'CWE-284', 'T1190',
          'setWebserverConfig acl permits any address.',
          'Restrict acl to management hosts (default is 127.0.0.1, ::1).', 'dnsdist'),
    _rule('OPX-078', 'dnsdist', 'low', 'dnsdist web credentials in plaintext', 'CWE-256', 'T1552.001',
          'password / apiKey are cleartext and hashPlaintextCredentials is not true.',
          'Use hashPassword() output or set hashPlaintextCredentials=true.', 'dnsdist'),
    _rule('OPX-079', 'dnsdist', 'high', 'dnsdist web password / API key weak', 'CWE-521', 'T1110',
          'The webserver password or API key is short or a placeholder.',
          'Use long random secrets stored as hashes.', 'dnsdist'),
    _rule('OPX-080', 'dnsdist', 'high', 'dnsdist web authentication disabled', 'CWE-306', 'T1190',
          'apiRequiresAuthentication / dashboardRequiresAuthentication / statsRequireAuthentication is false.',
          'Keep authentication enabled for every endpoint.', 'dnsdist'),
    _rule('OPX-081', 'dnsdist', 'medium', 'dnsdist API read-write enabled', 'CWE-284', 'T1565',
          'apiReadWrite=true lets API clients change the running configuration and persist it to apiConfigDir.',
          'Leave apiReadWrite=false unless automation requires it, and protect the key.', 'dnsdist'),
    _rule('OPX-082', 'dnsdist', 'critical', 'dnsdist frontend ACL allows any address', 'CWE-406', 'T1498.002',
          'setACL / addACL contains 0.0.0.0/0 or ::/0: dnsdist proxies queries for the whole Internet (open'
          ' resolver / amplification relay).',
          'Restrict the ACL to client networks; public authoritative fronts should use dedicated rules.',
          'dnsdist'),
    _rule('OPX-083', 'dnsdist', 'low', 'No rate limiting / dynamic blocks configured', 'CWE-770', 'T1498',
          'No MaxQPSIPRule, dynBlockRulesGroup or addDynBlocks is configured; a single client can saturate the'
          ' backends.',
          'Add MaxQPSIPRule and a dynBlockRulesGroup() maintenance function.', 'dnsdist'),
    _rule('OPX-084', 'dnsdist', 'medium', 'DoT / DoH frontend allows TLS < 1.2', 'CWE-327', 'T1557',
          'addTLSLocal / addDOHLocal sets minTLSVersion to tls1.0 / tls1.1.',
          'Set minTLSVersion="tls1.2" (or tls1.3).', 'dnsdist'),
    _rule('OPX-085', 'dnsdist', 'low', 'dnsdist security polling disabled', 'CWE-1104', 'T1190',
          'setSecurityPollSuffix("") disables vulnerable-version notifications.',
          'Remove the override.', 'dnsdist'),
    _rule('OPX-086', 'logging', 'low', 'dnsdist logs every query', 'CWE-532', 'T1005',
          'setVerbose(true) or a LogAction on all traffic writes client data for every query.',
          'Log selectively (rules) or use protobuf / dnstap to a protected collector.', 'dnsdist'),
    _rule('OPX-087', 'console', 'pass', 'dnsdist console protected', '', 'T1021',
          'controlSocket is on loopback and a valid setKey() is present.', '—', 'dnsdist'),
    # ── permissions ───────────────────────────────────────────────────────────
    _rule('OPX-088', 'perms', 'critical', 'Configuration file is world-writable', 'CWE-732', 'T1574',
          'Any local user can rewrite the DNS configuration (e.g. add a Lua script or open the API).',
          'chown root:pdns and chmod 0640.'),
    _rule('OPX-089', 'perms', 'high', 'Configuration with secrets is world-readable', 'CWE-732', 'T1552.001',
          'The file contains API keys, passwords or console keys and is readable by every local user.',
          'chmod 0640 and owner root:<service group>.'),
    _rule('OPX-090', 'perms', 'low', 'Configuration with secrets is group-readable', 'CWE-732', 'T1552.001',
          'Secrets are readable by the owning group; acceptable only if that group is the service account.',
          'Verify the group is pdns / pdns-recursor / _dnsdist and nothing else.'),
    _rule('OPX-091', 'perms', 'medium', 'Configuration file is group-writable', 'CWE-732', 'T1574',
          'Members of the owning group can modify the DNS configuration.',
          'chmod g-w; the service account should only read its configuration.'),
    _rule('OPX-092', 'perms', 'high', 'Configuration directory is world-writable', 'CWE-732', 'T1574',
          'Anyone can replace or add files in the configuration directory (include-dir drop-ins).',
          'chmod 0755 (or 0750) and owner root.'),
    _rule('OPX-093', 'perms', 'high', 'include-dir / includeDirectory writable by others', 'CWE-732', 'T1574',
          'The drop-in directory loaded by the daemon is group- or world-writable; anyone can inject settings.',
          'chown root:root and chmod 0755.'),
    _rule('OPX-094', 'perms', 'info', 'Configuration file not owned by root', 'CWE-282', 'T1222.002',
          'The file is owned by a non-root user. If that user is the service account the daemon could rewrite'
          ' its own configuration after compromise.',
          'chown root:<service group>.'),
    _rule('OPX-095', 'perms', 'pass', 'Secret-bearing file permissions are restrictive', '', 'T1552.001',
          'Files holding secrets are not readable by other users.', '—'),
    # ── hygiene ───────────────────────────────────────────────────────────────
    _rule('OPX-096', 'parser', 'low', 'Duplicate setting (later value wins)', 'CWE-1188', 'T1562.001',
          'The same key is set more than once; only the last occurrence takes effect, which commonly hides a'
          ' hardening setting.',
          'Keep a single occurrence per key (use += in the Recursor for lists).', 'pdns'),
    _rule('OPX-097', 'parser', 'low', 'Malformed configuration line', 'CWE-1188', 'T1562.001',
          'A line could not be parsed as key=value / YAML and may be ignored or abort startup.',
          'Fix the syntax.'),
    _rule('OPX-098', 'parser', 'low', 'Deprecated or removed setting', 'CWE-477', 'T1562.001',
          'The setting was renamed or removed; newer versions ignore it or refuse to start.',
          'Migrate to the current setting name.', 'pdns'),
    _rule('OPX-099', 'parser', 'low', 'Invalid boolean value', 'CWE-1188', 'T1562.001',
          'A yes/no setting has an unrecognised value; the daemon may refuse to start or interpret it'
          ' unexpectedly.',
          'Use yes / no (true / false in YAML).', 'pdns'),
    _rule('OPX-100', 'parser', 'info', 'Configuration audited', '', 'T1518',
          'Summary of the audited configuration.', '—'),
    _rule('OPX-101', 'parser', 'info', 'Internal check error', '', 'T1518',
          'A check raised an unexpected error; other checks continued.', 'Report the issue to the maintainer.'),
    _rule('OPX-102', 'parser', 'info', 'File could not be read', '', 'T1518',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
