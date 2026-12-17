# Rollguard remediation report: flask-demo

Generated 2026-12-17T13:32:03Z by rollguard 0.2.0 (offline (recorded cache)).

> Rollguard is defensive remediation tooling. It contains no exploit code and does not attempt exploitation; 'reachable' means an import path exists, not that an attack was performed.

## Summary

| measure | value |
|---|---|
| components inventoried | 5 |
| vulnerability findings | 33 (P1 0, P2 17, P3 16, P4 0) |
| in CISA KEV | 0 |
| reachability | imported 6, indirect 15, unknown 12, not imported 0 |
| change groups planned | 3 (deferred items: 0) |
| groups kept after verification | 3 |
| groups applied, unverified | 0 |
| groups rolled back automatically | 1 |
| findings fixed (confirmed by rescan) | 25 |
| findings still open | 8 |
| new findings introduced by the changes | 0 |
| time | scan 0.21s, apply and verify 299.55s |

## Findings

| pri | score | advisory | package | version | reach | KEV | FIRST EPSS (score date) |
|---|---|---|---|---|---|---|---|
| P2 | 57 | CVE-2023-30861 | flask | 2.2.2 | imported | no | 0.0125 (2026-12-07) |
| P2 | 56 | CVE-2024-56201 | jinja2 | 3.1.2 | indirect | no | 0.0031 (2026-12-07) |
| P2 | 56 | CVE-2024-34069 | werkzeug | 2.2.2 | indirect | no | 0.0340 (2026-12-07) |
| P2 | 55 | CVE-2023-32681 | requests | 2.25.1 | imported | no | 0.0297 (2026-12-07) |
| P2 | 54 | CVE-2026-102268 | pyjwt | 1.7.1 | unknown | no | 0.0027 (2026-12-07) |
| P2 | 53 | CVE-2023-25577 | werkzeug | 2.2.2 | indirect | no | 0.0143 (2026-12-07) |
| P2 | 52 | CVE-2024-56326 | jinja2 | 3.1.2 | indirect | no | 0.0052 (2026-12-07) |
| P2 | 52 | GHSA-pxh4-856f-4h89 | pyjwt | 1.7.1 | unknown | no | n/a |
| P2 | 52 | CVE-2024-49767 | werkzeug | 2.2.2 | indirect | no | 0.0109 (2026-12-07) |
| P2 | 49 | CVE-2022-29217 | pyjwt | 1.7.1 | unknown | no | 0.0135 (2026-12-07) |
| P2 | 48 | CVE-2026-32597 | pyjwt | 1.7.1 | unknown | no | 0.0029 (2026-12-07) |
| P2 | 48 | CVE-2024-35195 | requests | 2.25.1 | imported | no | 0.0034 (2026-12-07) |
| P2 | 48 | CVE-2024-47081 | requests | 2.25.1 | imported | no | 0.0102 (2026-12-07) |
| P2 | 47 | CVE-2026-102267 | pyjwt | 1.7.1 | unknown | no | 0.0016 (2026-12-07) |
| P2 | 47 | CVE-2026-48526 | pyjwt | 1.7.1 | unknown | no | 0.0043 (2026-12-07) |
| P2 | 45 | CVE-2025-45768 | pyjwt | 1.7.1 | unknown | no | 0.0019 (2026-12-07) |
| P2 | 45 | CVE-2023-46136 | werkzeug | 2.2.2 | indirect | no | 0.0129 (2026-12-07) |
| P3 | 43 | CVE-2026-27205 | flask | 2.2.2 | imported | no | 0.0040 (2026-12-07) |
| P3 | 43 | CVE-2024-22195 | jinja2 | 3.1.2 | indirect | no | 0.0089 (2026-12-07) |
| P3 | 43 | CVE-2024-34064 | jinja2 | 3.1.2 | indirect | no | 0.0098 (2026-12-07) |
| P3 | 43 | CVE-2025-27516 | jinja2 | 3.1.2 | indirect | no | 0.0051 (2026-12-07) |
| P3 | 43 | CVE-2026-25645 | requests | 2.25.1 | imported | no | 0.0031 (2026-12-07) |
| P3 | 43 | CVE-2024-49766 | werkzeug | 2.2.2 | indirect | no | 0.0078 (2026-12-07) |
| P3 | 43 | CVE-2025-66221 | werkzeug | 2.2.2 | indirect | no | 0.0055 (2026-12-07) |
| P3 | 43 | CVE-2026-102598 | werkzeug | 2.2.2 | indirect | no | 0.0037 (2026-12-07) |
| P3 | 42 | CVE-2026-21860 | werkzeug | 2.2.2 | indirect | no | 0.0047 (2026-12-07) |
| P3 | 42 | CVE-2026-27199 | werkzeug | 2.2.2 | indirect | no | 0.0062 (2026-12-07) |
| P3 | 39 | CVE-2026-101917 | pyjwt | 1.7.1 | unknown | no | 0.0043 (2026-12-07) |
| P3 | 37 | CVE-2026-102269 | pyjwt | 1.7.1 | unknown | no | 0.0022 (2026-12-07) |
| P3 | 35 | CVE-2026-102270 | pyjwt | 1.7.1 | unknown | no | 0.0021 (2026-12-07) |
| P3 | 34 | CVE-2026-48522 | pyjwt | 1.7.1 | unknown | no | 0.0021 (2026-12-07) |
| P3 | 32 | CVE-2026-48524 | pyjwt | 1.7.1 | unknown | no | 0.0040 (2026-12-07) |
| P3 | 31 | CVE-2023-23934 | werkzeug | 2.2.2 | indirect | no | 0.0052 (2026-12-07) |

<details><summary>Why each finding scored what it did</summary>

**CVE-2023-30861** in flask 2.2.2: Flask vulnerable to possible disclosure of permanent session cookie due to missing Vary: Cookie header
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.25% chance of exploitation activity in the next 30 days (higher than 70% of all scored CVEs), 2.2 of 35 points.
- Reachability (imported): imported by first-party code at app.py:2, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 57/100, P2: fix in this cycle.

**CVE-2024-56201** in jinja2 3.1.2: Jinja has a sandbox breakout through malicious filenames
- Severity: CVSS base 8.8 (High) computed from CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H, 35 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.31% chance of exploitation activity in the next 30 days (higher than 25% of all scored CVEs), 0.5 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 56/100, P2: fix in this cycle.

**CVE-2024-34069** in werkzeug 2.2.2: Werkzeug debugger vulnerable to remote execution when interacting with attacker controlled domain
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 3.40% chance of exploitation activity in the next 30 days (higher than 89% of all scored CVEs), 5.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 56/100, P2: fix in this cycle.

**CVE-2023-32681** in requests 2.25.1: Unintended leak of Proxy-Authorization header in requests
- Severity: CVSS base 6.1 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N, 24 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.97% chance of exploitation activity in the next 30 days (higher than 88% of all scored CVEs), 5.2 of 35 points.
- Reachability (imported): imported by first-party code at app.py:3, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 55/100, P2: fix in this cycle.

**CVE-2026-102268** in pyjwt 1.7.1: PyJWT: Asymmetric-PEM detection bypass: whitespace/line-ending-mutated public keys skip the HS/asymmetric confusion guard
- Severity: CVSS base 9.1 (Critical) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N, 36 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.27% chance of exploitation activity in the next 30 days (higher than 20% of all scored CVEs), 0.5 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 54/100, P2: fix in this cycle.

**CVE-2023-25577** in werkzeug 2.2.2: High resource usage when parsing multipart form data with many fields
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.43% chance of exploitation activity in the next 30 days (higher than 74% of all scored CVEs), 2.5 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 53/100, P2: fix in this cycle.

**CVE-2024-56326** in jinja2 3.1.2: Jinja has a sandbox breakout through indirect reference to format method
- Severity: CVSS base 7.8 (High) computed from CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H, 31 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.52% chance of exploitation activity in the next 30 days (higher than 46% of all scored CVEs), 0.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 52/100, P2: fix in this cycle.

**GHSA-pxh4-856f-4h89** in pyjwt 1.7.1: PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV and no EPSS score (no CVE id, or EPSS unavailable), given a neutral 5 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 52/100, P2: fix in this cycle.

**CVE-2024-49767** in werkzeug 2.2.2: Werkzeug possible resource exhaustion when parsing file data in forms
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.09% chance of exploitation activity in the next 30 days (higher than 67% of all scored CVEs), 1.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 52/100, P2: fix in this cycle.

**CVE-2022-29217** in pyjwt 1.7.1: Key confusion through non-blocklisted public key formats
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.35% chance of exploitation activity in the next 30 days (higher than 73% of all scored CVEs), 2.4 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 49/100, P2: fix in this cycle.

**CVE-2026-32597** in pyjwt 1.7.1: PyJWT accepts unknown `crit` header extensions
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.29% chance of exploitation activity in the next 30 days (higher than 24% of all scored CVEs), 0.5 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 48/100, P2: fix in this cycle.

**CVE-2024-35195** in requests 2.25.1: Requests `Session` object does not verify requests after making first request with verify=False
- Severity: CVSS base 5.6 (Medium) computed from CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N, 22 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.34% chance of exploitation activity in the next 30 days (higher than 29% of all scored CVEs), 0.6 of 35 points.
- Reachability (imported): imported by first-party code at app.py:3, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 48/100, P2: fix in this cycle.

**CVE-2024-47081** in requests 2.25.1: Requests vulnerable to .netrc credentials leak via malicious URLs
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.02% chance of exploitation activity in the next 30 days (higher than 65% of all scored CVEs), 1.8 of 35 points.
- Reachability (imported): imported by first-party code at app.py:3, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 48/100, P2: fix in this cycle.

**CVE-2026-102267** in pyjwt 1.7.1: PyJWT: PyJWKClient follows redirects when fetching JWKS
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.16% chance of exploitation activity in the next 30 days (higher than 5% of all scored CVEs), 0.3 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 47/100, P2: fix in this cycle.

**CVE-2026-48526** in pyjwt 1.7.1: PyJWT: Public-key JWK accepted as HMAC secret enables forged HS256 tokens when mixed families are allowed
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.43% chance of exploitation activity in the next 30 days (higher than 39% of all scored CVEs), 0.7 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 47/100, P2: fix in this cycle.

**CVE-2025-45768** in pyjwt 1.7.1: pyjwt v2.10.1 was discovered to contain weak encryption. NOTE: this is disputed by the Supplier because the key length is chosen by the appl
- Severity: CVSS base 7.0 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:H, 28 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.19% chance of exploitation activity in the next 30 days (higher than 10% of all scored CVEs), 0.3 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 45/100, P2: fix in this cycle.

**CVE-2023-46136** in werkzeug 2.2.2: Werkzeug DoS: High resource usage when parsing multipart/form-data containing a large part with CR/LF character at the beginning
- Severity: CVSS base 5.7 (Medium) computed from CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H, 23 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.29% chance of exploitation activity in the next 30 days (higher than 71% of all scored CVEs), 2.3 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 45/100, P2: fix in this cycle.

**CVE-2026-27205** in flask 2.2.2: Flask session does not add `Vary: Cookie` header when accessed in some ways
- Severity: CVSS base 4.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N, 17 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.40% chance of exploitation activity in the next 30 days (higher than 37% of all scored CVEs), 0.7 of 35 points.
- Reachability (imported): imported by first-party code at app.py:2, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 43/100, P3: schedule.

**CVE-2024-22195** in jinja2 3.1.2: Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
- Severity: CVSS base 5.4 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N, 22 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.89% chance of exploitation activity in the next 30 days (higher than 61% of all scored CVEs), 1.6 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 43/100, P3: schedule.

**CVE-2024-34064** in jinja2 3.1.2: Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
- Severity: CVSS base 5.4 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N, 22 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.98% chance of exploitation activity in the next 30 days (higher than 63% of all scored CVEs), 1.7 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 43/100, P3: schedule.

**CVE-2025-27516** in jinja2 3.1.2: Jinja2 vulnerable to sandbox breakout through attr filter selecting format method
- Severity: advisory label MODERATE (CVSS 4.0 vector present, not scored in phase 1), treated as 5.5 (Medium), 22 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.51% chance of exploitation activity in the next 30 days (higher than 45% of all scored CVEs), 0.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 43/100, P3: schedule.

**CVE-2026-25645** in requests 2.25.1: Requests has Insecure Temp File Reuse in its extract_zipped_paths() utility function
- Severity: CVSS base 4.4 (Medium) computed from CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:H/A:N, 18 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.31% chance of exploitation activity in the next 30 days (higher than 25% of all scored CVEs), 0.5 of 35 points.
- Reachability (imported): imported by first-party code at app.py:3, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 43/100, P3: schedule.

**CVE-2024-49766** in werkzeug 2.2.2: Werkzeug safe_join not safe on Windows
- Severity: advisory label MODERATE (CVSS 4.0 vector present, not scored in phase 1), treated as 5.5 (Medium), 22 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.78% chance of exploitation activity in the next 30 days (higher than 57% of all scored CVEs), 1.4 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 43/100, P3: schedule.

**CVE-2025-66221** in werkzeug 2.2.2: Werkzeug safe_join() allows Windows special device names
- Severity: advisory label MODERATE (CVSS 4.0 vector present, not scored in phase 1), treated as 5.5 (Medium), 22 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.55% chance of exploitation activity in the next 30 days (higher than 47% of all scored CVEs), 1.0 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 43/100, P3: schedule.

**CVE-2026-102598** in werkzeug 2.2.2: Werkzeug safe_join() allows Windows special device names
- Severity: advisory label MODERATE (CVSS 4.0 vector present, not scored in phase 1), treated as 5.5 (Medium), 22 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.37% chance of exploitation activity in the next 30 days (higher than 33% of all scored CVEs), 0.6 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 43/100, P3: schedule.

**CVE-2026-21860** in werkzeug 2.2.2: Werkzeug safe_join() allows Windows special device names with compound extensions
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.47% chance of exploitation activity in the next 30 days (higher than 43% of all scored CVEs), 0.8 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 42/100, P3: schedule.

**CVE-2026-27199** in werkzeug 2.2.2: Werkzeug safe_join() allows Windows special device names
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.62% chance of exploitation activity in the next 30 days (higher than 51% of all scored CVEs), 1.1 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 42/100, P3: schedule.

**CVE-2026-101917** in pyjwt 1.7.1: PyJWT: PyJWKClient still amplifies unauthenticated JWKS fetches on unknown kid values (incomplete fix of CVE-2026-48524)
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.43% chance of exploitation activity in the next 30 days (higher than 39% of all scored CVEs), 0.7 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 39/100, P3: schedule.

**CVE-2026-102269** in pyjwt 1.7.1: PyJWT: Non-canonical signature segments enable raw-token revocation bypass
- Severity: CVSS base 4.8 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N, 19 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.22% chance of exploitation activity in the next 30 days (higher than 14% of all scored CVEs), 0.4 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 37/100, P3: schedule.

**CVE-2026-102270** in pyjwt 1.7.1: PyJWT: ReDoS vulnerability when calling the `is_pem_format` function.
- Severity: CVSS base 4.4 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:N/A:H, 18 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.21% chance of exploitation activity in the next 30 days (higher than 12% of all scored CVEs), 0.4 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 35/100, P3: schedule.

**CVE-2026-48522** in pyjwt 1.7.1: PyJWT is a JSON Web Token implementation in Python. Prior to 2.13.0, PyJWKClient passes its uri argument directly to urllib.request.urlopen(
- Severity: CVSS base 4.2 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N, 17 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.21% chance of exploitation activity in the next 30 days (higher than 12% of all scored CVEs), 0.4 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 34/100, P3: schedule.

**CVE-2026-48524** in pyjwt 1.7.1: PyJWT is a JSON Web Token implementation in Python. Prior to 2.13.0, PyJWKClient.get_signing_key() forces a fresh HTTP request to the JWKS e
- Severity: CVSS base 3.7 (Low) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L, 15 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.40% chance of exploitation activity in the next 30 days (higher than 36% of all scored CVEs), 0.7 of 35 points.
- Reachability (unknown): import use could not be established: pyjwt is declared as a runtime dependency, and a library the code imports can load it for an optional feature without the code naming it, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 32/100, P3: schedule.

**CVE-2023-23934** in werkzeug 2.2.2: Incorrect parsing of nameless cookies leads to __Host- cookies bypass
- Severity: CVSS base 2.6 (Low) computed from CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N, 10 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.52% chance of exploitation activity in the next 30 days (higher than 46% of all scored CVEs), 0.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 31/100, P3: schedule.

</details>

## Changes

Workspace: git, branch `rollguard/remediate-20261217-072652`.

Baseline before any change: install passed (32.9s), tests passed (8.89s), behaviour passed (10.7s).

### G1 [low] patch/minor bumps in requirements.txt: KEPT

- jinja2 3.1.2 -> 3.1.6 (patch): clears 5, leaves 0. lowest version clean of every known advisory for this package.
- requests 2.25.1 -> 2.33.0 (minor): clears 4, leaves 0. lowest version clean of every known advisory for this package.
- install: passed in 16.15s (exit 0: python -m pip install -q --disable-pip-version-check)
- tests: passed in 3.2s (exit 0: python -m unittest discover -s tests)
- behaviour: passed in 4.19s (exit 0)

```diff
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,7 +1,7 @@
 # Pinned on purpose: these are old releases with published advisories.
 flask==2.2.2
 werkzeug==2.2.2
-jinja2==3.1.2
-requests==2.25.1
+jinja2==3.1.6
+requests==2.33.0
 # left over from an auth experiment, nothing imports it any more
 pyjwt==1.7.1
```

### G2 [risky] major upgrade flask 2.2.2 -> 3.1.3 + werkzeug 2.2.2 -> 3.1.9 (coupled: flask 3.1.3 requires werkzeug>=3.1.0): ROLLED BACK

- flask 2.2.2 -> 3.1.3 (major): clears 2, leaves 0. lowest version clean of every known advisory for this package.
- werkzeug 2.2.2 -> 3.1.9 (major): clears 10, leaves 0. lowest version clean of every known advisory for this package.
- resolve: passed in 11.91s (exit 0: python -m pip install --dry-run -q)
- install: passed in 22.45s (exit 0: python -m pip install -q --disable-pip-version-check)
- tests: FAILED in 3.52s (exit 1: python -m unittest discover -s tests)
- Rolled back because tests failed: exit 1: python -m unittest discover -s tests.

```text
E
======================================================================
ERROR: tests.test_app (unittest.loader._FailedTest.tests.test_app)
----------------------------------------------------------------------
ImportError: Failed to import test module: tests.test_app
Traceback (most recent call last):
  File "~\AppData\Local\Programs\Python\Python313\Lib\unittest\loader.py", line 396, in _find_test_path
    module = self._get_module_from_name(name)
  File "~\AppData\Local\Programs\Python\Python313\Lib\unittest\loader.py", line 339, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "<workspace>\tests\test_app.py", line 3, in <module>
    from app import app, upstream_request
  File "<workspace>\app.py", line 2, in <module>
    from flask import Flask, Markup, jsonify, render_template_string, request
ImportError: cannot import name 'Markup' from 'flask' (<workspace>\.rollguard-venv\Lib\site-packages\flask\__init__.py)


----------------------------------------------------------------------
Ran 1 test in 0.000s

FAILED (errors=1)
```

```diff
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,6 +1,6 @@
 # Pinned on purpose: these are old releases with published advisories.
-flask==2.2.2
-werkzeug==2.2.2
+flask==3.1.3
+werkzeug==3.1.9
 jinja2==3.1.6
 requests==2.33.0
 # left over from an auth experiment, nothing imports it any more
```

### G2b [low] fallback flask 2.2.2 -> 2.2.5 + werkzeug 2.2.2 -> 2.3.8: KEPT

- flask 2.2.2 -> 2.2.5 (patch): clears 1, leaves 1. best fix inside the 2.x line, used if the major upgrade fails.
  - partial fix: 2.2.5 still has GHSA-68rp-wp8r-4726; the next version that clears it is 3.1.3 (major from 2.2.2); not chosen because it is a major upgrade, which is planned as its own risky group or deferred by policy.
- werkzeug 2.2.2 -> 2.3.8 (minor): clears 3, leaves 7. best fix inside the 2.x line, used if the major upgrade fails.
  - partial fix: 2.3.8 still has GHSA-29vq-49wr-vm6x, GHSA-2g68-c3qc-8985, GHSA-87hc-h4r5-73f7, GHSA-f9vj-2wh5-fj8j, GHSA-g6x2-hccm-hh4m, GHSA-hgf8-39gv-g3f2, GHSA-q34m-jh98-gwm2; the next version that clears them is 3.1.9 (major from 2.2.2); not chosen because it is a major upgrade, which is planned as its own risky group or deferred by policy.
- install: passed in 18.69s (exit 0: python -m pip install -q --disable-pip-version-check)
- tests: passed in 4.39s (exit 0: python -m unittest discover -s tests)
- behaviour: passed in 5.44s (exit 0)

```diff
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,6 +1,6 @@
 # Pinned on purpose: these are old releases with published advisories.
-flask==2.2.2
-werkzeug==2.2.2
+flask==2.2.5
+werkzeug==2.3.8
 jinja2==3.1.6
 requests==2.33.0
 # left over from an auth experiment, nothing imports it any more
```

### G3 [risky] major upgrade pyjwt 1.7.1 -> 2.15.0: KEPT

- pyjwt 1.7.1 -> 2.15.0 (major): clears 12, leaves 0. lowest version clean of every known advisory for this package; a major upgrade, planned because the import scan could not show the package unused.
- install: passed in 10.65s (exit 0: python -m pip install -q --disable-pip-version-check)
- tests: passed in 5.55s (exit 0: python -m unittest discover -s tests)
- behaviour: passed in 7.66s (exit 0)

```diff
--- a/requirements.txt
+++ b/requirements.txt
@@ -4,4 +4,4 @@
 jinja2==3.1.6
 requests==2.33.0
 # left over from an auth experiment, nothing imports it any more
-pyjwt==1.7.1
+pyjwt==2.15.0
```

## Still open after remediation

- P2 CVE-2024-34069 werkzeug 2.3.8 (reach: unknown)
- P2 CVE-2024-49767 werkzeug 2.3.8 (reach: unknown)
- P2 CVE-2026-27205 flask 2.2.5 (reach: imported)
- P3 CVE-2024-49766 werkzeug 2.3.8 (reach: unknown)
- P3 CVE-2025-66221 werkzeug 2.3.8 (reach: unknown)
- P3 CVE-2026-102598 werkzeug 2.3.8 (reach: unknown)
- P3 CVE-2026-21860 werkzeug 2.3.8 (reach: unknown)
- P3 CVE-2026-27199 werkzeug 2.3.8 (reach: unknown)

## Partial fixes

These upgrades were kept but do not clear every advisory of their package. The advisories named here are still open and are in the list above.

| package | now at | still open | next version that clears them | why it was not chosen |
|---|---|---|---|---|
| flask | 2.2.5 (from 2.2.2, G2b) | GHSA-68rp-wp8r-4726 | 3.1.3 (major) | it is a major upgrade, which is planned as its own risky group or deferred by policy |
| werkzeug | 2.3.8 (from 2.2.2, G2b) | GHSA-29vq-49wr-vm6x, GHSA-2g68-c3qc-8985, GHSA-87hc-h4r5-73f7, GHSA-f9vj-2wh5-fj8j, GHSA-g6x2-hccm-hh4m, GHSA-hgf8-39gv-g3f2, GHSA-q34m-jh98-gwm2 | 3.1.9 (major) | it is a major upgrade, which is planned as its own risky group or deferred by policy |

## Scan scope

Every manifest found below the project root was scanned; no directory was left out.

## Data sources and caveats

- CISA KEV catalog 2026.12.04 (1814 entries)

## Method

Scores add CVSS severity (40), exploitation evidence from CISA KEV or FIRST EPSS (35), an import-level reachability hint (15) and exposure from rollguard.json (10); no import path halves the total. Every change was made in a separate workspace, verified with the project's own tests, a container smoke check where a Dockerfile exists, and a behaviour diff where configured. Failed groups were rolled back automatically; a failed group of several packages was then retried in halves and one package at a time, within a retry budget, keeping what passed and naming what failed. A group marked applied, unverified passed those steps without any of them exercising the changed file; it is not counted as kept. OpenVEX statements are in vex.openvex.json.
