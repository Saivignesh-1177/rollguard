# Rollguard remediation report: flask-demo

Generated 2026-12-07T17:45:08Z by rollguard 0.1.0 (online).

> Rollguard is defensive remediation tooling. It contains no exploit code and does not attempt exploitation; 'reachable' means an import path exists, not that an attack was performed.

## Summary

| measure | value |
|---|---|
| components inventoried | 5 |
| vulnerability findings | 33 (P1 0, P2 10, P3 11, P4 12) |
| in CISA KEV | 0 |
| reachability | imported 6, indirect 15, unknown 0, not imported 12 |
| change groups planned | 2 (deferred items: 1) |
| groups kept after verification | 2 |
| groups rolled back automatically | 1 |
| findings fixed (confirmed by rescan) | 13 |
| findings remaining | 20 |
| new findings introduced by the changes | 0 |
| time | scan 31.5s, apply and verify 53.68s |

## Findings

| pri | score | advisory | package | version | reach | KEV | FIRST EPSS (score date) |
|---|---|---|---|---|---|---|---|
| P2 | 57 | CVE-2023-30861 | flask | 2.2.2 | imported | no | 0.0125 (2026-12-07) |
| P2 | 56 | CVE-2024-56201 | jinja2 | 3.1.2 | indirect | no | 0.0031 (2026-12-07) |
| P2 | 56 | CVE-2024-34069 | werkzeug | 2.2.2 | indirect | no | 0.0340 (2026-12-07) |
| P2 | 55 | CVE-2023-32681 | requests | 2.25.1 | imported | no | 0.0297 (2026-12-07) |
| P2 | 53 | CVE-2023-25577 | werkzeug | 2.2.2 | indirect | no | 0.0143 (2026-12-07) |
| P2 | 52 | CVE-2024-56326 | jinja2 | 3.1.2 | indirect | no | 0.0052 (2026-12-07) |
| P2 | 52 | CVE-2024-49767 | werkzeug | 2.2.2 | indirect | no | 0.0109 (2026-12-07) |
| P2 | 48 | CVE-2024-35195 | requests | 2.25.1 | imported | no | 0.0034 (2026-12-07) |
| P2 | 48 | CVE-2024-47081 | requests | 2.25.1 | imported | no | 0.0102 (2026-12-07) |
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
| P3 | 31 | CVE-2023-23934 | werkzeug | 2.2.2 | indirect | no | 0.0052 (2026-12-07) |
| P4 | 23 | CVE-2026-102268 | pyjwt | 1.7.1 | not-imported | no | 0.0027 (2026-12-07) |
| P4 | 22 | GHSA-pxh4-856f-4h89 | pyjwt | 1.7.1 | not-imported | no | n/a |
| P4 | 21 | CVE-2022-29217 | pyjwt | 1.7.1 | not-imported | no | 0.0135 (2026-12-07) |
| P4 | 20 | CVE-2026-102267 | pyjwt | 1.7.1 | not-imported | no | 0.0016 (2026-12-07) |
| P4 | 20 | CVE-2026-32597 | pyjwt | 1.7.1 | not-imported | no | 0.0029 (2026-12-07) |
| P4 | 20 | CVE-2026-48526 | pyjwt | 1.7.1 | not-imported | no | 0.0043 (2026-12-07) |
| P4 | 19 | CVE-2025-45768 | pyjwt | 1.7.1 | not-imported | no | 0.0019 (2026-12-07) |
| P4 | 16 | CVE-2026-101917 | pyjwt | 1.7.1 | not-imported | no | 0.0043 (2026-12-07) |
| P4 | 15 | CVE-2026-102269 | pyjwt | 1.7.1 | not-imported | no | 0.0022 (2026-12-07) |
| P4 | 14 | CVE-2026-102270 | pyjwt | 1.7.1 | not-imported | no | 0.0021 (2026-12-07) |
| P4 | 14 | CVE-2026-48522 | pyjwt | 1.7.1 | not-imported | no | 0.0021 (2026-12-07) |
| P4 | 13 | CVE-2026-48524 | pyjwt | 1.7.1 | not-imported | no | 0.0040 (2026-12-07) |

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

**CVE-2024-49767** in werkzeug 2.2.2: Werkzeug possible resource exhaustion when parsing file data in forms
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.09% chance of exploitation activity in the next 30 days (higher than 67% of all scored CVEs), 1.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 52/100, P2: fix in this cycle.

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

**CVE-2023-23934** in werkzeug 2.2.2: Incorrect parsing of nameless cookies leads to __Host- cookies bypass
- Severity: CVSS base 2.6 (Low) computed from CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N, 10 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.52% chance of exploitation activity in the next 30 days (higher than 46% of all scored CVEs), 0.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'flask' is imported at app.py:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 31/100, P3: schedule.

**CVE-2026-102268** in pyjwt 1.7.1: PyJWT: Asymmetric-PEM detection bypass: whitespace/line-ending-mutated public keys skip the HS/asymmetric confusion guard
- Severity: CVSS base 9.1 (Critical) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N, 36 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.27% chance of exploitation activity in the next 30 days (higher than 20% of all scored CVEs), 0.5 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 23/100, P4: track.

**GHSA-pxh4-856f-4h89** in pyjwt 1.7.1: PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV and no EPSS score (no CVE id, or EPSS unavailable), given a neutral 5 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 22/100, P4: track.

**CVE-2022-29217** in pyjwt 1.7.1: Key confusion through non-blocklisted public key formats
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.35% chance of exploitation activity in the next 30 days (higher than 73% of all scored CVEs), 2.4 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 21/100, P4: track.

**CVE-2026-102267** in pyjwt 1.7.1: PyJWT: PyJWKClient follows redirects when fetching JWKS
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.16% chance of exploitation activity in the next 30 days (higher than 5% of all scored CVEs), 0.3 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 20/100, P4: track.

**CVE-2026-32597** in pyjwt 1.7.1: PyJWT accepts unknown `crit` header extensions
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.29% chance of exploitation activity in the next 30 days (higher than 24% of all scored CVEs), 0.5 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 20/100, P4: track.

**CVE-2026-48526** in pyjwt 1.7.1: PyJWT: Public-key JWK accepted as HMAC secret enables forged HS256 tokens when mixed families are allowed
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.43% chance of exploitation activity in the next 30 days (higher than 39% of all scored CVEs), 0.7 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 20/100, P4: track.

**CVE-2025-45768** in pyjwt 1.7.1: pyjwt v2.10.1 was discovered to contain weak encryption. NOTE: this is disputed by the Supplier because the key length is chosen by the appl
- Severity: CVSS base 7.0 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:H, 28 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.19% chance of exploitation activity in the next 30 days (higher than 10% of all scored CVEs), 0.3 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 19/100, P4: track.

**CVE-2026-101917** in pyjwt 1.7.1: PyJWT: PyJWKClient still amplifies unauthenticated JWKS fetches on unknown kid values (incomplete fix of CVE-2026-48524)
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.43% chance of exploitation activity in the next 30 days (higher than 39% of all scored CVEs), 0.7 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 16/100, P4: track.

**CVE-2026-102269** in pyjwt 1.7.1: PyJWT: Non-canonical signature segments enable raw-token revocation bypass
- Severity: CVSS base 4.8 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N, 19 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.22% chance of exploitation activity in the next 30 days (higher than 14% of all scored CVEs), 0.4 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 15/100, P4: track.

**CVE-2026-102270** in pyjwt 1.7.1: PyJWT: ReDoS vulnerability when calling the `is_pem_format` function.
- Severity: CVSS base 4.4 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:N/A:H, 18 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.21% chance of exploitation activity in the next 30 days (higher than 12% of all scored CVEs), 0.4 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 14/100, P4: track.

**CVE-2026-48522** in pyjwt 1.7.1: PyJWT is a JSON Web Token implementation in Python. Prior to 2.13.0, PyJWKClient passes its uri argument directly to urllib.request.urlopen(
- Severity: CVSS base 4.2 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N, 17 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.21% chance of exploitation activity in the next 30 days (higher than 12% of all scored CVEs), 0.4 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 14/100, P4: track.

**CVE-2026-48524** in pyjwt 1.7.1: PyJWT is a JSON Web Token implementation in Python. Prior to 2.13.0, PyJWKClient.get_signing_key() forces a fresh HTTP request to the JWKS e
- Severity: CVSS base 3.7 (Low) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L, 15 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.40% chance of exploitation activity in the next 30 days (higher than 36% of all scored CVEs), 0.7 of 35 points.
- Reachability (not-imported): no import in 2 first-party source files and no imported package depends on it, 0 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Halved because no import path was found.
- Total 13/100, P4: track.

</details>

## Changes

Workspace: git, branch `rollguard/remediate-20261207-114413`.

Baseline before any change: install passed (8.34s), tests passed (1.0s), behaviour passed (1.57s).

### G1 [low] patch/minor bumps in requirements.txt: KEPT

- jinja2 3.1.2 -> 3.1.6 (patch): clears 5, leaves 0. lowest version clean of every known advisory for this package.
- requests 2.25.1 -> 2.33.0 (minor): clears 4, leaves 0. lowest version clean of every known advisory for this package.
- install: passed in 4.55s (exit 0: python -m pip install -q --disable-pip-version-check)
- tests: passed in 1.52s (exit 0: python -m unittest discover -s tests)
- behaviour: passed in 1.12s (exit 0)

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
- install: passed in 4.45s (exit 0: python -m pip install -q --disable-pip-version-check)
- tests: FAILED in 0.81s (exit 1: python -m unittest discover -s tests)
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
- werkzeug 2.2.2 -> 2.3.8 (minor): clears 3, leaves 7. best fix inside the 2.x line, used if the major upgrade fails.
- install: passed in 6.52s (exit 0: python -m pip install -q --disable-pip-version-check)
- tests: passed in 1.05s (exit 0: python -m unittest discover -s tests)
- behaviour: passed in 1.09s (exit 0)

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

## Deferred at plan time

| package | version | findings | why |
|---|---|---|---|
| pyjwt | 1.7.1 | 12 | fix needs a major upgrade to 2.15.0 and the import scan found no path to the package; deferred by policy (see VEX not_affected) |

## Still open after remediation

- P2 CVE-2024-34069 werkzeug 2.3.8 (reach: indirect)
- P2 CVE-2024-49767 werkzeug 2.3.8 (reach: indirect)
- P3 CVE-2026-27205 flask 2.2.5 (reach: imported)
- P3 CVE-2024-49766 werkzeug 2.3.8 (reach: indirect)
- P3 CVE-2025-66221 werkzeug 2.3.8 (reach: indirect)
- P3 CVE-2026-102598 werkzeug 2.3.8 (reach: indirect)
- P3 CVE-2026-21860 werkzeug 2.3.8 (reach: indirect)
- P3 CVE-2026-27199 werkzeug 2.3.8 (reach: indirect)
- P4 CVE-2026-102268 pyjwt 1.7.1 (reach: not-imported)
- P4 GHSA-pxh4-856f-4h89 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2022-29217 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2026-102267 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2026-32597 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2026-48526 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2025-45768 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2026-101917 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2026-102269 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2026-102270 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2026-48522 pyjwt 1.7.1 (reach: not-imported)
- P4 CVE-2026-48524 pyjwt 1.7.1 (reach: not-imported)

## Data sources and caveats

- CISA KEV catalog 2026.12.04 (1814 entries)

## Method

Scores add CVSS severity (40), exploitation evidence from CISA KEV or FIRST EPSS (35), an import-level reachability hint (15) and exposure from rollguard.json (10); no import path halves the total. Every change was made in a separate workspace, verified with the project's own tests, a container smoke check where a Dockerfile exists, and a behaviour diff where configured. Failed groups were rolled back automatically. OpenVEX statements are in vex.openvex.json.
