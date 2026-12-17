# Rollguard remediation report: express-demo

Generated 2026-12-07T17:46:01Z by rollguard 0.1.0 (online).

> Rollguard is defensive remediation tooling. It contains no exploit code and does not attempt exploitation; 'reachable' means an import path exists, not that an attack was performed.

## Summary

| measure | value |
|---|---|
| components inventoried | 65 |
| vulnerability findings | 23 (P1 2, P2 13, P3 8, P4 0) |
| in CISA KEV | 0 |
| reachability | imported 10, indirect 13, unknown 0, not imported 0 |
| change groups planned | 3 (deferred items: 6) |
| groups kept after verification | 3 |
| groups rolled back automatically | 0 |
| findings fixed (confirmed by rescan) | 21 |
| findings remaining | 2 |
| new findings introduced by the changes | 0 |
| time | scan 13.61s, apply and verify 36.22s |

## Findings

| pri | score | advisory | package | version | reach | KEV | FIRST EPSS (score date) |
|---|---|---|---|---|---|---|---|
| P1 | 89 | CVE-2021-23337 | lodash | 4.17.15 | imported | no | 0.2061 (2026-12-07) |
| P1 | 85 | CVE-2022-24999 | qs | 6.7.0 | indirect | no | 0.2004 (2026-12-07) |
| P2 | 64 | CVE-2020-8203 | lodash | 4.17.15 | imported | no | 0.0521 (2026-12-07) |
| P2 | 63 | CVE-2026-4800 | lodash | 4.17.15 | imported | no | 0.0307 (2026-12-07) |
| P2 | 59 | CVE-2020-28500 | lodash | 4.17.15 | imported | no | 0.0742 (2026-12-07) |
| P2 | 58 | CVE-2022-23539 | jsonwebtoken | 8.5.1 | imported | no | 0.0053 (2026-12-07) |
| P2 | 54 | CVE-2025-13465 | lodash | 4.17.15 | imported | no | 0.0182 (2026-12-07) |
| P2 | 52 | CVE-2024-45590 | body-parser | 1.19.0 | indirect | no | 0.0096 (2026-12-07) |
| P2 | 52 | CVE-2022-23540 | jsonwebtoken | 8.5.1 | imported | no | 0.0058 (2026-12-07) |
| P2 | 52 | CVE-2024-45296 | path-to-regexp | 0.1.7 | indirect | no | 0.0093 (2026-12-07) |
| P2 | 51 | CVE-2026-111181 | body-parser | 1.19.0 | indirect | no | 0.0055 (2026-12-07) |
| P2 | 51 | CVE-2024-29041 | express | 4.17.1 | imported | no | 0.0079 (2026-12-07) |
| P2 | 51 | CVE-2024-52798 | path-to-regexp | 0.1.7 | indirect | no | 0.0079 (2026-12-07) |
| P2 | 46 | CVE-2024-43796 | express | 4.17.1 | imported | no | 0.0049 (2026-12-07) |
| P2 | 46 | CVE-2022-23541 | jsonwebtoken | 8.5.1 | imported | no | 0.0083 (2026-12-07) |
| P3 | 42 | CVE-2026-110816 | qs | 6.7.0 | indirect | no | 0.0042 (2026-12-07) |
| P3 | 42 | CVE-2026-82417 | qs | 6.7.0 | indirect | no | 0.0040 (2026-12-07) |
| P3 | 41 | CVE-2024-43799 | send | 0.17.1 | indirect | no | 0.0054 (2026-12-07) |
| P3 | 41 | CVE-2024-43800 | serve-static | 1.14.1 | indirect | no | 0.0063 (2026-12-07) |
| P3 | 36 | CVE-2025-15284 | qs | 6.7.0 | indirect | no | 0.0047 (2026-12-07) |
| P3 | 36 | CVE-2026-2391 | qs | 6.7.0 | indirect | no | 0.0053 (2026-12-07) |
| P3 | 35 | CVE-2026-12590 | body-parser | 1.19.0 | indirect | no | 0.0038 (2026-12-07) |
| P3 | 31 | CVE-2024-47764 | cookie | 0.4.0 | indirect | no | 0.0074 (2026-12-07) |

<details><summary>Why each finding scored what it did</summary>

**CVE-2021-23337** in lodash 4.17.15: Command Injection in lodash
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 20.61% chance of exploitation activity in the next 30 days (higher than 98% of all scored CVEs), 35.0 of 35 points.
- Reachability (imported): imported by first-party code at app.js:4, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 89/100, P1: fix now.

**CVE-2022-24999** in qs 6.7.0: qs vulnerable to Prototype Pollution
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 20.04% chance of exploitation activity in the next 30 days (higher than 98% of all scored CVEs), 35.0 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 85/100, P1: fix now.

**CVE-2020-8203** in lodash 4.17.15: Prototype Pollution in lodash
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 5.21% chance of exploitation activity in the next 30 days (higher than 93% of all scored CVEs), 9.1 of 35 points.
- Reachability (imported): imported by first-party code at app.js:4, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 64/100, P2: fix in this cycle.

**CVE-2026-4800** in lodash 4.17.15: lodash vulnerable to Code Injection via `_.template` imports key names
- Severity: CVSS base 8.1 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H, 32 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 3.07% chance of exploitation activity in the next 30 days (higher than 88% of all scored CVEs), 5.4 of 35 points.
- Reachability (imported): imported by first-party code at app.js:4, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 63/100, P2: fix in this cycle.

**CVE-2020-28500** in lodash 4.17.15: Regular Expression Denial of Service (ReDoS) in lodash
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 7.42% chance of exploitation activity in the next 30 days (higher than 95% of all scored CVEs), 13.0 of 35 points.
- Reachability (imported): imported by first-party code at app.js:4, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 59/100, P2: fix in this cycle.

**CVE-2022-23539** in jsonwebtoken 8.5.1: jsonwebtoken unrestricted key type could lead to legacy keys usage
- Severity: CVSS base 8.1 (High) computed from CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N, 32 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.53% chance of exploitation activity in the next 30 days (higher than 47% of all scored CVEs), 0.9 of 35 points.
- Reachability (imported): imported by first-party code at app.js:3, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 58/100, P2: fix in this cycle.

**CVE-2025-13465** in lodash 4.17.15: Lodash has Prototype Pollution Vulnerability in `_.unset`, `_.omit`, and `_.pullAt` functions
- Severity: CVSS base 6.5 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L, 26 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.82% chance of exploitation activity in the next 30 days (higher than 80% of all scored CVEs), 3.2 of 35 points.
- Reachability (imported): imported by first-party code at app.js:4, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 54/100, P2: fix in this cycle.

**CVE-2024-45590** in body-parser 1.19.0: body-parser vulnerable to denial of service when url encoding is enabled
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.96% chance of exploitation activity in the next 30 days (higher than 63% of all scored CVEs), 1.7 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 52/100, P2: fix in this cycle.

**CVE-2022-23540** in jsonwebtoken 8.5.1: jsonwebtoken vulnerable to signature validation bypass due to insecure default algorithm in jwt.verify()
- Severity: CVSS base 6.4 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:H/A:L, 26 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.58% chance of exploitation activity in the next 30 days (higher than 49% of all scored CVEs), 1.0 of 35 points.
- Reachability (imported): imported by first-party code at app.js:3, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 52/100, P2: fix in this cycle.

**CVE-2024-45296** in path-to-regexp 0.1.7: path-to-regexp vulnerable to Regular Expression Denial of Service via multiple route parameters
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.93% chance of exploitation activity in the next 30 days (higher than 62% of all scored CVEs), 1.6 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 52/100, P2: fix in this cycle.

**CVE-2026-111181** in body-parser 1.19.0: body-parser vulnerable to Denial of Service via trailing bytes after a compressed request body
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.55% chance of exploitation activity in the next 30 days (higher than 48% of all scored CVEs), 1.0 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2024-29041** in express 4.17.1: Express.js Open Redirect in malformed URLs
- Severity: CVSS base 6.1 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N, 24 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.79% chance of exploitation activity in the next 30 days (higher than 58% of all scored CVEs), 1.4 of 35 points.
- Reachability (imported): imported by first-party code at app.js:2, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2024-52798** in path-to-regexp 0.1.7: path-to-regexp contains a ReDoS
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.79% chance of exploitation activity in the next 30 days (higher than 58% of all scored CVEs), 1.4 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2024-43796** in express 4.17.1: express vulnerable to XSS via response.redirect()
- Severity: CVSS base 5.0 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L, 20 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.49% chance of exploitation activity in the next 30 days (higher than 44% of all scored CVEs), 0.9 of 35 points.
- Reachability (imported): imported by first-party code at app.js:2, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 46/100, P2: fix in this cycle.

**CVE-2022-23541** in jsonwebtoken 8.5.1: jsonwebtoken's insecure implementation of key retrieval function could lead to Forgeable Public/Private Tokens from RSA to HMAC
- Severity: CVSS base 5.0 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L, 20 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.83% chance of exploitation activity in the next 30 days (higher than 59% of all scored CVEs), 1.4 of 35 points.
- Reachability (imported): imported by first-party code at app.js:3, 15 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 46/100, P2: fix in this cycle.

**CVE-2026-110816** in qs 6.7.0: qs : qs.stringify with arrayFormat 'comma' throws an uncaught TypeError on array elements carrying a non-callable own toString (DoS)
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.42% chance of exploitation activity in the next 30 days (higher than 39% of all scored CVEs), 0.7 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 42/100, P3: schedule.

**CVE-2026-82417** in qs 6.7.0: qs: Denial of Service via Attacker Controlled isBuffer
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.40% chance of exploitation activity in the next 30 days (higher than 36% of all scored CVEs), 0.7 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 42/100, P3: schedule.

**CVE-2024-43799** in send 0.17.1: send vulnerable to template injection that can lead to XSS
- Severity: CVSS base 5.0 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L, 20 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.54% chance of exploitation activity in the next 30 days (higher than 47% of all scored CVEs), 0.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 41/100, P3: schedule.

**CVE-2024-43800** in serve-static 1.14.1: serve-static vulnerable to template injection that can lead to XSS
- Severity: CVSS base 5.0 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L, 20 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.63% chance of exploitation activity in the next 30 days (higher than 52% of all scored CVEs), 1.1 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 41/100, P3: schedule.

**CVE-2025-15284** in qs 6.7.0: qs's arrayLimit bypass in its bracket notation allows DoS via memory exhaustion
- Severity: CVSS base 3.7 (Low) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L, 15 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.47% chance of exploitation activity in the next 30 days (higher than 42% of all scored CVEs), 0.8 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 36/100, P3: schedule.

**CVE-2026-2391** in qs 6.7.0: qs's arrayLimit bypass in comma parsing allows denial of service
- Severity: CVSS base 3.7 (Low) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L, 15 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.53% chance of exploitation activity in the next 30 days (higher than 47% of all scored CVEs), 0.9 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 36/100, P3: schedule.

**CVE-2026-12590** in body-parser 1.19.0: body-parser vulnerable to denial of service when invalid limit value silently disables size enforcement
- Severity: CVSS base 3.7 (Low) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L, 15 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.38% chance of exploitation activity in the next 30 days (higher than 34% of all scored CVEs), 0.7 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 35/100, P3: schedule.

**CVE-2024-47764** in cookie 0.4.0: cookie accepts cookie name, path, and domain with out of bounds characters
- Severity: advisory label LOW, treated as 2.5 (Low), 10 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.74% chance of exploitation activity in the next 30 days (higher than 56% of all scored CVEs), 1.3 of 35 points.
- Reachability (indirect): not imported directly, but its dependent 'express' is imported at app.js:2, 10 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 31/100, P3: schedule.

</details>

## Changes

Workspace: git, branch `rollguard/remediate-20261207-114523`.

Baseline before any change: install passed (6.52s), tests passed (2.29s).

### G1 [low] patch/minor bumps in package.json: KEPT

- lodash 4.17.15 -> 4.18.1 (minor): clears 5, leaves 0. lowest version clean of every known advisory for this package.
- express 4.17.1 -> 4.20.0 (minor): clears 2, leaves 0. lowest version clean of every known advisory for this package.
- install: passed in 8.94s (exit 0: npm install --no-audit --no-fund --loglevel=error)
- tests: passed in 2.53s (exit 0: npm test --silent)

```diff
--- a/package.json
+++ b/package.json
@@ -9,8 +9,8 @@
     "test": "node --test"
   },
   "dependencies": {
-    "express": "4.17.1",
+    "express": "4.20.0",
     "jsonwebtoken": "8.5.1",
-    "lodash": "4.17.15"
+    "lodash": "4.18.1"
   }
 }
```

### G2 [risky] major upgrade jsonwebtoken 8.5.1 -> 9.0.0: KEPT

- jsonwebtoken 8.5.1 -> 9.0.0 (major): clears 3, leaves 0. lowest version clean of every known advisory for this package.
- install: passed in 3.48s (exit 0: npm install --no-audit --no-fund --loglevel=error)
- tests: passed in 1.58s (exit 0: npm test --silent)

```diff
--- a/package.json
+++ b/package.json
@@ -10,7 +10,7 @@
   },
   "dependencies": {
     "express": "4.20.0",
-    "jsonwebtoken": "8.5.1",
+    "jsonwebtoken": "9.0.0",
     "lodash": "4.18.1"
   }
 }
```

### G3 [risky] npm overrides for transitive packages: body-parser@1.20.9, path-to-regexp@0.1.13, qs@6.16.1: KEPT

- body-parser 1.20.3 -> 1.20.9 (patch): clears 2, leaves 0. transitive package still vulnerable after direct upgrades; npm override to the lowest clean version in the same major line.
- path-to-regexp 0.1.10 -> 0.1.13 (patch): clears 2, leaves 0. transitive package still vulnerable after direct upgrades; npm override to the lowest clean version in the same major line.
- qs 6.11.0,6.13.0 -> 6.16.1 (minor): clears 5, leaves 0. transitive package still vulnerable after direct upgrades; npm override to the lowest clean version in the same major line.
- install: passed in 3.1s (exit 0: npm install --no-audit --no-fund --loglevel=error)
- tests: passed in 1.82s (exit 0: npm test --silent)

```diff
--- a/package.json
+++ b/package.json
@@ -12,5 +12,10 @@
     "express": "4.20.0",
     "jsonwebtoken": "9.0.0",
     "lodash": "4.18.1"
+  },
+  "overrides": {
+    "body-parser": "1.20.9",
+    "path-to-regexp": "0.1.13",
+    "qs": "6.16.1"
   }
 }
```

## Deferred at plan time

| package | version | findings | why |
|---|---|---|---|
| qs | 6.7.0 | 5 | transitive dependency (pulled in by body-parser, express); re-checked after direct bumps, pin with npm overrides if it survives them |
| body-parser | 1.19.0 | 3 | transitive dependency (pulled in by express); re-checked after direct bumps, pin with npm overrides if it survives them |
| path-to-regexp | 0.1.7 | 2 | transitive dependency (pulled in by express); re-checked after direct bumps, pin with npm overrides if it survives them |
| send | 0.17.1 | 1 | transitive dependency (pulled in by express, serve-static); re-checked after direct bumps, pin with npm overrides if it survives them |
| serve-static | 1.14.1 | 1 | transitive dependency (pulled in by express); re-checked after direct bumps, pin with npm overrides if it survives them |
| cookie | 0.4.0 | 1 | transitive dependency (pulled in by express); re-checked after direct bumps, pin with npm overrides if it survives them |

## Still open after remediation

- P3 CVE-2024-43799 send 0.18.0 (reach: indirect)
- P3 CVE-2024-47764 cookie 0.6.0 (reach: indirect)

## Data sources and caveats

- CISA KEV catalog 2026.12.04 (1814 entries)

## Method

Scores add CVSS severity (40), exploitation evidence from CISA KEV or FIRST EPSS (35), an import-level reachability hint (15) and exposure from rollguard.json (10); no import path halves the total. Every change was made in a separate workspace, verified with the project's own tests, a container smoke check where a Dockerfile exists, and a behaviour diff where configured. Failed groups were rolled back automatically. OpenVEX statements are in vex.openvex.json.
