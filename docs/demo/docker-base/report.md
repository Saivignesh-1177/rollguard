# Rollguard remediation report: docker-base-demo

Generated 2026-12-07T17:47:48Z by rollguard 0.1.0 (online).

> Rollguard is defensive remediation tooling. It contains no exploit code and does not attempt exploitation; 'reachable' means an import path exists, not that an attack was performed.

## Summary

| measure | value |
|---|---|
| components inventoried | 12 |
| vulnerability findings | 26 (P1 9, P2 14, P3 3, P4 0) |
| in CISA KEV | 0 |
| reachability | imported 0, indirect 0, unknown 26, not imported 0 |
| change groups planned | 1 (deferred items: 1) |
| groups kept after verification | 1 |
| groups rolled back automatically | 0 |
| findings fixed (confirmed by rescan) | 26 |
| findings remaining | 0 |
| new findings introduced by the changes | 0 |
| time | scan 13.13s, apply and verify 15.44s |

## Findings

| pri | score | advisory | package | version | reach | KEV | FIRST EPSS (score date) |
|---|---|---|---|---|---|---|---|
| P1 | 91 | CVE-2021-3711 | openssl | 1.1.1k-r0 | unknown | no | 0.8858 (2026-12-07) |
| P1 | 90 | CVE-2022-37434 | zlib | 1.2.11-r3 | unknown | no | 0.1924 (2026-12-07) |
| P1 | 82 | CVE-2022-0778 | libretls | 3.3.3-r0 | unknown | no | 0.7319 (2026-12-07) |
| P1 | 82 | CVE-2021-3712 | openssl | 1.1.1k-r0 | unknown | no | 0.4808 (2026-12-07) |
| P1 | 82 | CVE-2022-0778 | openssl | 1.1.1k-r0 | unknown | no | 0.7319 (2026-12-07) |
| P1 | 82 | CVE-2022-4450 | openssl | 1.1.1k-r0 | unknown | no | 0.2880 (2026-12-07) |
| P1 | 82 | CVE-2023-0286 | openssl | 1.1.1k-r0 | unknown | no | 0.6176 (2026-12-07) |
| P1 | 82 | CVE-2018-25032 | zlib | 1.2.11-r3 | unknown | no | 0.5173 (2026-12-07) |
| P1 | 76 | CVE-2022-4304 | openssl | 1.1.1k-r0 | unknown | no | 0.2351 (2026-12-07) |
| P2 | 58 | CVE-2021-36159 | apk-tools | 2.12.5-r1 | unknown | no | 0.0264 (2026-12-07) |
| P2 | 58 | CVE-2022-28391 | busybox | 1.33.1-r2 | unknown | no | 0.0352 (2026-12-07) |
| P2 | 56 | CVE-2023-0215 | openssl | 1.1.1k-r0 | unknown | no | 0.0525 (2026-12-07) |
| P2 | 54 | CVE-2023-0464 | openssl | 1.1.1k-r0 | unknown | no | 0.0398 (2026-12-07) |
| P2 | 51 | CVE-2021-42378 | busybox | 1.33.1-r2 | unknown | no | 0.0276 (2026-12-07) |
| P2 | 51 | CVE-2021-42379 | busybox | 1.33.1-r2 | unknown | no | 0.0279 (2026-12-07) |
| P2 | 51 | CVE-2021-42380 | busybox | 1.33.1-r2 | unknown | no | 0.0309 (2026-12-07) |
| P2 | 51 | CVE-2021-42381 | busybox | 1.33.1-r2 | unknown | no | 0.0279 (2026-12-07) |
| P2 | 51 | CVE-2021-42382 | busybox | 1.33.1-r2 | unknown | no | 0.0276 (2026-12-07) |
| P2 | 51 | CVE-2021-42384 | busybox | 1.33.1-r2 | unknown | no | 0.0276 (2026-12-07) |
| P2 | 51 | CVE-2021-42385 | busybox | 1.33.1-r2 | unknown | no | 0.0279 (2026-12-07) |
| P2 | 51 | CVE-2021-42386 | busybox | 1.33.1-r2 | unknown | no | 0.0276 (2026-12-07) |
| P2 | 50 | CVE-2021-42383 | busybox | 1.33.1-r2 | unknown | no | 0.0221 (2026-12-07) |
| P2 | 47 | CVE-2022-2097 | openssl | 1.1.1k-r0 | unknown | no | 0.0494 (2026-12-07) |
| P3 | 41 | CVE-2023-0465 | openssl | 1.1.1k-r0 | unknown | no | 0.0177 (2026-12-07) |
| P3 | 40 | CVE-2021-42375 | busybox | 1.33.1-r2 | unknown | no | 0.0041 (2026-12-07) |
| P3 | 39 | CVE-2021-42374 | busybox | 1.33.1-r2 | unknown | no | 0.0063 (2026-12-07) |

<details><summary>Why each finding scored what it did</summary>

**CVE-2021-3711** in openssl 1.1.1k-r0: In order to decrypt SM2 encrypted data an application is expected to call the API function EVP_PKEY_decrypt(). Typically an application will
- Severity: CVSS base 9.8 (Critical) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, 39 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 88.58% chance of exploitation activity in the next 30 days (higher than 100% of all scored CVEs), 35.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 91/100, P1: fix now.

**CVE-2022-37434** in zlib 1.2.11-r3: zlib through 1.2.12 has a heap-based buffer over-read or buffer overflow in inflate in inflate.c via a large gzip header extra field. NOTE:
- Severity: CVSS base 9.8 (Critical) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, 39 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 19.24% chance of exploitation activity in the next 30 days (higher than 97% of all scored CVEs), 33.7 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 90/100, P1: fix now.

**CVE-2022-0778** in libretls 3.3.3-r0: The BN_mod_sqrt() function, which computes a modular square root, contains a bug that can cause it to loop forever for non-prime moduli. Int
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 73.19% chance of exploitation activity in the next 30 days (higher than 99% of all scored CVEs), 35.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 82/100, P1: fix now.

**CVE-2021-3712** in openssl 1.1.1k-r0: ASN.1 strings are represented internally within OpenSSL as an ASN1_STRING structure which contains a buffer holding the string data and a fi
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 48.08% chance of exploitation activity in the next 30 days (higher than 99% of all scored CVEs), 35.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 82/100, P1: fix now.

**CVE-2022-0778** in openssl 1.1.1k-r0: The BN_mod_sqrt() function, which computes a modular square root, contains a bug that can cause it to loop forever for non-prime moduli. Int
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 73.19% chance of exploitation activity in the next 30 days (higher than 99% of all scored CVEs), 35.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 82/100, P1: fix now.

**CVE-2022-4450** in openssl 1.1.1k-r0: The function PEM_read_bio_ex() reads a PEM file from a BIO and parses and decodes the "name" (e.g. "CERTIFICATE"), any header data and the p
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 28.80% chance of exploitation activity in the next 30 days (higher than 98% of all scored CVEs), 35.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 82/100, P1: fix now.

**CVE-2023-0286** in openssl 1.1.1k-r0: There is a type confusion vulnerability relating to X.400 address processing inside an X.509 GeneralName. X.400 addresses were parsed as an
- Severity: CVSS base 7.4 (High) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 61.76% chance of exploitation activity in the next 30 days (higher than 99% of all scored CVEs), 35.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 82/100, P1: fix now.

**CVE-2018-25032** in zlib 1.2.11-r3: zlib before 1.2.12 allows memory corruption when deflating (i.e., when compressing) if the input has many distant matches.
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 51.73% chance of exploitation activity in the next 30 days (higher than 99% of all scored CVEs), 35.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 82/100, P1: fix now.

**CVE-2022-4304** in openssl 1.1.1k-r0: A timing based side channel exists in the OpenSSL RSA Decryption implementation which could be sufficient to recover a plaintext across a ne
- Severity: CVSS base 5.9 (Medium) computed from CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N, 24 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 23.51% chance of exploitation activity in the next 30 days (higher than 98% of all scored CVEs), 35.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 76/100, P1: fix now.

**CVE-2021-36159** in apk-tools 2.12.5-r1: libfetch before 2021-07-26, as used in apk-tools, xbps, and other products, mishandles numeric strings for the FTP and HTTP protocols. The F
- Severity: CVSS base 9.1 (Critical) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H, 36 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.64% chance of exploitation activity in the next 30 days (higher than 86% of all scored CVEs), 4.6 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 58/100, P2: fix in this cycle.

**CVE-2022-28391** in busybox 1.33.1-r2: BusyBox through 1.35.0 allows remote attackers to execute arbitrary code if netstat is used to print a DNS PTR record's value to a VT compat
- Severity: CVSS base 8.8 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H, 35 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 3.52% chance of exploitation activity in the next 30 days (higher than 90% of all scored CVEs), 6.2 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 58/100, P2: fix in this cycle.

**CVE-2023-0215** in openssl 1.1.1k-r0: The public API function BIO_new_NDEF is a helper function used for streaming ASN.1 data via a BIO. It is primarily used internally to OpenSS
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 5.25% chance of exploitation activity in the next 30 days (higher than 93% of all scored CVEs), 9.2 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 56/100, P2: fix in this cycle.

**CVE-2023-0464** in openssl 1.1.1k-r0: A security vulnerability has been identified in all supported versions  of OpenSSL related to the verification of X.509 certificate chains t
- Severity: CVSS base 7.5 (High) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, 30 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 3.98% chance of exploitation activity in the next 30 days (higher than 91% of all scored CVEs), 7.0 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 54/100, P2: fix in this cycle.

**CVE-2021-42378** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.76% chance of exploitation activity in the next 30 days (higher than 87% of all scored CVEs), 4.8 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2021-42379** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.79% chance of exploitation activity in the next 30 days (higher than 87% of all scored CVEs), 4.9 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2021-42380** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 3.09% chance of exploitation activity in the next 30 days (higher than 88% of all scored CVEs), 5.4 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2021-42381** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.79% chance of exploitation activity in the next 30 days (higher than 87% of all scored CVEs), 4.9 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2021-42382** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.76% chance of exploitation activity in the next 30 days (higher than 87% of all scored CVEs), 4.8 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2021-42384** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.76% chance of exploitation activity in the next 30 days (higher than 87% of all scored CVEs), 4.8 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2021-42385** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.79% chance of exploitation activity in the next 30 days (higher than 87% of all scored CVEs), 4.9 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2021-42386** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.76% chance of exploitation activity in the next 30 days (higher than 87% of all scored CVEs), 4.8 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 51/100, P2: fix in this cycle.

**CVE-2021-42383** in busybox 1.33.1-r2: A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the
- Severity: CVSS base 7.2 (High) computed from CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H, 29 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 2.21% chance of exploitation activity in the next 30 days (higher than 83% of all scored CVEs), 3.9 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 50/100, P2: fix in this cycle.

**CVE-2022-2097** in openssl 1.1.1k-r0: AES OCB mode for 32-bit x86 platforms using the AES-NI assembly optimised implementation will not encrypt the entirety of the data under som
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 4.94% chance of exploitation activity in the next 30 days (higher than 92% of all scored CVEs), 8.6 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 47/100, P2: fix in this cycle.

**CVE-2023-0465** in openssl 1.1.1k-r0: Applications that use a non-default option when verifying certificates may be vulnerable to an attack from a malicious CA to circumvent cert
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 1.77% chance of exploitation activity in the next 30 days (higher than 79% of all scored CVEs), 3.1 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 41/100, P3: schedule.

**CVE-2021-42375** in busybox 1.33.1-r2: An incorrect handling of a special element in Busybox's ash applet leads to denial of service when processing a crafted shell command, due t
- Severity: CVSS base 5.5 (Medium) computed from CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H, 22 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.41% chance of exploitation activity in the next 30 days (higher than 37% of all scored CVEs), 0.7 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 40/100, P3: schedule.

**CVE-2021-42374** in busybox 1.33.1-r2: An out-of-bounds heap read in Busybox's unlzma applet leads to information leak and denial of service when crafted LZMA-compressed input is
- Severity: CVSS base 5.3 (Medium) computed from CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:H, 21 of 40 points.
- Exploitation: not in CISA KEV. FIRST EPSS (score date 2026-12-07) gives a 0.63% chance of exploitation activity in the next 30 days (higher than 52% of all scored CVEs), 1.1 of 35 points.
- Reachability (unknown): operating system package in the container image; import scanning does not apply, 7 of 15 points.
- Exposure: rollguard.json marks this service internet-facing, 10 of 10 points.
- Total 39/100, P3: schedule.

</details>

## Changes

Workspace: git, branch `rollguard/remediate-20261207-114733`.

Baseline before any change: smoke passed (2.93s).

### G1 [low] base image library/alpine:3.14.0 -> 3.14.10: KEPT

- library/alpine 3.14.0 -> 3.14.10 (patch): clears 0, leaves 0. newest tag in the same version line and variant; OS package fixes are measured by rescanning the new image.
- smoke: passed in 2.16s (GET /health -> 200)

```diff
--- a/Dockerfile
+++ b/Dockerfile
@@ -1,5 +1,5 @@
 # Old Alpine base on purpose: a Rollguard demo target.
-FROM alpine:3.14.0
+FROM alpine:3.14.10
 RUN apk add --no-cache busybox-extras \
     && mkdir -p /www && echo ok > /www/health
 EXPOSE 8080
```

## Deferred at plan time

| package | version | findings | why |
|---|---|---|---|
| library/alpine | 3.14.0 | 26 | newer release line 3.25.0 exists; changing release line is outside the tag family and needs a human decision. This line is end of life since 2023-05-01, so that move is the real fix |

## Still open after remediation

None.

## Data sources and caveats

- CISA KEV catalog 2026.12.04 (1814 entries)
- alpine:3.14.0: release line alpine-linux 3.14 reached end of life on 2023-05-01 (endoflife.date). Advisory feeds stop tracking a line after EOL, so a clean rescan inside this line does not mean the image is free of known flaws.

## Method

Scores add CVSS severity (40), exploitation evidence from CISA KEV or FIRST EPSS (35), an import-level reachability hint (15) and exposure from rollguard.json (10); no import path halves the total. Every change was made in a separate workspace, verified with the project's own tests, a container smoke check where a Dockerfile exists, and a behaviour diff where configured. Failed groups were rolled back automatically. OpenVEX statements are in vex.openvex.json.
