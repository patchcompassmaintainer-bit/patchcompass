# Matching accuracy

**English** | [日本語](accuracy.ja.md)

Measured against the vulnerability lists published by the providers (20 December 2026). The data changes daily, so a new run will not give exactly the same numbers.

## Official builds

Each product's official vulnerability list is the ground truth. Multiple numbers are in the order of the versions.

| Product | Versions | Affected (truth) | Matched | Missed | Undetermined | False positives |
|---|---|---|---|---|---|---|
| nginx | 1.24.0 / 1.26.2 / 1.28.0 / 1.30.4 / 1.30.9 / 1.31.5 | 35 / 39 / 39 / 22 / 0 / 23 | All | 0 | 0 | 0 |
| Tomcat | 9.0.50 / 9.0.98 / 9.0.110 / 9.0.124 / 9.0.125 | 97 / 92 / 75 / 18 / 0 | 96 / 91 / 75 / 18 / 0 | 1 / 1 / 0 / 0 / 0 | 0 | 0 |
| PostgreSQL | 13.14 / 13.20 / 16.4 / 17.2 | 12 / 6 / 92 / 93 | All | 0 | 0 | 0 |
| Apache HTTP Server | 2.4.49 / 2.4.57 / 2.4.62 / 2.4.66 | 92 / 79 / 68 / 58 | 91 / 78 / 68 / 58 | 0 | 1 / 1 / 0 / 0 | 2 / 2 / 1 / 1 |
| OpenSSL | 1.1.1k / 3.0.7 / 3.0.15 / 3.2.1 / 3.5.0 | 52 / 69 / 42 / 10 / 74 | 51 / 69 / 42 / 10 / 74 | 0 | 1 / 0 / 0 / 0 / 0 | 0 / 2 / 1 / 1 / 0 |
| Node.js | 18.17.0 / 20.11.0 / 22.12.0 / 24.5.0 | 15 / 31 / 44 / 44 | 13 / 28 / 43 / 44 | 1 / 2 / 1 / 0 | 1 / 1 / 0 / 0 | 12 / 1 / 1 / 0 |
| OpenJDK (22 December) | 8u392 / 1.8.0_462 / 8u502 / 11.0.21 / 11.0.28 / 17.0.9 / jdk-17.0.16 / 17.0.20 / 21.0.1+12-LTS / 21.0.8 / 25.0.1 | 97 / 70 / 47 / 104 / 74 / 99 / 72 / 49 / 102 / 76 / 77 | 92 / 67 / 46 / 101 / 72 / 94 / 68 / 47 / 100 / 74 / 75 | 3 / 2 / 0 / 3 / 2 / 5 / 4 / 2 / 2 / 2 / 2 | 2 / 1 / 1 / 0 / 0 / 0 / 0 / 0 / 0 / 0 / 0 | 1 / 0 / 0 / 0 / 0 / 1 / 0 / 0 / 1 / 0 / 0 |

In total, excluding OpenJDK (described below), of 1321 affected cases, 1310 matched, 6 were missed and 5 were undetermined. There were 24 false positives. The same CVE is counted once per version.

- **Missed**: For Tomcat, CVE-2025-48976. It is a vulnerability in the bundled Commons FileUpload and is not registered as a Tomcat CVE. For Node.js, CVE-2023-45143, CVE-2024-37372 and CVE-2025-59464 (2 versions); the causes have not been investigated individually.
- **Undetermined**: CVE-2026-47360 in Apache (2 versions), CVE-2026-63072 in OpenSSL and CVE-2024-21892 in Node.js (2 versions).
- **False positives**: reported as "affected" although the official list says not affected. 12 of the 24 are Node.js 18.17.0. Which source is correct has not been checked individually.

For OpenJDK, the ground truth is the [OpenJDK vulnerability advisories](https://openjdk.org/groups/vulnerability/advisories/) (since April 2019), judged from each advisory's "21.0.1, 17.0.9, 11.0.21, 8u392, and earlier" and the per-line marks. The OpenJFX tables are not included. Of 867 affected cases, 836 matched, 27 were missed and 4 were undetermined, with 3 false positives.

- **Missed**: 18 are CVE-2026-23865 in the bundled FreeType and CVE-2026-41254 in Little CMS (9 versions); NVD does not link them to Java. The remaining 9 are lines that Oracle's CVEs do not list but the OpenJDK advisories mark as affected: CVE-2025-30691 (8u392, 11.0.21, 17.0.9; Oracle lists only 21 and 24), and CVE-2026-114942 and CVE-2026-114945 (3 versions of the 17 line; Oracle lists only 21 and later).
- **Undetermined**: CVE-2024-21068 and CVE-2026-114943 (4 cases on the 8 line). Oracle lists the 8 line only for the Performance Pack build (`8u401-perf`), so it is unknown whether OpenJDK 8 needs the same fix. For the same reason, 18 cases whose truth is "not affected" (3 versions of the 8 line) are also undetermined.
- **False positives**: For CVE-2024-20926 (17.0.9, 21.0.1), only NVD lists 17 and 21. For CVE-2025-50059 (8u392), NVD lists the regular 8u451 while Oracle lists only the Performance Pack build.
- Note on versions not in the table: after Oracle ships an out-of-cycle update (such as 8u511 b33), a version like OpenJDK 8u514, newer than the contemporary release (8u512) but before the next scheduled update, is undetermined because it is unknown whether it contains the fix.

After this table was measured, one part of the handling of issuer ranges was fixed (so that fixed versions are not reported as "affected"). It was re-measured after the fix, and the matched and missed counts did not change.

```sh
docker compose run --rm -T -v "$PWD/scripts:/scripts:ro" -e PYTHONPATH=/srv api python /scripts/verify_accuracy.py
```

The script measures the products registered as assets, after their NVD data has been fetched; on a new installation with no assets it measures nothing. It reads the vendors' pages, so it stops working when their layout changes.

Add product slugs at the end to measure only those products (e.g. `verify_accuracy.py openjdk`). `verify_os.py` works the same way.

## OS packages

The early versions of each OS release are compared with the OVAL data published by that OS.

| OS | Versions measured | Affected (truth) | Affected | Undetermined | Excluded | False positives |
|---|---|---|---|---|---|---|
| Ubuntu 22.04 | 11 | 1211 | 1189 | 0 | 22 | 0 |
| Ubuntu 24.04 | 9 | 658 | 647 | 0 | 11 | 0 |
| Debian 12 | 11 | 540 | 538 | 0 | 2 | 0 |
| Debian 13 | 12 | 445 | 442 | 0 | 3 | 0 |
| AlmaLinux 8 (including modules) | 15 | 773 | 772 | 0 | 1 | 7 |
| AlmaLinux 9 (including modules) | 21 | 1040 | 1017 | 10 | 13 | 0 |
| RHEL 9 (excluding modules) | 11 | 805 | 771 | 17 | 17 | 0 |

The products and versions measured are in [verify_os.py](../scripts/verify_os.py). AlmaLinux has 12 modules on 8 and 10 on 9.

"Excluded" means OVAL says affected but PatchCompass showed neither "affected" nor "undetermined". The 69 cases break down as follows:

| Product | Count | Details |
|---|---|---|
| PostgreSQL | 28 | 15 on Ubuntu 22.04, 11 on 24.04, 1 each on Debian 12 and 13 |
| OpenSSL | 27 | 11 on AlmaLinux 9, 16 on RHEL 9 |
| RabbitMQ | 7 | Ubuntu 22.04 |
| MariaDB | 3 | CVE-2022-27458 (AlmaLinux 8 and 9, RHEL 9), a CVE rejected by NVD |
| PHP | 3 | CVE-2026-9672 (Debian 12 and 13), CVE-2026-12184 (Debian 13) |
| Node.js | 1 | CVE-2024-22025 (`nodejs:20` on AlmaLinux 9) |

- PostgreSQL on Ubuntu 24.04 and Debian 12, and OpenSSL on AlmaLinux 9, are cases where the line in use is outside the upstream affected range. They appear in OVAL because the OS updated to a newer version as a whole.
- CVE-2026-9672 in PHP was not yet registered in NVD at the time of checking. It cannot be shown until it is registered, so it is a **miss**.
- The other causes have not been investigated individually and may include misses.

OpenJDK was measured separately (22 December). The versions measured are the early versions each OS published as fixes.

| OS | Versions measured | Affected (truth) | Affected | Undetermined | Excluded | False positives |
|---|---|---|---|---|---|---|
| Ubuntu 22.04 (openjdk-8, openjdk-lts (11), 17, 21) | 4 | 473 | 470 | 0 | 3 | 0 |
| Ubuntu 24.04 (same) | 4 | 342 | 342 | 0 | 0 | 0 |
| Debian 12 (openjdk-17) | 1 | 108 | 108 | 0 | 0 | 0 |
| Debian 13 (openjdk-21, 25) | 2 | 153 | 153 | 0 | 0 | 0 |
| AlmaLinux 9 (java-1.8.0-openjdk, 11, 17, 21) | 4 | 362 | 361 | 0 | 1 | 0 |
| RHEL 9 (same) | 4 | 411 | 410 | 0 | 1 | 0 |

All 5 excluded cases are CVE-2022-40433, which NVD rejected. AlmaLinux 8 was not measured, because its OVAL places Java under the `container-tools` module.

The 27 undetermined cases are 25 for OpenSSL (9 on AlmaLinux 9, 16 on RHEL 9) and CVE-2026-110354 in HAProxy (1 on each of the two OSes). The 7 false positives are 2 for `httpd:2.4` and 5 for `php:7.4` on AlmaLinux 8; the causes have not been investigated.

Some "affected" results are not in OVAL; they are not counted as false positives. Debian's OVAL writes "not fixed" and "not affected" the same way, so those entries are excluded from the comparison. Other OSes' entries have not been checked individually either.

To measure, import the `--csv` output through the UI in a test environment, wait for the OS fix data to be fetched, and then run:

```sh
verify_os() { docker compose run --rm -T -v "$PWD/scripts:/scripts:ro" -e PYTHONPATH=/srv api python /scripts/verify_os.py "$@"; }
verify_os --csv > verify.csv
verify_os
```

## What this does not verify

- **Whether the official data itself is correct.** For OS packages, the ground truth and the data used for judgement come from the same provider. What can be verified is the correctness of importing, CVE linking and version comparison.
- **CVEs not on the official pages.** Vulnerabilities found after end of support may not be assessed on official pages (PostgreSQL 13, for example). In that case the CVE issuer's affected range is used, and if it does not mention the line in use, the result is "undetermined".
- **Products and OSes not in the tables.** Rocky Linux, RHEL 8, RHEL modules and other OS versions were not measured. Oracle Java SE was not measured either (it is judged from the same CVEs as OpenJDK).
- **CVEs not in the OpenJDK advisories.** CVEs before April 2019 and CVEs only for Oracle products (such as Web Start) are not in the ground truth.
- **Products added through Look up a product.** Their identifiers are derived automatically from NVD records, so the numbers above do not apply.

## Application libraries

The path from import to display was checked using OSV itself as the ground truth (22 December 2026). Vulnerabilities not in OSV cannot be known.

| Input | Libraries | OSV records | Vulnerabilities shown | Time |
|---|---|---|---|---|
| This repository's `frontend/package-lock.json` (next 16.5.3) | 74 | 0 | 0 | 2 s |
| An old package-lock.json (next 14.0.0, axios 0.21.0 and 4 others) | 6 | 73 | 73 | 8 s |
| CycloneDX (log4j-core 2.14.1, Django 3.2.0, golang.org/x/net, 1 unsupported) | 4 | 123 | 84 | 12 s |

- All 157 vulnerabilities shown were "affected" when checked against the records' affected ranges. There were 0 conflicts (undetermined).
- There are more OSV records because aliases of the same vulnerability (GHSA and PYSEC, GHSA and GO) were merged into one.
- All 157 fixed versions shown were queried in OSV again and confirmed not to be affected by that vulnerability. The 9 recommended versions also had no matches in OSV.
