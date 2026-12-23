# Architecture

**English** | [日本語](architecture.ja.md)

![PatchCompass architecture: the worker fetches outside sources and writes to PostgreSQL; the api reads it; web serves users](images/architecture.drawio.svg)

<details>
<summary>Text version</summary>

```
 NVD / KEV / EPSS / endoflife.date / JVN / Ubuntu / Debian / Red Hat / OSV
                 │ HTTPS
                 ▼
 ┌────────┐  ┌────────┐  ┌──────────────┐
 │ worker │─▶│   db   │◀─│     api      │◀── web ◀── users
 └───┬────┘  │Postgres│  │  (FastAPI)   │  (Next.js)
     ▼       └────────┘  └──────────────┘
   Slack
```

</details>

- The **worker** fetches data on a schedule, matches it and sends notifications. It runs either as a daemon (`python -m app.worker`) or once (`--once`); the latter is for cron and Cloud Run Jobs.
- The **api** is internal only. It rejects requests without `API_TOKEN` and does not publish a port on the host.
- Only the **web** faces users. Sign-in is selected with `AUTH_MODE`: `local` (members with an ID and password, the default) or `iap`. The web only tells the api who is asking (the session cookie, or the email verified by IAP); the api decides the member and role on every request (`backend/app/members.py`) and refuses what the role does not allow. The exception is `/ingest`, the endpoint for automatic reports, which authenticates with a per-asset token.
- The **MCP server** (`backend/app/mcp_server.py`) is started inside the api container by `scripts/mcp.sh`. It uses only standard input and output and connects to the database read-only. Its aggregates call the same functions as the API.
- **Product lookup**: the api records the request in the database and the worker queries outside services. See [below](#product-lookup-backendapplookuppy).
- There is no queue or search engine; everything is kept in PostgreSQL. Advisory locks prevent concurrent runs.
- Cloud-specific code is limited to `infra/`, `AUTH_MODE=iap` (the web verifies the IAP signature, the api identifies members by email) and `API_AUDIENCE`.

## Language

- The web reads the `lang` cookie (`en` or `ja`, default `en`; the browser's `Accept-Language` is ignored), sets `<html lang>`, formats dates for that language in the `TZ` time zone, and sends `Accept-Language: en` or `ja` on every API request.
- The api answers in the language of `Accept-Language` (primary tag `ja` → Japanese, anything else → English). This covers error `detail` messages, reasons for results, and lookup, source and import errors. JSON field names and enum values do not change.
- The worker (Slack notifications) and the MCP server use `APP_LANGUAGE` (`en` by default, or `ja`).

## Matching (`backend/app/matching.py`)

Pure functions that do not touch the database. They decide in this order:

1. If NVD's CPE configuration includes the product, judge by that range.
2. Otherwise, judge by the CVE issuer's (CNA's) `affected` data. Since April 2026 NVD no longer adds CPEs to every CVE, so this path is essential.
3. If NVD has analyzed the CVE and the product is not included, treat it as another product's vulnerability.
4. Otherwise, the result is "undetermined".

If NVD excludes the product but the issuer names the line in use as affected, the conflict is "undetermined" (e.g. CVE-2023-3446).

When NVD lists only specific versions and the issuer gives a range, the issuer wins, because NVD sometimes lists only the last affected version of a line (e.g. CVE-2026-48615 in Node.js).

A CVE published after the line in use reached end of support, whose affected ranges mention only newer lines, is also "undetermined" (e.g. PostgreSQL 13). Issuers do not assess lines that have ended, so being outside the range is no evidence of "not affected". End dates come from endoflife.date.

Principles:

- Never guess when comparing versions that cannot be parsed.
- Return "not affected" only with evidence.
- When ranges overlap, prefer the fixed version in the same line (major.minor).

Version comparison is in `versions.py`. Besides semver, it supports formats such as `1.1.1k`, `9.3p1` and `9.0.0.M1`.

Java (`version_scheme` `openjdk` or `java`) versions such as `8u392`, `1.8.0_392`, `1.8.0.392.b08` (RHEL) and `jdk-17.0.9+9` are normalized to forms like `8.0.392` and `17.0.9` before comparison. Oracle's CVEs list only the last affected version of each line (`8u391` means 8u391 and earlier). Up to the 8 line, the OpenJDK release contemporary with Oracle's `8u391` is `8u392`, so versions before the next update (`8u401`) are treated as affected. Oracle Java SE does not take CVEs that apply only to the Performance Pack build (`-perf`); for OpenJDK they are "undetermined".

### OS packages (`backend/app/distro.py`)

With `install_type=distro` and `os`, the fixed version published by the OS is compared with the package version using the same rules as dpkg / rpm.

- If the OS says the line in use is affected, it is trusted even when the upstream range does not include it. If the fix is in a different line, the vulnerability is treated as introduced in a newer line and excluded. After end of support as described above, however, it is "undetermined".
- A line that cannot be confirmed as shipped by that OS is treated as a third-party repository build and is "undetermined". The same applies to versions newer than the newest one the OS shipped, and to epochs larger than the OS's.
- Modules (RHEL 8 and others) are compared only with fixes in the same stream. When borrowing RHEL data, build numbers that differ between OSes are removed before comparison.
- AlmaLinux / Rocky use their own data first and fall back to RHEL's.
- Ubuntu lists the affecting CVEs per package, so a CVE that is not listed is "not affected". CVEs published within the last 14 days are excluded. For other OSes, missing data means "undetermined".
- CVEs not found by the NVD search but marked affected by the OS are also linked to the product. They are not used to judge upstream builds.

## Product lookup (`backend/app/lookup.py`)

If the name matches a registered product, that product is used. Otherwise, the NVD product dictionary (CPE) is searched, and a product is created from the candidate the user picks.

- `lookups`: request, candidates and failure reason per search term. Candidates are reused for one day.
- `products.origin`: `catalog` (bundled YAML) or `user` (added by lookup). If the same slug later enters the catalog, it changes to `catalog`.
- `products.requested_at`: when a fetch was requested from the UI. It is cleared once the fetch completes. A failure reason is kept in `lookup_error`.

The daemon worker checks for requests every 2 seconds in a separate thread with its own advisory lock, so requests do not wait behind a long scheduled fetch. In single-run mode (`--once`), they are processed once before the scheduled fetch.

The scheduled fetch and lookups in the same process share one NVD rate-limit budget (`nvd.pace`). The wait is 6.2 seconds per request, or 0.7 seconds with an API key.

The product names used by issuers are collected from the CVEs that NVD links to the product. OS package names are unknown, so OS fix data is not used.

## Application libraries (`backend/app/apps.py`)

Separately from server middleware, the libraries an application uses are matched against OSV.

![Application library flow: imported purls are queried on OSV and recomputed into app_findings](images/app-libraries.drawio.svg)

<details>
<summary>Text version</summary>

```
import in the UI ─▶ api: parse with sbom.py ─▶ applications / app_components
                                                     │ purl (with version)
worker: sources/osv.py ─▶ OSV querybatch ─▶ osv_queries (matching ids per version)
                     └──▶ /v1/vulns/{id} ─▶ osv_vulns (changed records only)
                                                     ▼
                 apps.recompute ─▶ app_findings, recommended version (app_components.upgrade)
```

</details>

| Table | Contents |
|---|---|
| `applications` | Name, environment, owner, internet exposure, the asset it runs on (optional), last imported format |
| `app_components` | Libraries: purl with version, OSV ecosystem name (empty for unsupported types), whether it is a direct dependency (NULL if unknown), recommended version |
| `osv_queries` | Ids of the records OSV returned per purl. Also used to verify recommended versions |
| `osv_vulns` | OSV records. CVE aliases are kept in `cve_ids` to link KEV / EPSS / JVN. `withdrawn` marks withdrawn records |
| `app_findings` | Results per library. Due dates follow the same rules as `findings` |

- **Only package names and versions (purl) are sent to OSV.** The api makes no outside connections; the worker does the queries. Right after an import, they start within 2 seconds in the same thread as lookups. Periodic rechecks run every 2 hours.
- Records are fetched again only when `modified` changes. If a record for a version fails to fetch, the query result for that version is not saved; it stays pending and is retried next time.
- Judgement (`packages.py`) checks each record OSV returned against the record's ranges (`SEMVER` / `ECOSYSTEM`, the `versions` list). If the ranges exclude the version, the conflict is "undetermined"; if the version cannot be compared, OSV's result is used. Comparison is semver for npm, Go and crates.io, PEP 440 for PyPI, and numeric-only versions for Maven and others.
- Aliases of the same vulnerability (GHSA and PYSEC, for example) are merged into one. Withdrawn records are not counted.
- CVSS is computed from the record's CVSS 3.x vector. Without one, the NVD score is used, and failing that GitHub's rating (CRITICAL and so on) is used for the priority only.
- The recommended version is found by trying the fixed versions from known records in ascending order: the smallest one that is outside every range and has no matches when queried in OSV. Pre-releases are not recommended if a stable version is in use. The worker queries unverified versions, retrying up to 5 times.
- These are kept in tables separate from the servers' `findings`, because the identifiers are OSV ids rather than CVEs and they are not tied to assets and products. Risk acceptance and Slack notifications are not supported yet.

## Upgrade plan (`backend/app/plan.py`)

For each candidate version, the same matching is run again and the results are compared. Because it does not just add up per-CVE fixed versions, it also finds CVEs that newly apply to the target.

- Candidates for upstream builds: the latest release of the same line and of each newer supported line.
- Candidates for OS packages: the newest fixed version published by the OS. Versions that need Ubuntu Pro are shown separately.
- Recommended: among supported candidates that leave no critical or high vulnerabilities, the one with the smallest change. If none, the one with the fewest remaining. When moving to a newer line, lines that end within 180 days are avoided.
- CVEs that only change from "affected" to "undetermined" are not counted as removed.

## Priority

| Priority | Condition | Due (default) |
|---|---|---|
| Critical | Listed in KEV | 3 days |
| High | Internet-facing, and CVSS 9.0 or higher or EPSS in the top 5% | 7 days |
| Medium | CVSS 7.0 or higher, or not yet scored | 30 days |
| Low | Everything else | None |

The due date counts from the day the finding reached that priority.

## Automatic reports (`backend/app/ingest.py`)

- The token is `HMAC(INGEST_SECRET, asset name)`. It is not stored in the database, and a leaked token cannot read or change other assets. To revoke tokens, change `INGEST_SECRET` and redistribute the tokens to every server.
- Each report replaces the automatically collected entries of that asset. Official builds registered by hand and attributes set in the UI are kept.
- A report with zero entries is treated as a failed collection and rejected, leaving existing data intact.

## Members and sign-in (`backend/app/members.py`)

- `users` holds each member's ID (or IAP email), role (`viewer` < `editor` < `admin`) and scrypt password hash. `sessions` holds only SHA-256 hashes of session tokens; `login_attempts` feeds the lockout.
- Every `/api` route except `/healthz`, `/api/auth/login`, `/api/auth/logout` and `/api/ingest` resolves the member first; writes additionally require `editor` or `admin`. A member still on an initial password can only read their own account and change the password.
- The api trusts the identity headers because only the web can call it (`API_TOKEN`, plus service-to-service auth on Cloud Run). In `local` mode it accepts only the session token and ignores `x-actor`; in `iap` mode it accepts the email the web verified from the IAP signature.
- An initial password issued by an administrator is shown once, works for 7 days and must be changed at first sign-in. Disabling a member, or issuing a new initial password, ends their sessions.
- Sign-in attempts, member changes and password changes are written to `audit_logs`. Text typed as an ID that is not a member's is never stored: it stays out of `audit_logs`, and `login_attempts` keeps only a hash, because people sometimes type a password into the ID field. The worker deletes sign-in attempts after a day and ended sessions.

## Remediation status (`decisions`)

"Risk accepted" is stored with the priority, result and fix availability at the time of the decision. If any of them gets worse, a fix is released, or the expiry date passes, the `open_findings` view treats the finding as open again, and it is notified to Slack again.

## Failure behavior

- Sources are independent; if one stops, the others keep working. Failures are retried after at least 10 minutes and shown on the dashboard.
- Previous data is kept when a fetch fails.
- Products not yet fetched are shown as "pending", not "0".
- Failed Slack messages are resent next time.

## Possible next steps

1. Risk acceptance and notifications for application libraries, SBOM (VEX) export
2. Approval of risk acceptance, ticket integration
3. Permissions limited to certain assets or environments, an audit-log page, OIDC authentication
