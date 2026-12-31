# Changelog

Notable changes to PatchCompass. Versions follow [Semantic Versioning](https://semver.org/); while the version is 0.x, a minor
release may change behaviour. To upgrade, see [Backup and upgrade](docs/operations.md#backup-and-upgrade).

## [0.1.7] - 2026-12-28

### Fixed
- With `CVE_LIST_SYNC=1`, updates to the CVE List published between two reads were skipped, because only the latest
  update was read each time; about one new CVE in four arrived through NVD instead, later. Every update since the last
  read is now read, from the head of the list's own log. The first read after a start still takes the latest update only.

## [0.1.6] - 2026-12-27

### Added
- `CVE_LIST_SYNC=1` also reads the CVE List (the CVE Program's own records) every 10 minutes. A new CVE that names an
  installed product is stored and judged before NVD relays it, and NVD's record replaces it when it arrives. Off by
  default: without the setting nothing changes.

## [0.1.5] - 2026-12-24

### Changed
- The theme menu offers light and dark only. Until someone chooses, the page still follows the device's setting, and the
  menu shows which of the two that is.

## [0.1.4] - 2026-12-24

### Added
- Simplified Chinese: the web UI (language menu in the header), the text the api returns, Slack notifications and the MCP
  server (`APP_LANGUAGE=zh`), and `README.zh-CN.md`.
- A light and a dark theme, chosen in the header and remembered in the `theme` cookie. Until chosen, the page follows the
  device's setting, as before.

## [0.1.3] - 2026-12-23

### Added
- The MCP server can be used from other machines over HTTP: `docker compose --profile mcp up -d`. Every request needs
  `MCP_TOKEN`; the server connects as a database role that can only read (`MCP_DB_PASSWORD`), and
  `MCP_RATE_LIMIT_PER_MINUTE` limits each address. On a public demo (`DEMO_ACCOUNT`) it may run without a token, and then
  the limit is required.
- Google Cloud example: `mcp = true` adds the MCP server as its own Cloud Run service.

### Changed
- Google Cloud example: the default `rate_limit_per_minute` of a public demo is 60 instead of 120.

## [0.1.2] - 2026-12-23

### Added
- Public demo: with `DEMO_ACCOUNT` and `DEMO_PASSWORD`, a shared view-only member is shown on the sign-in page, and a banner
  says that the data is sample data. The account cannot be changed, disabled or locked for other visitors from the app.
- `RATE_LIMIT_PER_MINUTE`: a limit on requests per client address, answered with 429 (needs `TRUSTED_PROXY_HOPS`).
- Google Cloud example: `public_demo` opens the dashboard to the internet without IAP, with the two settings above.

### Changed
- Links no longer prefetch pages in the background. A page view of a list made about 40 requests; it now makes one.

## [0.1.1] - 2026-12-23

### Added
- The version is shown in the page footer and returned by the api's `/healthz`.
- `NOTICE` and this changelog.

### Changed
- Pages are served with a stricter Content-Security-Policy: scripts run only with a per-request nonce.
- Backend dependencies are declared in `backend/pyproject.toml` and pinned with hashes in `backend/uv.lock`, so Dependabot
  can update the versions that are actually installed. `requirements*.txt` and `requirements*.lock` are gone.
- Dependabot also watches the images in `docker-compose.yml`.

### Fixed
- Viewers are no longer shown links and hints for actions their role cannot use.

## [0.1.0] - 2026-12-23

First public release.

- Server middleware (Assets): register installed software by hand, from CSV or with `scripts/collect.sh`; matching uses NVD,
  the CVE issuer's data and OS vendor fixes (Ubuntu, Debian, Red Hat / AlmaLinux).
- Application libraries (Apps): import lock files or SBOMs and check them against OSV.
- Priorities and due dates from CISA KEV, EPSS and internet exposure; upgrade plans; end-of-support dates.
- Look up any product, including those on endoflife.date outside the catalog.
- Members and roles (Viewer, Editor, Administrator) with per-person sign-in; IAP single sign-on on Google Cloud.
- English and Japanese UI, Slack notifications, JVN advisories and a read-only MCP server.

[0.1.2]: https://github.com/patchcompassmaintainer-bit/patchcompass/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/patchcompassmaintainer-bit/patchcompass/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/patchcompassmaintainer-bit/patchcompass/releases/tag/v0.1.0
