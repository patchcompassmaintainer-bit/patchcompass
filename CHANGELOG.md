# Changelog

Notable changes to PatchCompass. Versions follow [Semantic Versioning](https://semver.org/); while the version is 0.x, a minor
release may change behaviour. To upgrade, see [Backup and upgrade](README.md#backup-and-upgrade).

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

[0.1.1]: https://github.com/patchcompassmaintainer-bit/patchcompass/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/patchcompassmaintainer-bit/patchcompass/releases/tag/v0.1.0
