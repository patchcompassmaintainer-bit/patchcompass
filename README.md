# PatchCompass

**English** | [日本語](README.ja.md) | [简体中文](README.zh-CN.md)

**Which version should we move to, which vulnerabilities will that remove, and what will be left?** PatchCompass is a self-hosted dashboard that answers this, with evidence, for the middleware on your Linux servers (nginx, PostgreSQL, Tomcat and others).

![PatchCompass: the dashboard, the upgrade plan and a vulnerability's details](docs/images/demo.gif)

- **[Try the live demo](https://patchcompass-web-892122857266.asia-northeast1.run.app)**: sign in with the view-only account shown on the sign-in page. It runs on sample data, and may be reset or taken down at any time.
- **Ask Claude about the same data**: add the demo's read-only [MCP server](#use-it-from-claude-and-other-ai-assistants-mcp), then ask "What should I update first?"

  ```sh
  claude mcp add --transport http patchcompass-demo https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
  ```

  Codex, Qwen Code and other assistants that speak MCP can use it too: see [From other assistants](#from-other-assistants).
- **Follow along**: newly exploited and critical vulnerabilities, with the fixed version, and release news on [Bluesky](https://bsky.app/profile/patchcompass.bsky.social). Project news is also on [X](https://x.com/PatchCompassOSS) (in Japanese) and [Threads](https://www.threads.com/@patchcompass) (in Traditional Chinese).

> [!NOTE]
> This project is at an early stage of development.

## Features

**1. Compares upgrade targets.** It re-checks the latest release of each line and lists the vulnerabilities that go away, remain or newly apply, next to the end of support. For example, PostgreSQL 13.14 (data as of 20 December 2026):

| Target | Support | Removed | Remaining | Undetermined |
|---|---|---|---|---|
| 13.23 (same line) | Ended | 12 | 40 | 59 |
| **15.20 (recommended)** | Until 2027-11-11 | 52 | 0 | 2 |
| 16.16 | Until 2028-11-09 | 52 | 0 | 2 |

![Upgrade plan: for each installed product, the candidate versions with the vulnerabilities removed, remaining and newly affecting](docs/images/upgrade-plan.png)

13.23 has many undetermined results because some vulnerabilities were published after the 13 line reached end of life, and the issuers did not assess that line. They are not counted as "not affected".

**2. Knows how the software was installed.** Upstream builds are judged against the upstream affected ranges; OS packages against the fixes published by Ubuntu, Debian, RHEL, AlmaLinux and Rocky Linux. Packages from nginx.org or PGDG are never marked "not affected" because of OS data. Fixes that require Ubuntu Pro are shown separately.

**3. Says "undetermined" when it does not know.** Every result comes with its reason and source.

**4. Publishes its accuracy, and anyone can re-measure it.** The [results](docs/accuracy.md), measured against the vendors' official vulnerability lists, and the scripts used are included.

It also offers priorities and due dates based on confirmed exploitation (CISA KEV), exploit probability (EPSS) and internet exposure, end-of-support dates for products and operating systems, Slack notifications, Japanese advisories from JVN, [members with roles](#members-and-roles), and a [read-only MCP server](#use-it-from-claude-and-other-ai-assistants-mcp) for Claude and other AI assistants.

**5. Looks up products without registering assets.** [Just type a product name](#look-up-a-product) to see related vulnerabilities and upgrade targets, even for products outside the built-in catalog.

**6. Checks application libraries too.** It [imports the libraries an application uses](#check-application-libraries), such as Next.js, from lock files or SBOMs and matches them against OSV.

The web UI is available in English (default), Japanese and Simplified Chinese, with light and dark themes. See [Language](#language).

### When another tool fits better

Depending on your goal, these tools may suit you better. They can also be used alongside PatchCompass.

| Goal | Options |
|---|---|
| Scan every package on a server | [Vuls](https://github.com/future-architect/vuls), [DeaconGuard](https://github.com/Cloudopsshell/deaconguard) |
| Scan container images or lock files | [Trivy](https://github.com/aquasecurity/trivy), [Grype](https://github.com/anchore/grype), [OSV-Scanner](https://github.com/google/osv-scanner) |
| Manage SBOMs, create VEX | [Dependency-Track](https://github.com/DependencyTrack/dependency-track), [SBOMHub](https://github.com/youichi-uda/sbomhub) |
| Include network devices, track remediation as a team | [heretix](https://github.com/TITeee/heretix-management) |
| Research CVEs across many sources | [CVE Intel](https://github.com/Fazmin/cve-intel), [OpenCVE](https://github.com/opencve/opencve) |

PatchCompass does not scan container images, manage SBOMs or VEX, or handle assignments and approval workflows. Library matching covers only the lists you import.

Built-in catalog: nginx, Apache HTTP Server, Tomcat, PostgreSQL, MySQL, MariaDB, Redis, OpenSSL, OpenSSH, PHP, Node.js, HAProxy, RabbitMQ, OpenJDK, Oracle Java SE

## Getting started

Requirements: Docker with Docker Compose v2, the `openssl` command, and outbound HTTPS.

```sh
git clone https://github.com/patchcompassmaintainer-bit/patchcompass.git
cd patchcompass
./scripts/setup.sh            # creates .env with random passwords
docker compose up -d --build
grep INITIAL_ADMIN .env          # the first administrator
```

Open <http://localhost:3000> and sign in with `INITIAL_ADMIN_ID` and `INITIAL_ADMIN_PASSWORD`. Go to Assets and import `examples/assets.csv` to try it out. The first fetch of vulnerability data takes about 15 seconds to a minute per product.

In some environments, such as Colima on macOS, the configuration files can only be mounted if the repository is under your home directory.

### CSV format

| Column | Required | Description |
|---|---|---|
| `asset` | Yes | Asset name. If one server runs the same product more than once, split it, e.g. `app-01/instance-a` |
| `product` | Yes | Product `slug` (e.g. `nginx`). For a product added by lookup, the last part of its result page URL |
| `version` | Yes | Version in use |
| `install_type` | | `upstream` (official build, default) or `distro` (OS package installed with apt / dnf) |
| `os` | | Used to match `distro` packages: `ubuntu:20.04` `22.04` `24.04` `26.04`, `debian:12` `13`, `rhel` / `almalinux` / `rocky` with `:8` `:9` `:10` |
| `internet_facing` | | `true` raises the priority. Blank leaves it unchanged (`false` for new rows) |
| `environment`, `owner` | | Environment and owner. Blank leaves them unchanged; `-` clears them |

Rows with the same asset and product are overwritten. Assets missing from the CSV are not deleted.

For OS packages, `version` must be the full package version, such as `1.24.0-2ubuntu7.5`. Run the following on a server to create the CSV. It only reads, and makes no outside connections. Packages from nginx.org, PGDG and NodeSource are output as official builds. If the `java` on the PATH does not come from a package, the version from `java -version` is output as an official build.

```sh
ssh web-01 sh -s < scripts/collect.sh > web-01.csv
```

### Send reports from servers automatically

Servers can send the `collect.sh` result daily to keep assets up to date. See [docs/collect.md](docs/collect.md). Each server has its own token, which can only update that asset. Servers that have not reported for 7 days or more are shown on the dashboard.

## Look up a product

Enter a product name in Look up a product. With a version, it shows whether that version is affected and compares upgrade targets. Without one, it lists related vulnerabilities without judging them.

For a product outside the catalog, it searches the NVD product dictionary for candidates (about 10 seconds to a minute). When you pick a candidate, its vulnerabilities and releases are fetched (about 20 seconds to a minute). You can then register the product as an asset.

Below the search box, **Browse products not in the catalog** lists the products on endoflife.date that are not in the catalog (about 470 as of December 2026), with filters for category and name. Choosing one starts the fetch right away when endoflife.date gives its NVD identifier (about half of them); otherwise you pick a candidate from the NVD product dictionary first. The worker refreshes the list once a day. The MCP tool `browse_product_directory` returns the same list.

- **The worker must be running.** All outside requests are made by the worker. On Cloud Run the worker is a scheduled job, so the candidate search and the fetch each proceed at its next run.
- **Only what identifies the product is sent out.** NVD receives the product name you typed and the identifier of the candidate you picked; endoflife.date is asked for that product's releases. Versions and asset details are never sent. Do not type company or server names into the product field.
- **Accuracy is not measured for products outside the catalog.** Identifiers of catalog products were checked by hand; those of looked-up products are derived automatically from NVD records.
- **Looked-up products are judged only from upstream data (NVD and the CVE issuer).** Even if registered as an OS package, OS fix data is not used, and vulnerabilities within the upstream range are "undetermined".

## Check application libraries

In Applications, name an application and import its list of libraries. Importing again under the same name replaces the list. The worker queries OSV and shows results within seconds to tens of seconds.

| Format | What is read |
|---|---|
| `package-lock.json` (v2 / v3) | Each library in `packages`. Those used by the root and workspaces are "direct" |
| CycloneDX JSON | `purl` of `components`. With `dependencies`, direct and transitive are distinguished |
| SPDX JSON | `purl` of `packages`. With `DEPENDS_ON` / `DEPENDENCY_OF`, direct and transitive are distinguished |
| `requirements.txt` | Only `name==version` lines. Lines with ranges are skipped |

- Files up to 2 MB and up to 10,000 libraries. If anything is invalid, nothing is registered.
- Priorities and due dates follow the same rules as server vulnerabilities (KEV and EPSS are looked up through CVE aliases). Counts are kept separately from server vulnerabilities.
- The "recommended version" is the smallest version that fixes every known vulnerability of the library. It is also confirmed with OSV to have no known vulnerabilities. Compatibility is not considered.
- **Only package names and versions (purl) are sent to OSV.** Application names and asset details are not.
- Supported ecosystems include npm, PyPI, Maven, Go, crates.io, RubyGems, NuGet and Packagist. Other types, and entries without an identifier (purl), are listed as "not checked" and never as "not affected".
- Versions with qualifiers, as in Maven (`-RC1`, `.Final`), are not compared with ranges; OSV's result is used. A recommended version may not be available for them.
- Withdrawn records are not counted.
- Risk acceptance and Slack notifications are not supported yet for libraries.

## Track remediation

On a CVE page, you can mark each asset as "In progress" or "Risk accepted". Accepting a risk requires a reason and an expiry date; until then, the finding is excluded from counts, lists and notifications. It returns to the list automatically when the expiry date passes, its priority rises, or a fixed version is released.

## Members and roles

Each person signs in with their own ID and password. The first administrator comes from `INITIAL_ADMIN_ID` and `INITIAL_ADMIN_PASSWORD` in `.env`, and is created only while there are no members; changing `.env` later does not change existing members. After the first sign-in, change that password on **Account**, so that the one written in `.env` no longer works.

| Role | Can do |
|---|---|
| Viewer | View everything except member management |
| Editor | Also add, change and delete assets and apps, add products, record decisions, and start a data update |
| Administrator | Also delete products and manage members |

To add someone, an administrator opens **Members**, enters an ID, a display name and a role, and sends the invitation shown on screen to that person. It contains the address, the ID and an initial password that works for 7 days; on first sign-in the person sets their own password (12 characters or more). The initial password is shown only once. If someone forgets their password or it expires, an administrator issues a new initial password on their member page.

- To stop someone signing in, disable them; they are signed out at once. Disabled members can be deleted. The audit log keeps their ID.
- Administrators cannot change their own role or status, so at least one active administrator always remains.
- Failed sign-ins are counted over 15 minutes, and further tries are refused for up to 15 minutes after:
  - 10 failures for the same ID from the same address. Without a reverse proxy and `TRUSTED_PROXY_HOPS`, all addresses count as one, so this is 10 failures for the ID from anyone.
  - 50 failures for the same ID from any addresses, or 50 failures from the same address for any IDs.

  So someone on your network can keep a member out by failing on purpose. A new initial password from an administrator ends the lock.
- If an administrator is locked out or forgets their password, run `./scripts/reset-password.sh ID` on the host (the stack must be running; not for `AUTH_MODE=iap`). It prints a new initial password and ends the lock.
- Changing your password signs you out in your other browsers. Ten wrong entries of the current password stop the change form for 15 minutes.
- The audit log has no page yet. To read it: `docker compose exec db psql -U patchcompass -c "SELECT at, actor, action, detail FROM audit_logs ORDER BY id DESC LIMIT 50"`. It is never trimmed automatically.
- IDs are not recycled safely: audit logs and decisions record the ID as text, so a new member given a former member's ID appears under the same name.
- Sessions end after 12 hours without use, and after 7 days at most.
- Automatic reports from servers (`/ingest`) and the MCP server do not use members: reports carry a token per asset, the MCP server runs with your access to Docker on the host, and over HTTP it takes one shared token.

With `AUTH_MODE=iap` (Google Cloud), people sign in with their Google account and are added by email address; see [infra/gcp](infra/gcp/README.md).

## Use it from Claude and other AI assistants (MCP)

Run the following on the machine that hosts PatchCompass:

```sh
claude mcp add --scope user patchcompass -- "$PWD/scripts/mcp.sh"
```

You can then ask questions such as "What should I update first?" or "Which PostgreSQL line should I move to?". In Claude Desktop, add `{"patchcompass": {"command": "/absolute/path/scripts/mcp.sh"}}` to `mcpServers` in the configuration file.

- It is read-only: it cannot register or delete assets, and it connects to the database read-only.
- It runs inside the running container over standard input and output, so it opens no ports. Only people who can use Docker on this machine can use it.
- Its wording (reasons for results and so on) follows `APP_LANGUAGE` in `.env`: `en` (default), `ja` or `zh`.
- **Depending on the question, asset names, owners, versions and vulnerabilities are sent to the AI provider.** Check your organization's policies before using it.

### From other machines (HTTP)

To let people on other machines use the same tools, run the MCP server over HTTP. Add two values to `.env`, then start the `mcp` service, which is not started by default:

```sh
echo "MCP_TOKEN=$(openssl rand -hex 32)" >> .env        # what assistants must send
echo "MCP_DB_PASSWORD=$(openssl rand -hex 24)" >> .env  # for a database role that can only read
docker compose --profile mcp up -d
```

It listens on `127.0.0.1:8001` at the path `/mcp`. Put your TLS reverse proxy in front of it, as for the web, and give people the address and the token:

```sh
claude mcp add --transport http patchcompass https://patchcompass.example.com/mcp --header "Authorization: Bearer <MCP_TOKEN>"
```

- **The token is one shared secret, not a member.** Anyone who has it can read what the tools return (assets, versions, vulnerabilities, decisions), whatever their role in the web UI, and calls are not recorded per person. To withdraw access, change `MCP_TOKEN` and run the `up` command again. The server does not start without a token of at least 32 characters.
- It connects to the database as the role `patchcompass_mcp`, which the api creates when `MCP_DB_PASSWORD` is set. The role can only read, and cannot see members, sessions or the audit log. Without `MCP_DB_PASSWORD` it uses the application's own role with read-only transactions.
- `MCP_RATE_LIMIT_PER_MINUTE` limits each client address (0 = no limit, the default): that many requests per minute, ten times as many per hour, and four times as many per minute from all addresses together; more are answered with `429`. It needs `TRUSTED_PROXY_HOPS`, like the web's limit. A question to an assistant makes 1 to 15 requests.
- `MCP_ALLOWED_HOSTS` (for example `patchcompass.example.com`) refuses requests made under any other host name.
- Each request stands alone: there are no sessions to lose when the service restarts.
- Include `--profile mcp` in later `docker compose` commands (`up -d --build` when upgrading, `down`), or the service is left as it is.

### From other assistants

The server speaks standard MCP (standard input and output, and Streamable HTTP), so it is not tied to Claude. The commands below follow the documentation of [Qwen Code](https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/) and [Codex](https://developers.openai.com/codex/mcp) as of December 2026; we have not run them with those tools ourselves. The notes above (read-only, what is sent to the AI provider, the shared token) apply in the same way.

The public demo:

```sh
qwen mcp add --scope user --transport http patchcompass-demo https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
codex mcp add patchcompass-demo --url https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
```

On the machine that hosts PatchCompass:

```sh
qwen mcp add --scope user patchcompass "$PWD/scripts/mcp.sh"
codex mcp add patchcompass -- "$PWD/scripts/mcp.sh"
```

Over HTTP with the token, in `~/.qwen/settings.json` for Qwen Code and in `~/.codex/config.toml` for Codex (which reads the token from the environment variable named there):

```json
{"mcpServers": {"patchcompass": {"httpUrl": "https://patchcompass.example.com/mcp", "headers": {"Authorization": "Bearer <MCP_TOKEN>"}}}}
```

```toml
[mcp_servers.patchcompass]
url = "https://patchcompass.example.com/mcp"
bearer_token_env_var = "PATCHCOMPASS_MCP_TOKEN"
```

Other assistants that read an `mcpServers` setting (Cursor, Cline and others) take the same address or the same `scripts/mcp.sh` command; the key names differ from tool to tool, so check the tool's documentation.

## Configuration

Settings go in `.env`. See [.env.example](.env.example) for the full list.

- **`NVD_API_KEY`**: [free to obtain](https://nvd.nist.gov/developers/request-an-api-key); makes fetching faster.
- **`CVE_LIST_SYNC`**: set to `1` to also read the [CVE List](https://github.com/CVEProject/cvelistV5) every 10 minutes, so that a new CVE naming an installed product shows up before NVD relays it (NVD is read every 2 hours). NVD's record replaces it when it arrives. Off by default.
- **`SLACK_WEBHOOK_URL`**: no notifications are sent if unset.
- **`APP_LANGUAGE`**: language of Slack notifications and the MCP server, `en` (default), `ja` or `zh`. Run `docker compose up -d` after changing it.
- **Adding products**: add a YAML file to `backend/catalog/` and run `docker compose restart api worker`. See [default.yaml](backend/catalog/default.yaml) for the format.

### Language

The web UI is in English by default, and also comes in Japanese and Simplified Chinese. Use the language menu in the header to switch; the choice is stored per browser in the `lang` cookie for one year. The browser's language setting is not used. Dates and times are shown in the `TZ` time zone from `.env` (default `Asia/Tokyo`). Text returned by the API, such as reasons for results and error messages, follows the selected language. Slack notifications and the MCP server follow `APP_LANGUAGE`.

The menu next to it switches between the light and the dark theme. Until you choose, the page follows your device's setting; the choice is stored in the `theme` cookie for one year.

### Exposing it inside your organization

An asset list is a map of your weak points for an attacker. **Do not expose PatchCompass to the internet.**

By default it accepts connections only from this machine. To make it available internally, put a TLS reverse proxy in front of it and set `PUBLIC_URL`. The proxy must pass the original host name; otherwise pages load but registering and deleting fail. Example for nginx:

```nginx
location / {
  proxy_pass http://127.0.0.1:3000;
  proxy_set_header Host $http_host;   # keeps the port, which the cross-site check compares
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
  client_max_body_size 3m;
}
```

Also set these in `.env`:

- **`PUBLIC_URL`**: the address people open (e.g. `https://patchcompass.example.internal`). Invitations to new members link to it, and with `https://` the sign-in cookie is HTTPS-only. Set it only once that address works: with an `https://` value, signing in over plain `http://` returns to the sign-in page, because browsers drop the cookie.
- **`TRUSTED_PROXY_HOPS=1`**: tells PatchCompass that one reverse proxy of yours sets `X-Forwarded-For`, so failed sign-ins are limited per person's address. Leave it at `0` without a proxy; the header is then ignored, because anyone could write it.
- **`RATE_LIMIT_PER_MINUTE`** (optional): the number of requests one address may make per minute; more are answered with `429`. Sign-in attempts are limited to 10 per minute as well. It needs `TRUSTED_PROXY_HOPS`, and counts in the memory of the web container. `0` (the default) means no limit.

To show PatchCompass to the public as a demo, set `DEMO_ACCOUNT` and `DEMO_PASSWORD` too. That member is a viewer whose ID and password are printed on the sign-in page; its password and role cannot be changed in the app, and a banner tells visitors that the data is sample data. Use it only with data you are willing to publish, together with `RATE_LIMIT_PER_MINUTE`.

An example deployment on Google Cloud (with SSO through IAP, or as a public demo) is in [infra/gcp](infra/gcp/README.md).

### Backup and upgrade

Back up (the dump contains everything, including members and their password hashes):

```sh
docker compose exec -T db pg_dump -U patchcompass -Fc patchcompass > patchcompass.dump
```

Upgrade, after taking a backup:

```sh
git fetch --tags && git checkout vX.Y.Z                  # the release you want, from CHANGELOG.md (git pull instead follows unreleased changes)
docker compose build --pull && docker compose pull db   # also pick up base image fixes
docker compose up -d                                     # database changes are applied at startup
```

Restore. This replaces all current data, so members, passwords and sessions go back to what they were at the time of the dump. The database is emptied first, because tables added by a newer version would otherwise stay behind and stop the api from starting:

```sh
docker compose stop api worker web
docker compose exec -T db psql -U patchcompass -d patchcompass -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
docker compose exec -T db pg_restore -U patchcompass -d patchcompass --no-owner --single-transaction < patchcompass.dump
docker compose up -d
```

Run a restored dump with the same version of PatchCompass that made it, or a newer one. The running version is shown in the page footer. To go back to an older version after an upgrade, check out its tag and restore the dump taken before the upgrade.

## Limitations

- **OS packages (`distro`) need `os`.** Without it, vulnerabilities within the upstream range are "undetermined".
- **Packages from third-party repositories registered as `distro` are "undetermined",** because OS fix data does not apply to them. If they are the same as upstream, register them as `upstream`.
- **RHEL-based systems have more "undetermined" results.** For old module streams and CVEs without OS data, "not affected" is not asserted.
- **Lines past end of support have more "undetermined" results,** because issuers often do not assess them for vulnerabilities published later.
- Vulnerabilities fixed only in Ubuntu Pro (ESM) are "affected" unless the fix is applied.
- **Vulnerabilities in bundled libraries may be missed** when the CVE is registered only for the library (e.g. CVE-2025-48976 in Commons FileUpload bundled with Tomcat, CVE-2026-23865 in FreeType bundled with OpenJDK).
- **OpenJDK is judged from Oracle's CVEs.** OpenJDK sometimes marks a line as affected that Oracle does not list, which leads to misses. CVEs that Oracle lists only for the Performance Pack build (`8u401-perf`) are "undetermined" for OpenJDK 8.
- Configuration and the features in use are not considered. An "affected" result may not matter if the affected feature is not used.
- Always confirm with the vendor's official information before making a final decision.
- Upgrade plans do not consider configuration or API compatibility, or data migration effort. The latest release of each line depends on endoflife.date.

Matching accuracy and how it is measured are described in [docs/accuracy.md](docs/accuracy.md).

## Data sources

| Source | Used for | Interval |
|---|---|---|
| [NVD API](https://nvd.nist.gov/developers) (including CVE issuer data) | Vulnerabilities and affected ranges | 2 hours |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Confirmed exploitation | 1 hour |
| [EPSS](https://www.first.org/epss/) (FIRST) | Exploit probability | 1 day |
| [Ubuntu](https://ubuntu.com/security/cves) (through [OSV](https://osv.dev/)) | OS fixed versions | 2 hours |
| [Debian Security Tracker](https://security-tracker.debian.org/) | OS fixed versions | 12 hours |
| [Red Hat](https://access.redhat.com/security/data), [AlmaLinux](https://errata.almalinux.org/), [Rocky Linux](https://errata.rockylinux.org/) (partly through OSV) | OS fixed versions | 12 to 24 hours |
| [endoflife.date](https://endoflife.date/) | Latest releases and end-of-support dates | 1 day |
| [JVN](https://jvn.jp/) / [JVN iPedia](https://jvndb.jvn.jp/) | Japanese advisories | 1 hour |
| [OSV](https://osv.dev/) | Vulnerabilities in application libraries | 2 hours (and right after import) |

This product uses the NVD API but is not endorsed or certified by the NVD. Follow each provider's terms of use for its data. Asset details are never sent to the sources, but the queries to NVD and OSV reveal the registered products, the products you looked up, the kinds of OS, and the libraries your applications use.

## Development

See [docs/architecture.md](docs/architecture.md) for the design, [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute, and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

[Apache License 2.0](LICENSE)
