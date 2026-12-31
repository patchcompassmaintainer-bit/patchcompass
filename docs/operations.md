# Operations

**English** | [日本語](operations.ja.md) | [简体中文](operations.zh-CN.md)

## Exposing it inside your organization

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

An example deployment on Google Cloud (with SSO through IAP, or as a public demo) is in [infra/gcp](../infra/gcp/README.md).

## Backup and upgrade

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
