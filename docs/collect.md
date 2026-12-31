# Send reports from servers automatically

**English** | [日本語](collect.ja.md)

`scripts/collect.sh` can send a server's package inventory to PatchCompass. It does not run as a daemon and does not need root. Supported OSes are Ubuntu, Debian, RHEL, AlmaLinux and Rocky Linux; sending requires `curl`.

> [!IMPORTANT]
> Always use HTTPS. By default PatchCompass accepts connections only from its own machine, so first set it up as described in [Exposing it inside your organization](operations.md#exposing-it-inside-your-organization).

## 1. Enable the endpoint

It is enabled when `.env` contains `INGEST_SECRET`. A `.env` newly created by `setup.sh` already has it. Otherwise, add it:

```sh
echo "INGEST_SECRET=$(openssl rand -hex 24)" >> .env
docker compose up -d
```

## 2. Create a token for each server

```sh
./scripts/ingest-token.sh web-01
```

Asset names may contain only letters, digits, `.`, `_` and `-`.

## 3. Set up the server

Put `collect.sh` at `/usr/local/lib/patchcompass/collect.sh` and the token at `/etc/patchcompass/token` (owner root, mode 600).

`/etc/systemd/system/patchcompass-collect.service`:

```ini
[Unit]
Description=Send package inventory to PatchCompass
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
DynamicUser=yes
ProtectHome=yes
LoadCredential=token:/etc/patchcompass/token
Environment=PATCHCOMPASS_URL=https://patchcompass.example.com
ExecStart=/bin/sh -c 'PATCHCOMPASS_TOKEN_FILE="$$CREDENTIALS_DIRECTORY/token" exec /bin/sh /usr/local/lib/patchcompass/collect.sh web-01'
```

`/etc/systemd/system/patchcompass-collect.timer`:

```ini
[Unit]
Description=Send package inventory to PatchCompass daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
systemctl daemon-reload
systemctl start patchcompass-collect.service && journalctl -u patchcompass-collect.service -n 20
systemctl enable --now patchcompass-collect.timer
```

`LoadCredential` is not available on OSes with systemd older than 247 (Ubuntu 20.04, RHEL 8 and others). Instead, create a dedicated user that can read the token, and set `User=` and the token path directly.

## Behavior

- Each report replaces the previous automatically collected entries. Removed packages disappear from the list too.
- Environment, owner and internet exposure set in the UI, and official builds registered by hand, are kept. If the version of such an official build differs from the report, the product name appears in `skipped` in the response. To switch it to automatic collection, delete that product in the UI.
- Only products in the catalog are reported. Software installed without a package (tarballs, containers and so on) cannot be detected; register it by hand.
- Java is the exception: if the `java` on the PATH does not come from a package, its version is read with `java -version` and sent as an official build. If it overlaps with another version of the same product, the asset name becomes `web-01/java-path`.
