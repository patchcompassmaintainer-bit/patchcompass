# サーバーから自動で送る

[English](collect.md) | **日本語**

`scripts/collect.sh` は、サーバーのパッケージ情報を PatchCompass へ送れます。常駐せず、root 権限も不要です。対応 OS は Ubuntu、Debian、RHEL、AlmaLinux、Rocky Linux で、送信には `curl` が必要です。

> [!IMPORTANT]
> 通信には必ず HTTPS を使ってください。既定の設定ではこの端末からしか接続できないため、先に README の[「社内に公開する場合」](../README.ja.md#社内に公開する場合)を設定します。

## 1. 受け付けを有効にする

`.env` に `INGEST_SECRET` があれば有効です。`setup.sh` で新しく作った場合は設定済みです。ない場合は追加します。

```sh
echo "INGEST_SECRET=$(openssl rand -hex 24)" >> .env
docker compose up -d
```

## 2. サーバーごとのトークンを作る

```sh
./scripts/ingest-token.sh web-01
```

資産名に使えるのは、英数字と `.` `_` `-` です。

## 3. サーバーに設定する

`collect.sh` を `/usr/local/lib/patchcompass/collect.sh` に、トークンを `/etc/patchcompass/token` (所有者 root、権限 600) に置きます。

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

systemd 247 より古い OS (Ubuntu 20.04、RHEL 8 など) では `LoadCredential` を使えません。代わりに、トークンを読める専用の利用者を作り、`User=` とトークンのパスを直接指定してください。

## 動作

- 報告するたびに、前回の自動収集分を置き換えます。削除したパッケージは一覧からも消えます。
- 画面で設定した環境・担当・外部公開と、手で登録した公式版は残ります。公式版の版が報告と違うときは、応答の `skipped` に製品名が入ります。自動収集に切り替えるには、その製品を画面で削除してください。
- 対象は製品カタログにあるものだけです。パッケージを使わずに入れたもの (tar、コンテナなど) は検出できません。手で登録してください。
- 例外は Java です。PATH 上の `java` がパッケージのものでなければ、`java -version` を実行して版を調べ、公式版として送ります。資産名は、同じ製品の別の版と重なるときに `web-01/java-path` になります。
