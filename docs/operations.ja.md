# 運用

[English](operations.md) | **日本語** | [简体中文](operations.zh-CN.md)

## 社内に公開する場合

資産一覧は攻撃者にとって弱点の地図になります。**インターネットには公開しないでください。**

既定ではこの端末からしか接続できません。公開する場合は、TLS に対応したリバースプロキシを前段に置き、`PUBLIC_URL` を設定してください。プロキシは元のホスト名を渡す必要があります。渡さないと、表示はできても登録や削除が失敗します。nginx の例:

```nginx
location / {
  proxy_pass http://127.0.0.1:3000;
  proxy_set_header Host $http_host;   # ポートも渡す (他サイトからの送信の判定で比較するため)
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
  client_max_body_size 3m;
}
```

あわせて `.env` に次を設定します。

- **`PUBLIC_URL`**: 利用者が開くアドレス (例: `https://patchcompass.example.internal`)。新しいメンバーへの案内文のリンクに使います。`https://` なら、ログインの Cookie が HTTPS 専用になります。そのアドレスで開けるようになってから設定してください。`https://` を設定したまま `http://` でログインすると、ブラウザーが Cookie を捨てるため、ログイン画面に戻ります。
- **`TRUSTED_PROXY_HOPS=1`**: 自前のリバースプロキシ1段が `X-Forwarded-For` を付けることを PatchCompass に伝えます。これで、ログインの失敗を利用者のアドレスごとに制限できます。プロキシがなければ `0` のままにします。このヘッダーは誰でも書けるため、`0` では無視します。
- **`RATE_LIMIT_PER_MINUTE`** (任意): 1つのアドレスが1分間に送れるリクエスト数です。超えた分には `429` を返します。あわせて、ログインの試行は1分間に10回までになります。`TRUSTED_PROXY_HOPS` の設定が必要です。回数は web コンテナのメモリ上で数えます。`0` (既定) では制限しません。

PatchCompass を公開デモとして見せるときは、`DEMO_ACCOUNT` と `DEMO_PASSWORD` も設定します。このメンバーは閲覧者で、ID とパスワードがログイン画面に表示されます。パスワードとロールは画面から変更できず、サンプルデータである旨の帯が全画面に出ます。公開してよいデータだけを入れ、`RATE_LIMIT_PER_MINUTE` と併用してください。

Google Cloud で動かす構成例 (IAP による SSO 付き、または公開デモ) は [infra/gcp](../infra/gcp/README.ja.md) にあります。

## バックアップと更新

バックアップ (メンバーとパスワードのハッシュも含め、すべてのデータが入ります):

```sh
docker compose exec -T db pg_dump -U patchcompass -Fc patchcompass > patchcompass.dump
```

更新 (先にバックアップを取ってください):

```sh
git fetch --tags && git checkout vX.Y.Z                  # 使いたいリリース。CHANGELOG.md を参照 (git pull だと未リリースの変更に追従します)
docker compose build --pull && docker compose pull db   # ベースイメージの修正も取り込む
docker compose up -d                                     # DB の変更は起動時に自動適用
```

復元。今のデータはすべて置き換わり、メンバー、パスワード、ログイン状態もバックアップ時点に戻ります。最初にデータベースを空にします。そうしないと、新しい版が追加したテーブルが残り、api が起動しなくなるためです。

```sh
docker compose stop api worker web
docker compose exec -T db psql -U patchcompass -d patchcompass -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
docker compose exec -T db pg_restore -U patchcompass -d patchcompass --no-owner --single-transaction < patchcompass.dump
docker compose up -d
```

復元したデータは、バックアップを取った版と同じか、それより新しい版の PatchCompass で動かしてください。動いている版は、画面のフッターに表示されます。更新後に前の版へ戻すときは、その版のタグをチェックアウトし、更新前に取ったバックアップを復元します。
