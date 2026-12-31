# Google Cloud へのデプロイ

[English](README.md) | **日本語**

> [!WARNING]
> この構成のうち[公開デモ](#公開デモ)の形は、実際のプロジェクトに適用して確認しています。IAP を使う形は `terraform validate` までの確認です。検証用プロジェクトで試してから使ってください。Cloud SQL などの料金が発生します。ここでの Cloud SQL は PostgreSQL 17 で、Docker Compose は 18 です。そのため、Compose の環境で取ったバックアップは、そのままでは復元できません。

必要なもの: `gcloud`、`terraform` 1.9 以上、`docker`、組織に属する GCP プロジェクト。

```sh
cp terraform.tfvars.example terraform.tfvars   # 値を編集
export PROJECT=your-project REGION=asia-northeast1 TAG=0.1.0
gcloud auth application-default login
gcloud services enable cloudresourcemanager.googleapis.com serviceusage.googleapis.com --project $PROJECT

# 1. イメージ置き場を先に作る
terraform init
terraform apply -target=google_artifact_registry_repository.images

# 2. イメージを登録する (Cloud Run は linux/amd64)
gcloud auth configure-docker $REGION-docker.pkg.dev
R=$REGION-docker.pkg.dev/$PROJECT/patchcompass
docker buildx build --platform linux/amd64 --target runtime -t $R/backend:$TAG --push ../../backend
docker buildx build --platform linux/amd64 -t $R/web:$TAG --push ../../frontend

# 3. 残りを作る
terraform apply
```

- 表示された `url` を、`allowed_members` に含まれるアカウントで開きます。
- 画面を開ける人は IAP が決め、それぞれができる操作は PatchCompass が決めます。この2つは別の一覧です。新しい人は、`allowed_members` (Terraform) に含め、**メンバー** 画面でも登録します。`admin_email` の人が最初の管理者になり、**メンバー** 画面で他のメンバーとロールを登録します。IAP で許可されていても、メンバーに登録されていない人には、管理者への依頼を促す案内が表示されます。`admin_email` が使われるのは、メンバーが1人もいないときだけです。値を間違えてメンバーを管理できる人がいなくなったときは、`users` テーブルのその行の `login` を直してください (Cloud SQL Studio)。あとから変数を変えても反映されません。
- 更新時は新しいタグでイメージを登録し、`image_tag` を変えて `terraform apply` します。
- worker は15分ごとに起動します。画面の「今すぐ情報を更新」は次回の起動時に実行されます。
- **state には DB パスワードなどが平文で含まれます。** チームで使う場合は、アクセスを制限した GCS バックエンドを設定してください。
- `nvd_api_key` と `slack_webhook_url` は、`TF_VAR_nvd_api_key` のように環境変数で渡せます。

## MCP サーバー

`mcp = true` にすると、[読み取り専用の MCP サーバー](../../docs/mcp.ja.md#別の端末から使う-http)を Cloud Run サービスとして追加します。Claude などの AI アシスタントから PatchCompass を調べられます。

```sh
claude mcp add --transport http patchcompass "$(terraform output -raw mcp_url)" --header "Authorization: Bearer $(terraform output -raw mcp_token)"
```

- **このサービスの前段に IAP はありません。** アドレスはインターネットから届き、守っているのはトークンです。トークンを持つ人は、ツールが返す内容を読めます。トークンを変えるには `terraform apply -replace=random_password.mcp_token` を実行します。
- 専用のサービスアカウントで動き、DB には `patchcompass_mcp` というロールで接続します。このロールは読み取りしかできず、メンバー・ログイン状態・監査ログは見えません。アプリ本体の DB パスワードは渡されません。
- 1つのアドレスにつき、1分間に `mcp_rate_limit_per_minute` 回 (既定 30)、1時間にその10倍まで受け付けます。全アドレスの合計は、1分間にその4倍までです。回数はインスタンスごとに数えます。
- アドレスは `mcp_url` のものを使ってください。Cloud Run のもう一方のアドレスでのリクエストは拒否します。

## 公開デモ

`public_demo = true` にすると、IAP を前段に置かず、ダッシュボードをインターネットに公開します。サンプルデータで PatchCompass を見せるための設定です。プロジェクトが組織に属している必要はありません。

```sh
cp demo.tfvars.example terraform.tfvars   # 以降は上の手順と同じ
terraform output -raw admin_password      # 管理者は "admin" とこのパスワードでログイン
```

- 閲覧専用のメンバー `demo` で、誰でもログインできます。パスワードはログイン画面に表示され、画面からは変更できません。サンプルデータは `admin` でログインして登録します (**資産** で `examples/assets.csv` を取り込み)。登録した内容はすべて世界中から見えます。
- 1つのアドレスにつき、1分間に `rate_limit_per_minute` 回 (既定 60。ページを1回開くと約1回) のリクエストと、10回のログイン試行まで受け付けます。超えた分には `429` を返します。回数は web のインスタンス内で数えるため、`max_instances = 1` のままにしてください。制限を超えたリクエストも Cloud Run には届き、リクエストとして課金されます。費用の上限を決めるのは `max_instances` で、増加は[予算アラート](https://cloud.google.com/billing/docs/how-to/budgets)で気づけます。大量アクセスを Cloud Run に届く前に落とすには、Cloud Armor 付きのロードバランサーか、他社のプロキシを前段に置きます。
- `mcp = true` も指定すると、MCP サーバーはダッシュボードと同じく、トークンなしで公開されます: `claude mcp add --transport http patchcompass-demo "$(terraform output -raw mcp_url)"`。返すのは `demo` メンバーに見える内容だけで、レートリミットは無効にできません。固定費は増えません。サービスは呼び出されている間だけ動きます。
- 費用の大半は、常時課金される Cloud SQL です。`db-f1-micro` は最小のインスタンスで、SLA はありません。
- 最初の `terraform apply` の直後は、web から api を呼ぶ権限が反映されるまでの1〜2分、ログインに失敗することがあります。Cloud Run では `/healthz` が 404 になります。このパスは Cloud Run 側が予約しているためです。
