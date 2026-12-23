# Google Cloud へのデプロイ

[English](README.md) | **日本語**

> [!WARNING]
> この構成は `terraform validate` まで確認済みですが、実際の環境への適用は未検証です。検証用プロジェクトで試してから使ってください。Cloud SQL などの料金が発生します。ここでの Cloud SQL は PostgreSQL 17 で、Docker Compose は 18 です。そのため、Compose の環境で取ったバックアップは、そのままでは復元できません。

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
