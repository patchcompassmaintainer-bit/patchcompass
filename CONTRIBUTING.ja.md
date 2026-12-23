# 参加方法

[English](CONTRIBUTING.md) | **日本語**

Issue と Pull Request を歓迎します。脆弱性は公開の Issue ではなく、[SECURITY.md](SECURITY.md) の方法で報告してください。

## テスト

```sh
# バックエンド: lint、単体テスト、DB を使う結合テスト
docker compose -f docker-compose.test.yml run --rm --build test
docker compose -f docker-compose.test.yml down -v

# フロントエンド: テスト、型検査、ビルド
docker build frontend

# infra/gcp を変更したときだけ
docker run --rm -v "$PWD/infra/gcp":/w -w /w hashicorp/terraform:1.14 fmt -check -diff
```

CI では、スタックを起動してログインの確認も行います (`.github/workflows/ci.yml`)。

## 変更のしかた

- **照合ロジック**: 実際の CVE を再現するテストを `backend/tests/test_matching.py` (OS 標準版は `test_distro.py`) に足し、`scripts/verify_accuracy.py` (OS 標準版は `scripts/verify_os.py`) の結果を PR に書いてください。変わったら [docs/accuracy.md](docs/accuracy.ja.md) も更新します。
- **製品の追加**: `backend/catalog/default.yaml` に追記します。`cna_products` は実際の CVE レコードで使われる製品名を、`deb_packages` / `rpm_packages` はソースパッケージ名を確認してください。
- **DB の変更**: `backend/migrations/` に連番の SQL を追加します。公開済みのファイルは変更しません。
- **画面などの文言**: 英語と日本語の両方を、同じ意味で用意してください。既定は英語です。
- **文書**: 英語版が正本です。変更したら日本語版 (`*.ja.md`) も更新するか、更新が必要なことを PR に書いてください。
- **依存関係**: `backend/pyproject.toml` を編集し、`backend/uv.lock` を作り直します。イメージには、ロックファイルどおりのものが入ります。

  ```sh
  docker run --rm -v "$PWD/backend":/w -w /w ghcr.io/astral-sh/uv:0.14-python3.13-alpine uv lock
  ```
- **リリース**: 新しいバージョンを `backend/app/__init__.py`、`backend/pyproject.toml`、`frontend/package.json`、`frontend/package-lock.json`、`CHANGELOG.md` に書きます。一致しているかは `scripts/check-version.sh` (CI でも実行) が確かめます。

実在するサーバー名や社内の資産情報を、Issue、テスト、スクリーンショットに含めないでください。
