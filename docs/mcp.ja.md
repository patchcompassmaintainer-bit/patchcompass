# Claude などの AI アシスタントから使う (MCP)

[English](mcp.md) | **日本語** | [简体中文](mcp.zh-CN.md)

PatchCompass を動かしている端末で、次を実行します。

```sh
claude mcp add --scope user patchcompass -- "$PWD/scripts/mcp.sh"
```

「何から更新すべき?」「PostgreSQL はどの系列に移るのがよい?」のように質問できます。Claude Desktop では、設定ファイルの `mcpServers` に `{"patchcompass": {"command": "/絶対パス/scripts/mcp.sh"}}` を追加します。

- 回答の文言 (判定の理由など) は `.env` の `APP_LANGUAGE` に従います。既定は英語 (`en`) で、`ja` にすると日本語、`zh` にすると簡体字中国語になります。
- 参照専用で、資産の登録や削除はできません。DB にも読み取り専用で接続します。
- 起動中のコンテナ内で標準入出力を使って動くため、ポートは開きません。この端末で Docker を操作できる人だけが使えます。
- **質問に応じて、資産名・担当・バージョン・脆弱性が AI の提供元に送られます。** 社内の規程を確認してから使ってください。

## 別の端末から使う (HTTP)

ほかの端末の人にも同じツールを使ってもらうには、MCP サーバーを HTTP で動かします。`.env` に値を2つ加えてから、`mcp` サービスを起動します。このサービスは既定では起動しません。

```sh
echo "MCP_TOKEN=$(openssl rand -hex 32)" >> .env        # AI アシスタントが送るトークン
echo "MCP_DB_PASSWORD=$(openssl rand -hex 24)" >> .env  # 読み取りしかできない DB ロール用
docker compose --profile mcp up -d
```

`127.0.0.1:8001` のパス `/mcp` で待ち受けます。画面と同じく TLS のリバースプロキシを前段に置き、利用者にアドレスとトークンを伝えます。

```sh
claude mcp add --transport http patchcompass https://patchcompass.example.com/mcp --header "Authorization: Bearer <MCP_TOKEN>"
```

- **トークンは共有の秘密1つで、メンバーとは別です。** トークンを持つ人は、画面でのロールに関係なく、ツールが返す内容 (資産、バージョン、脆弱性、判断) を読めます。誰が呼び出したかは記録されません。利用をやめさせるには、`MCP_TOKEN` を変えて上の `up` をもう一度実行します。32文字以上のトークンがないと、サーバーは起動しません。
- DB には `patchcompass_mcp` というロールで接続します。`MCP_DB_PASSWORD` を設定すると、api が起動時に作ります。このロールは読み取りしかできず、メンバー・ログイン状態・監査ログは見えません。`MCP_DB_PASSWORD` がない場合は、アプリ本体のロールで、読み取り専用のトランザクションを使います。
- `MCP_RATE_LIMIT_PER_MINUTE` で、アドレスごとの回数を制限できます (0 = 制限なし、既定)。1分あたりその回数、1時間あたりその10倍、全アドレス合計で1分あたりその4倍までで、超えた分には `429` を返します。画面の制限と同じく `TRUSTED_PROXY_HOPS` が必要です。AI アシスタントへの質問1つで、1〜15回のリクエストになります。
- `MCP_ALLOWED_HOSTS` (例: `patchcompass.example.com`) を設定すると、それ以外のホスト名でのリクエストを拒否します。
- リクエストは1つずつ独立しています。サービスを再起動しても、切れるセッションはありません。
- 以後の `docker compose` コマンド (更新時の `up -d --build` や `down`) にも `--profile mcp` を付けます。付けないと、このサービスはそのまま残ります。

## ほかのアシスタントから使う

サーバーは標準の MCP (標準入出力と Streamable HTTP) で動くため、Claude 専用ではありません。以下のコマンドは、2026年12月時点の [Qwen Code](https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/) と [Codex](https://developers.openai.com/codex/mcp) の文書に従ったもので、これらのツールでの動作は確認していません。上記の注意 (読み取り専用であること、AI の提供元に送られる情報、共有のトークン) は同じように当てはまります。

公開デモ:

```sh
qwen mcp add --scope user --transport http patchcompass-demo https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
codex mcp add patchcompass-demo --url https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
```

PatchCompass を動かしているマシン上:

```sh
qwen mcp add --scope user patchcompass "$PWD/scripts/mcp.sh"
codex mcp add patchcompass -- "$PWD/scripts/mcp.sh"
```

トークンを使って HTTP でつなぐ場合。Qwen Code は `~/.qwen/settings.json`、Codex は `~/.codex/config.toml` に書きます (Codex は、そこに書いた名前の環境変数からトークンを読みます):

```json
{"mcpServers": {"patchcompass": {"httpUrl": "https://patchcompass.example.com/mcp", "headers": {"Authorization": "Bearer <MCP_TOKEN>"}}}}
```

```toml
[mcp_servers.patchcompass]
url = "https://patchcompass.example.com/mcp"
bearer_token_env_var = "PATCHCOMPASS_MCP_TOKEN"
```

`mcpServers` の設定を読むほかのアシスタント (Cursor、Cline など) にも、同じアドレスか同じ `scripts/mcp.sh` コマンドを指定します。キーの名前はツールごとに違うため、各ツールの文書を確認してください。
