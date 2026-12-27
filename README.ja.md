# PatchCompass

[English](README.md) | **日本語** | [简体中文](README.zh-CN.md)

**「どの版に上げれば、どの脆弱性が消え、何が残るか」を、根拠つきで答える**セルフホスト型のダッシュボードです。対象は、Linux サーバーのミドルウェア (nginx、PostgreSQL、Tomcat など) です。

![PatchCompass: ダッシュボード、更新計画、脆弱性の詳細](docs/images/demo.gif)

- **[公開デモを試す](https://patchcompass-web-892122857266.asia-northeast1.run.app)**: ログイン画面に表示される閲覧専用アカウントで入れます。サンプルデータで動いており、予告なくリセットや停止をすることがあります。
- **同じデータを Claude に聞く**: デモの [MCP サーバー](#claude-などの-ai-アシスタントから使う-mcp) (読み取り専用) を追加して、「何から更新すべき?」と質問できます。

  ```sh
  claude mcp add --transport http patchcompass-demo https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
  ```

  Codex や Qwen Code など、MCP に対応したほかのアシスタントからも使えます。[ほかのアシスタントから使う](#ほかのアシスタントから使う)を参照してください。
- **フォローする**: 悪用が確認された脆弱性や深刻な脆弱性 (修正版つき) と、リリースのお知らせを [Bluesky](https://bsky.app/profile/patchcompass.bsky.social) で発信しています (英語)。プロジェクトのお知らせは [X](https://x.com/PatchCompassOSS) (日本語) と [Threads](https://www.threads.com/@patchcompass) (繁体字中国語) でも発信しています。

> [!NOTE]
> 開発の初期段階です。

## 特徴

**1. 更新先を比べられる。** 系列ごとの最新版を1つずつ照合し直し、消える・残る・新たに該当する脆弱性と、サポート期限を並べます。たとえば PostgreSQL 13.14 (2026年12月20日時点のデータ):

| 更新先 | サポート | 消える | 残る | 判定不能 |
|---|---|---|---|---|
| 13.23 (同じ系列) | 終了 | 12 | 40 | 59 |
| **15.20 (推奨)** | 2027-11-11 まで | 52 | 0 | 2 |
| 16.16 | 2028-11-09 まで | 52 | 0 | 2 |

![更新計画: 導入済みの製品ごとに、候補の版と、消える・残る・新たに該当する脆弱性の数を並べる](docs/images/upgrade-plan.png)

13.23 の判定不能が多いのは、サポート終了後に公開され、発行元が 13 系への影響を評価していない脆弱性があるためです。「影響なし」には数えません。

**2. 入れ方の違いを区別する。** 公式版は本家の影響範囲で、OS 標準版は Ubuntu / Debian / RHEL / AlmaLinux / Rocky Linux の修正情報で判定します。nginx.org や PGDG のパッケージを OS の情報で「影響なし」と誤りません。Ubuntu Pro が必要な修正も分けて示します。

**3. 分からないものは「判定不能」と言う。** 根拠と情報源を必ず添えます。

**4. 精度を公開し、誰でも測り直せる。** 公式の脆弱性一覧を正解とした[検証結果](docs/accuracy.ja.md)と、そのスクリプトを同梱しています。

そのほか、悪用の確認状況 (CISA KEV)・悪用確率 (EPSS)・外部公開の有無による優先度と期限、製品と OS のサポート終了日、Slack 通知、JVN の日本語情報、[ロールつきのメンバー管理](#メンバーとロール)、Claude などから使える[読み取り専用の MCP サーバー](#claude-などの-ai-アシスタントから使う-mcp)があります。

**5. 資産を登録せずに調べられる。** [製品名を入力するだけ](#製品を調べる)で、関連する脆弱性と更新先を表示します。初期カタログにない製品も調べられます。

**6. アプリのライブラリも調べられる。** Next.js などアプリが使うライブラリを、[ロックファイルや SBOM から取り込み](#アプリのライブラリを調べる)、OSV の情報で照合します。

### 別のツールが向く場合

目的によっては、次のツールのほうが適しています。併用もできます。

| 目的 | 候補 |
|---|---|
| サーバーの全パッケージを網羅的に調べる | [Vuls](https://github.com/future-architect/vuls)、[DeaconGuard](https://github.com/Cloudopsshell/deaconguard) |
| コンテナイメージやロックファイルを調べる | [Trivy](https://github.com/aquasecurity/trivy)、[Grype](https://github.com/anchore/grype)、[OSV-Scanner](https://github.com/google/osv-scanner) |
| SBOM を管理する、VEX を作る | [Dependency-Track](https://github.com/DependencyTrack/dependency-track)、[SBOMHub](https://github.com/youichi-uda/sbomhub) |
| ネットワーク機器も含めて管理する、対応状況をチームで追う | [heretix](https://github.com/TITeee/heretix-management) |
| CVE を幅広い情報源から調べる | [CVE Intel](https://github.com/Fazmin/cve-intel)、[OpenCVE](https://github.com/opencve/opencve) |

PatchCompass は、コンテナイメージの検査、SBOM の管理や VEX、担当の割り当てや承認の手続きには対応していません。ライブラリの照合は、取り込んだ一覧の範囲だけです。

初期カタログ: nginx, Apache HTTP Server, Tomcat, PostgreSQL, MySQL, MariaDB, Redis, OpenSSL, OpenSSH, PHP, Node.js, HAProxy, RabbitMQ, OpenJDK, Oracle Java SE

## 始め方

必要なもの: Docker と Docker Compose v2、`openssl` コマンド、外部への HTTPS 通信。

```sh
git clone https://github.com/patchcompassmaintainer-bit/patchcompass.git
cd patchcompass
./scripts/setup.sh            # 乱数のパスワードを入れた .env を作成
docker compose up -d --build
grep INITIAL_ADMIN .env          # 最初の管理者のログイン情報
```

<http://localhost:3000> を開き、`INITIAL_ADMIN_ID` と `INITIAL_ADMIN_PASSWORD` でログインします。「資産」 (Assets) で `examples/assets.csv` を取り込むと試せます。脆弱性情報の初回取得は、製品1つにつき15秒から1分ほどかかります。

macOS の Colima など一部の環境では、ホームディレクトリ以下に置かないと設定ファイルをマウントできません。

### CSV の形式

| 列 | 必須 | 内容 |
|---|---|---|
| `asset` | ○ | 資産名。1台に同じ製品が複数あるときは `app-01/instance-a` のように分ける |
| `product` | ○ | 製品の `slug` (例: `nginx`)。検索で追加した製品は、結果ページの URL の末尾 |
| `version` | ○ | 使用中のバージョン |
| `install_type` | | `upstream` (公式版、既定) または `distro` (apt / dnf で導入した OS 標準版) |
| `os` | | `distro` の照合に使う。`ubuntu:20.04` `22.04` `24.04` `26.04`、`debian:12` `13`、`rhel` / `almalinux` / `rocky` の `:8` `:9` `:10` |
| `internet_facing` | | `true` なら優先度を上げる。空欄なら変更しない (新規は `false`) |
| `environment`, `owner` | | 環境名、担当。空欄なら変更せず、`-` で消去 |

同じ資産と製品は上書きします。CSV に無い資産は削除しません。

OS 標準版の `version` には、`1.24.0-2ubuntu7.5` のような完全なパッケージ版が必要です。サーバー上で次を実行すると、CSV を作れます。読み取りだけを行い、外部とは通信しません。nginx.org、PGDG、NodeSource のパッケージは、公式版として出力します。PATH 上の `java` がパッケージ外のものなら、`java -version` の版を公式版として出力します。

```sh
ssh web-01 sh -s < scripts/collect.sh > web-01.csv
```

### サーバーから自動で送る

`collect.sh` の結果を毎日送り、資産を最新に保てます。手順は [docs/collect.ja.md](docs/collect.ja.md) にあります。トークンはサーバーごとに異なり、その資産の登録にしか使えません。7日以上報告がないサーバーは、ダッシュボードに表示します。

## 製品を調べる

画面の「製品を調べる」に製品名を入力します。バージョンも入れると、影響の有無と更新先の比較を表示します。入れなければ、関連する脆弱性を判定なしで並べます。

カタログにない製品は、NVD の製品一覧から候補を探します (10秒〜1分ほど)。候補を選ぶと、脆弱性とリリース情報を取得します (20秒〜1分ほど)。調べた製品は、そのまま資産にも登録できます。

検索欄の下の **「カタログ外の製品を一覧から選ぶ」** には、endoflife.date に載っていてカタログにない製品 (2026年12月時点で約470) が並び、分類と名前で絞り込めます。endoflife.date が NVD の識別子を載せている製品 (約半数) は、選ぶとすぐ取得を始めます。それ以外は、先に NVD の製品一覧から候補を選びます。一覧は worker が1日1回更新します。MCP の `browse_product_directory` でも同じ一覧を返します。

- **worker の起動が必要です。** 外部への問い合わせは worker が行います。Cloud Run の構成では worker が定期実行のジョブなので、候補の検索と情報の取得は、それぞれ次回の実行時に進みます。
- **外部に送るのは製品を特定する情報だけです。** NVD には入力した製品名と選んだ候補の識別子を送り、endoflife.date にはその製品のリリース情報を問い合わせます。バージョンや資産の情報は送りません。製品名の欄に、社名やサーバー名を入れないでください。
- **カタログにない製品の精度は測っていません。** カタログの製品は識別子を人が確認していますが、検索で追加した製品は NVD の登録内容から自動で決めます。
- **検索で追加した製品は、本家の情報 (NVD と CVE 発行元) だけで判定します。** OS 標準版として登録しても OS の修正情報は使えず、本家の範囲に入る脆弱性は「判定不能」になります。

## アプリのライブラリを調べる

画面の「アプリ」で、アプリ名を付けてライブラリの一覧を取り込みます。同じアプリ名で取り込むと、一覧を置き換えます。worker が OSV に問い合わせ、数秒〜数十秒で結果を表示します。

| 形式 | 読むもの |
|---|---|
| `package-lock.json` (v2 / v3) | `packages` の各ライブラリ。ルートとワークスペースが直接使うものを「直接」とします |
| CycloneDX JSON | `components` の `purl`。`dependencies` があれば直接・間接を区別します |
| SPDX JSON | `packages` の `purl`。`DEPENDS_ON` / `DEPENDENCY_OF` があれば直接・間接を区別します |
| `requirements.txt` | `name==version` の行だけ。範囲指定の行は読み飛ばします |

- ファイルは 2MB、ライブラリは 10,000 件までです。1つでも誤りがあれば何も登録しません。
- 優先度と期限は、サーバーの脆弱性と同じ規則です (CVE の別名で KEV・EPSS を参照)。件数はサーバーの脆弱性とは別に数えます。
- 「推奨する版」は、そのライブラリの既知の脆弱性をすべて解消する最小の版です。OSV に問い合わせて、その版に脆弱性がないことも確かめます。互換性は考慮しません。
- **OSV に送るのはパッケージ名と版 (purl) だけです。** アプリ名や資産の情報は送りません。
- 照合できるのは npm、PyPI、Maven、Go、crates.io、RubyGems、NuGet、Packagist などです。それ以外の種類や、識別子 (purl) がないものは「照合対象外」として一覧に出し、「影響なし」とはしません。
- Maven などの修飾子つきの版 (`-RC1`、`.Final`) は範囲と比べず、OSV の判定に従います。この場合、推奨する版は出せないことがあります。
- 取り下げられた記録 (withdrawn) は数えません。
- 見送りの記録と Slack 通知には、まだ対応していません。

## 対応状況を記録する

CVE のページで、資産ごとに「対応中」または「見送り」を記録できます。見送りには理由と期限が必要で、その間は件数・一覧・通知から外れます。期限が来る、優先度が上がる、修正版が公開される、のいずれかで自動的に一覧へ戻ります。

## メンバーとロール

利用者はそれぞれ自分の ID とパスワードでログインします。最初の管理者は `.env` の `INITIAL_ADMIN_ID` と `INITIAL_ADMIN_PASSWORD` から作られます。作られるのはメンバーが1人もいないときだけで、あとで `.env` を変えても既存のメンバーは変わりません。最初のログインのあと、**アカウント** 画面でそのパスワードを変更してください。`.env` に書かれたパスワードが使えなくなります。

| ロール | できること |
|---|---|
| 閲覧者 | メンバー管理以外のすべての画面を見る |
| 担当者 | 加えて、資産とアプリの登録・変更・削除、製品の追加、判断の記録、データ更新の開始 |
| 管理者 | 加えて、製品の削除とメンバーの管理 |

メンバーを追加するときは、管理者が **メンバー** 画面で ID、表示名、ロールを入力し、画面に表示される案内文を本人に送ります。案内文には、URL、ID、7日間有効な初期パスワードが入っています。本人は初回ログイン時に自分のパスワード (12文字以上) を設定します。初期パスワードは一度しか表示されません。パスワードを忘れたときや期限が切れたときは、管理者がメンバーのページで初期パスワードを再発行します。

- ログインを止めるときは、メンバーを無効にします。ログイン中の画面からもすぐにログアウトされます。無効にしたメンバーは削除できます。監査ログには ID が残ります。
- 管理者は自分自身のロールと状態を変更できないため、有効な管理者が必ず1人以上残ります。
- ログインの失敗は15分間で数えます。次のどれかに達すると、最長15分間ログインを受け付けません。
  - 同じアドレスから同じ ID で10回。リバースプロキシと `TRUSTED_PROXY_HOPS` の設定がなければ、すべてのアドレスを1つとして数えるため、誰からの失敗でもその ID で10回です。
  - 同じ ID で、どのアドレスからでも合計50回。または、同じアドレスから、どの ID でも合計50回。

  そのため、社内の誰かがわざと失敗を続けると、メンバーを締め出せます。管理者が初期パスワードを再発行すると、ロックは解除されます。
- 管理者が締め出されたときやパスワードを忘れたときは、ホストで `./scripts/reset-password.sh ID` を実行します (スタックが起動している必要があります。`AUTH_MODE=iap` では使えません)。新しい初期パスワードが表示され、ロックも解除されます。
- パスワードを変更すると、ほかのブラウザーではログアウトされます。現在のパスワードを10回間違えると、変更フォームは15分間使えません。
- 監査ログを見る画面はまだありません。次のコマンドで読めます: `docker compose exec db psql -U patchcompass -c "SELECT at, actor, action, detail FROM audit_logs ORDER BY id DESC LIMIT 50"`。監査ログは自動では削除されません。
- ID の再利用には注意が必要です。監査ログと判断の記録は ID を文字列で持つため、以前のメンバーと同じ ID を新しいメンバーに付けると、同じ名前で表示されます。
- ログイン状態は、12時間操作がないか、最長7日で切れます。
- サーバーからの自動送信 (`/ingest`) と MCP サーバーはメンバーを使いません。自動送信は資産ごとのトークンで、MCP サーバーはホストの Docker を操作できる権限で動き、HTTP で使う場合は共有のトークン1つで認証します。

`AUTH_MODE=iap` (Google Cloud) では、Google アカウントでログインし、メールアドレスでメンバーを登録します。[infra/gcp](infra/gcp/README.ja.md) を参照してください。

## Claude などの AI アシスタントから使う (MCP)

PatchCompass を動かしている端末で、次を実行します。

```sh
claude mcp add --scope user patchcompass -- "$PWD/scripts/mcp.sh"
```

「何から更新すべき?」「PostgreSQL はどの系列に移るのがよい?」のように質問できます。Claude Desktop では、設定ファイルの `mcpServers` に `{"patchcompass": {"command": "/絶対パス/scripts/mcp.sh"}}` を追加します。

- 回答の文言 (判定の理由など) は `.env` の `APP_LANGUAGE` に従います。既定は英語 (`en`) で、`ja` にすると日本語、`zh` にすると簡体字中国語になります。
- 参照専用で、資産の登録や削除はできません。DB にも読み取り専用で接続します。
- 起動中のコンテナ内で標準入出力を使って動くため、ポートは開きません。この端末で Docker を操作できる人だけが使えます。
- **質問に応じて、資産名・担当・バージョン・脆弱性が AI の提供元に送られます。** 社内の規程を確認してから使ってください。

### 別の端末から使う (HTTP)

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

### ほかのアシスタントから使う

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

## 設定

`.env` で設定します。一覧は [.env.example](.env.example) を参照してください。

- **`NVD_API_KEY`**: [無料で取得](https://nvd.nist.gov/developers/request-an-api-key)でき、取得が速くなります。
- **`CVE_LIST_SYNC`**: `1` にすると、[CVE List](https://github.com/CVEProject/cvelistV5) も 10 分ごとに読みます。導入済みの製品を名指しする新しい CVE が、NVD に載る前に表示されます (NVD の取得は 2 時間ごと)。NVD の情報が届くと、そちらに置き換わります。既定はオフです。
- **`SLACK_WEBHOOK_URL`**: 未設定なら通知しません。
- **`APP_LANGUAGE`**: Slack 通知と MCP サーバーの言語。`en` (既定)、`ja`、`zh` のいずれか。変更後は `docker compose up -d` を実行します。
- **製品の追加**: `backend/catalog/` に YAML を追加し、`docker compose restart api worker` を実行します。書式は [default.yaml](backend/catalog/default.yaml) を参照してください。

### 表示言語

画面は既定で英語で、日本語と簡体字中国語にも対応しています。ヘッダーの言語メニューで切り替えると、ブラウザーの Cookie (`lang`、1年間有効) に保存され、利用者ごとに選べます。ブラウザーの言語設定には従いません。日時は `.env` の `TZ` (既定 `Asia/Tokyo`) で表示します。判定の理由やエラーなど、API が返す文言も選んだ言語になります。Slack 通知と MCP サーバーは `APP_LANGUAGE` に従います。

その隣のメニューで、ライトとダークの配色を切り替えられます。選ぶまでは端末の設定に従い、選んだ内容は Cookie (`theme`、1年間有効) に保存されます。

### 社内に公開する場合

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

Google Cloud で動かす構成例 (IAP による SSO 付き、または公開デモ) は [infra/gcp](infra/gcp/README.ja.md) にあります。

### バックアップと更新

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

## 判定の限界

- **OS 標準版 (`distro`) は `os` の指定が必要です。** 指定がなければ、本家の範囲に入るものは「判定不能」とします。
- **外部リポジトリ版を `distro` として登録すると「判定不能」になります。** OS の修正情報は当てはまらないためです。本家と同じ版なら `upstream` として登録してください。
- **RHEL 系は「判定不能」が多めです。** 古いモジュール系列や OS 側の情報がない CVE は、影響なしと断定しません。
- **サポートが終わった系列は「判定不能」が増えます。** 終了後に公開された脆弱性を、発行元が評価しないことが多いためです。
- Ubuntu Pro (ESM) でだけ修正される脆弱性も、未適用なら「影響あり」になります。
- **同梱ライブラリの脆弱性は検出できないことがあります。** CVE がライブラリ側にだけ登録されている場合です (例: Tomcat 同梱の Commons FileUpload の CVE-2025-48976、OpenJDK 同梱の FreeType の CVE-2026-23865)。
- **OpenJDK は Oracle の CVE で判定します。** Oracle が挙げない系列を OpenJDK が影響ありとすることがあり、見落としになります。Oracle が Performance Pack 版 (`8u401-perf`) だけを挙げた CVE は、OpenJDK 8 では「判定不能」とします。
- 設定や使っている機能までは見ません。「影響あり」でも、該当機能を使っていなければ影響しない場合があります。
- 対応の最終判断では、必ずベンダーの公式情報を確認してください。
- 更新計画は、設定や API の互換性、データ移行の手間を考慮しません。系列の最新版は endoflife.date の情報に依存します。

照合の精度と測り方は [docs/accuracy.ja.md](docs/accuracy.ja.md) にあります。

## 情報源

| 情報源 | 用途 | 取得間隔 |
|---|---|---|
| [NVD API](https://nvd.nist.gov/developers) (CVE 発行元の情報を含む) | 脆弱性と影響範囲 | 2時間 |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 悪用の確認状況 | 1時間 |
| [EPSS](https://www.first.org/epss/) (FIRST) | 悪用確率 | 1日 |
| [Ubuntu](https://ubuntu.com/security/cves) ([OSV](https://osv.dev/) 経由) | OS の修正版 | 2時間 |
| [Debian Security Tracker](https://security-tracker.debian.org/) | OS の修正版 | 12時間 |
| [Red Hat](https://access.redhat.com/security/data)、[AlmaLinux](https://errata.almalinux.org/)、[Rocky Linux](https://errata.rockylinux.org/) (OSV 経由を含む) | OS の修正版 | 12〜24時間 |
| [endoflife.date](https://endoflife.date/) | 最新版とサポート終了日 | 1日 |
| [JVN](https://jvn.jp/) / [JVN iPedia](https://jvndb.jvn.jp/) | 日本語情報 | 1時間 |
| [OSV](https://osv.dev/) | アプリのライブラリの脆弱性 | 2時間 (取り込み直後にも) |

This product uses the NVD API but is not endorsed or certified by the NVD. 各データの利用条件は提供元に従ってください。資産情報を情報源に送ることはありませんが、NVD や OSV への検索条件から、登録済みの製品、調べた製品、OS の種類、アプリが使うライブラリは推測できます。

## 開発

設計は [docs/architecture.ja.md](docs/architecture.ja.md)、参加方法は [CONTRIBUTING.ja.md](CONTRIBUTING.ja.md)、脆弱性の報告は [SECURITY.md](SECURITY.md) を参照してください。

## ライセンス

[Apache License 2.0](LICENSE)
