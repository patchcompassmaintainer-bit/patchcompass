# PatchCompass

[English](README.md) | [日本語](README.ja.md) | **简体中文**

> 本文档译自 [README.md](README.md)。如发现文档或界面的翻译有误，欢迎通过 pull request 修正。

**应该升级到哪个版本，升级后能消除哪些漏洞，还会剩下哪些？** PatchCompass 是一个自托管的仪表盘，针对 Linux 服务器上的中间件（nginx、PostgreSQL、Tomcat 等），有据可查地回答这个问题。

![PatchCompass：仪表盘、升级计划和漏洞详情](docs/images/demo.gif)

- **[试用在线演示](https://patchcompass-web-892122857266.asia-northeast1.run.app)**：使用登录页面上显示的只读账户登录。演示环境运行在示例数据之上，随时可能被重置或下线。
- **就同一份数据向 Claude 提问**：添加演示环境的只读 [MCP 服务器](#在-claude-等-ai-助手中使用-mcp)，然后提问“What should I update first?”（我应该先更新什么？）

  ```sh
  claude mcp add --transport http patchcompass-demo https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
  ```

  Qwen Code、Codex 等支持 MCP 的其他助手也可以使用，参见[在其他助手中使用](#在其他助手中使用)。
- **关注我们**：我们在 [Bluesky](https://bsky.app/profile/patchcompass.bsky.social) 上发布新近被利用的漏洞和严重漏洞（附修复版本），以及版本发布消息（英文）。项目动态也发布在 [X](https://x.com/PatchCompassOSS)（日文）和 [Threads](https://www.threads.com/@patchcompass)（繁体中文）。

> [!NOTE]
> 本项目尚处于早期开发阶段。

## 功能特点

**1. 比较升级目标**。它会针对每个系列的最新版本重新逐一比对，把会消除、会残留以及新增受影响的漏洞，与支持终止日期并排列出。以 PostgreSQL 13.14 为例（数据截至 2026 年 12 月 20 日）：

| 升级目标 | 支持状态 | 消除 | 残留 | 无法判定 |
|---|---|---|---|---|
| 13.23（同一系列） | 已终止 | 12 | 40 | 59 |
| **15.20（推荐）** | 至 2027-11-11 | 52 | 0 | 2 |
| 16.16 | 至 2028-11-09 | 52 | 0 | 2 |

![升级计划：针对每个已安装的产品，列出候选版本以及会消除、会残留和新增受影响的漏洞](docs/images/upgrade-plan.png)

13.23 之所以有大量无法判定的结果，是因为有些漏洞是在 13 系列停止支持之后才公布的，发布方没有对该系列做评估。这些漏洞不会被计为“不受影响”。

**2. 了解软件的安装方式**。上游构建按上游公布的受影响范围判定；操作系统软件包则按 Ubuntu、Debian、RHEL、AlmaLinux 和 Rocky Linux 发布的修复信息判定。来自 nginx.org 或 PGDG 的软件包，绝不会因为操作系统的数据而被标记为“不受影响”。需要 Ubuntu Pro 才能获得的修复会单独列出。

**3. 不知道时就明说“无法判定”**。每一条结果都附带理由和来源。

**4. 公开准确率，任何人都可以重新测量**。以厂商官方漏洞列表为基准测得的[结果](docs/accuracy.md)，以及所用的脚本，都包含在仓库中。

此外还提供：基于已确认的在野利用（CISA KEV）、被利用概率（EPSS）和是否暴露在互联网上而给出的优先级与处理期限，产品和操作系统的支持终止日期，Slack 通知，来自 JVN 的日文安全公告，[带角色的成员管理](#成员与角色)，以及供 Claude 等 AI 助手使用的[只读 MCP 服务器](#在-claude-等-ai-助手中使用-mcp)。

**5. 无需登记资产即可查询产品**。[只需输入产品名称](#查询产品)，就能看到相关漏洞和升级目标，内置目录之外的产品也可以查询。

**6. 也检查应用程序的库**。它可以从锁文件或 SBOM [导入应用程序所使用的库](#检查应用程序的库)（例如 Next.js），并与 OSV 进行比对。

Web 界面提供英文（默认）、日文和简体中文，并支持浅色和深色主题。参见[语言](#语言)。

### 其他工具更合适的场景

根据你的目标，下列工具可能更适合你。它们也可以与 PatchCompass 配合使用。

| 目标 | 可选工具 |
|---|---|
| 扫描服务器上的所有软件包 | [Vuls](https://github.com/future-architect/vuls)、[DeaconGuard](https://github.com/Cloudopsshell/deaconguard) |
| 扫描容器镜像或锁文件 | [Trivy](https://github.com/aquasecurity/trivy)、[Grype](https://github.com/anchore/grype)、[OSV-Scanner](https://github.com/google/osv-scanner) |
| 管理 SBOM、生成 VEX | [Dependency-Track](https://github.com/DependencyTrack/dependency-track)、[SBOMHub](https://github.com/youichi-uda/sbomhub) |
| 涵盖网络设备、以团队方式跟踪修复 | [heretix](https://github.com/TITeee/heretix-management) |
| 跨多个来源调研 CVE | [CVE Intel](https://github.com/Fazmin/cve-intel)、[OpenCVE](https://github.com/opencve/opencve) |

PatchCompass 不扫描容器镜像，不管理 SBOM 或 VEX，也不处理任务分派和审批流程。库的比对只覆盖你导入的列表。

内置目录：nginx、Apache HTTP Server、Tomcat、PostgreSQL、MySQL、MariaDB、Redis、OpenSSL、OpenSSH、PHP、Node.js、HAProxy、RabbitMQ、OpenJDK、Oracle Java SE

## 快速开始

环境要求：带有 Docker Compose v2 的 Docker、`openssl` 命令，以及出站 HTTPS 访问。

```sh
git clone https://github.com/patchcompassmaintainer-bit/patchcompass.git
cd patchcompass
./scripts/setup.sh            # creates .env with random passwords
docker compose up -d --build
grep INITIAL_ADMIN .env          # the first administrator
```

打开 <http://localhost:3000>，使用 `INITIAL_ADMIN_ID` 和 `INITIAL_ADMIN_PASSWORD` 登录。进入 Assets（资产）页面，导入 `examples/assets.csv` 即可试用。首次获取漏洞数据时，每个产品大约需要 15 秒到 1 分钟。

在某些环境中（例如 macOS 上的 Colima），只有当仓库位于你的主目录之下时，配置文件才能被挂载。

### CSV 格式

| 列 | 必填 | 说明 |
|---|---|---|
| `asset` | 是 | 资产名称。如果一台服务器上运行了多个相同的产品，请拆分开，例如 `app-01/instance-a` |
| `product` | 是 | 产品的 `slug`（例如 `nginx`）。对于通过查询添加的产品，取其结果页面 URL 的最后一段 |
| `version` | 是 | 正在使用的版本 |
| `install_type` | | `upstream`（官方构建，默认值）或 `distro`（通过 apt / dnf 安装的操作系统软件包） |
| `os` | | 用于比对 `distro` 软件包：`ubuntu:20.04` `22.04` `24.04` `26.04`，`debian:12` `13`，`rhel` / `almalinux` / `rocky` 加 `:8` `:9` `:10` |
| `internet_facing` | | `true` 会提高优先级。留空则保持不变（新增的行为 `false`） |
| `environment`、`owner` | | 环境和负责人。留空则保持不变；`-` 表示清空 |

资产和产品都相同的行会被覆盖。CSV 中没有出现的资产不会被删除。

对于操作系统软件包，`version` 必须是完整的软件包版本，例如 `1.24.0-2ubuntu7.5`。在服务器上运行以下命令即可生成 CSV。它只做读取，不会建立任何对外连接。来自 nginx.org、PGDG 和 NodeSource 的软件包会作为官方构建输出。如果 PATH 中的 `java` 不是来自软件包，则会把 `java -version` 得到的版本作为官方构建输出。

```sh
ssh web-01 sh -s < scripts/collect.sh > web-01.csv
```

### 让服务器自动上报

服务器可以每天发送 `collect.sh` 的结果，使资产信息保持最新。参见 [docs/collect.md](docs/collect.md)。每台服务器都有自己的令牌，该令牌只能更新对应的资产。7 天或更长时间没有上报的服务器会显示在仪表盘上。

## 查询产品

在 Look up a product（查询产品）中输入产品名称。如果同时提供版本，它会显示该版本是否受影响，并比较升级目标。如果不提供版本，它只列出相关漏洞，不做判定。

对于目录之外的产品，它会在 NVD 产品字典中搜索候选项（大约 10 秒到 1 分钟）。选定一个候选项后，会获取其漏洞和发行版本（大约 20 秒到 1 分钟）。之后你可以把该产品登记为资产。

在搜索框下方，**Browse products not in the catalog**（浏览目录之外的产品）会列出 endoflife.date 上有而目录中没有的产品（截至 2026 年 12 月约 470 个），并可按类别和名称筛选。选择其中一个时，如果 endoflife.date 提供了它的 NVD 标识符（约占一半），就会立即开始获取；否则需要先从 NVD 产品字典中选定一个候选项。worker 每天刷新一次该列表。MCP 工具 `browse_product_directory` 返回的是同一份列表。

- **必须有 worker 在运行**。所有对外请求都由 worker 发出。在 Cloud Run 上，worker 是一个定时作业，因此候选项搜索和数据获取各自要等到它下一次运行时才会进行。
- **只会向外发送用于识别产品的信息**。NVD 会收到你输入的产品名称和你所选候选项的标识符；对 endoflife.date 则只查询该产品的发行版本。版本和资产详情绝不会被发送。请不要在产品栏中输入公司名称或服务器名称。
- **目录之外的产品没有测量过准确率**。目录内产品的标识符经过人工核对；而查询得到的产品，其标识符是从 NVD 记录自动推导出来的。
- **查询得到的产品只依据上游数据（NVD 和 CVE 发布方）判定**。即使登记为操作系统软件包，也不会使用操作系统的修复数据，落在上游受影响范围内的漏洞一律为“无法判定”。

## 检查应用程序的库

在 Applications（应用程序）中，为应用程序命名并导入它的库列表。以相同名称再次导入会替换原有列表。worker 会查询 OSV，并在几秒到几十秒内显示结果。

| 格式 | 读取的内容 |
|---|---|
| `package-lock.json`（v2 / v3） | `packages` 中的每个库。被根项目和各 workspace 使用的库为“直接依赖” |
| CycloneDX JSON | `components` 的 `purl`。如果有 `dependencies`，则区分直接依赖和传递依赖 |
| SPDX JSON | `packages` 的 `purl`。如果有 `DEPENDS_ON` / `DEPENDENCY_OF`，则区分直接依赖和传递依赖 |
| `requirements.txt` | 仅读取 `name==version` 形式的行。带版本范围的行会被跳过 |

- 文件最大 2 MB，最多 10,000 个库。只要有任何一处无效，就什么都不会登记。
- 优先级和处理期限遵循与服务器漏洞相同的规则（KEV 和 EPSS 通过 CVE 别名查找）。数量与服务器漏洞分开统计。
- “推荐版本”是能够修复该库所有已知漏洞的最小版本，并且还会通过 OSV 确认该版本没有已知漏洞。不考虑兼容性。
- **只会向 OSV 发送软件包名称和版本（purl）**。应用程序名称和资产详情不会被发送。
- 支持的生态系统包括 npm、PyPI、Maven、Go、crates.io、RubyGems、NuGet 和 Packagist。其他类型以及没有标识符（purl）的条目会被列为“未检查”，绝不会被列为“不受影响”。
- 带限定符的版本（如 Maven 中的 `-RC1`、`.Final`）不会与版本范围做比较，而是直接采用 OSV 的结果。这类版本可能无法给出推荐版本。
- 已撤回的记录不计入。
- 针对库的风险接受和 Slack 通知目前尚不支持。

## 跟踪修复进度

在 CVE 页面上，你可以把每个资产标记为“In progress”（处理中）或“Risk accepted”（已接受风险）。接受风险时必须填写理由和到期日期；在到期之前，该项发现会从统计、列表和通知中排除。当到期日期已过、其优先级升高或者有修复版本发布时，它会自动回到列表中。

## 成员与角色

每个人都使用自己的 ID 和密码登录。第一个管理员来自 `.env` 中的 `INITIAL_ADMIN_ID` 和 `INITIAL_ADMIN_PASSWORD`，并且只有在尚无任何成员时才会创建；之后再修改 `.env` 不会改变已有的成员。首次登录后，请在 **Account**（账户）页面修改该密码，使写在 `.env` 中的那个密码不再有效。

| 角色 | 可执行的操作 |
|---|---|
| Viewer（查看者） | 查看除成员管理之外的所有内容 |
| Editor（编辑者） | 此外还可以添加、修改和删除资产与应用程序，添加产品，记录处置决定，以及启动数据更新 |
| Administrator（管理员） | 此外还可以删除产品和管理成员 |

要添加成员，管理员打开 **Members**（成员）页面，输入 ID、显示名称和角色，然后把屏幕上显示的邀请信息发送给对方。邀请信息包含访问地址、ID 和一个 7 天内有效的初始密码；对方首次登录时需设置自己的密码（12 个字符或以上）。初始密码只显示一次。如果有人忘记了密码或密码已过期，管理员可以在该成员的页面上签发新的初始密码。

- 要阻止某人登录，请将其禁用；对方会立即被登出。已禁用的成员可以删除。审计日志会保留其 ID。
- 管理员不能更改自己的角色或状态，因此始终至少保留一名处于启用状态的管理员。
- 登录失败按 15 分钟的窗口计数，出现以下情况后，在最长 15 分钟内会拒绝继续尝试：
  - 同一 ID 从同一地址失败 10 次。如果没有反向代理和 `TRUSTED_PROXY_HOPS`，所有地址会被视为同一个地址，因此就变成该 ID 无论来自谁，累计失败 10 次。
  - 同一 ID 从任意地址失败 50 次，或者同一地址对任意 ID 失败 50 次。

  因此，你网络中的人可以通过故意登录失败把某个成员挡在门外。由管理员签发新的初始密码即可解除锁定。
- 如果管理员被锁定或忘记了密码，请在宿主机上运行 `./scripts/reset-password.sh ID`（整套服务必须处于运行状态；不适用于 `AUTH_MODE=iap`）。它会输出一个新的初始密码并解除锁定。
- 修改密码会使你在其他浏览器中的登录失效。当前密码连续输错十次后，修改密码的表单会停用 15 分钟。
- 审计日志目前还没有对应的页面。查看方法：`docker compose exec db psql -U patchcompass -c "SELECT at, actor, action, detail FROM audit_logs ORDER BY id DESC LIMIT 50"`。审计日志绝不会被自动清理。
- ID 的重复使用并不安全：审计日志和处置决定以文本形式记录 ID，因此如果新成员被分配了某个前成员的 ID，他会以同一个名字出现在这些记录中。
- 会话在 12 小时无操作后结束，并且最长不超过 7 天。
- 服务器的自动上报（`/ingest`）和 MCP 服务器不使用成员体系：上报使用每个资产各自的令牌；MCP 服务器以你在宿主机上对 Docker 的访问权限运行，通过 HTTP 提供时则使用一个共享令牌。

使用 `AUTH_MODE=iap`（Google Cloud）时，用户以自己的 Google 账号登录，并按电子邮件地址添加；参见 [infra/gcp](infra/gcp/README.md)。

## 在 Claude 等 AI 助手中使用 (MCP)

在运行 PatchCompass 的机器上执行以下命令：

```sh
claude mcp add --scope user patchcompass -- "$PWD/scripts/mcp.sh"
```

之后你就可以提出诸如“What should I update first?”（我应该先更新什么？）或“Which PostgreSQL line should I move to?”（我应该迁移到 PostgreSQL 的哪个系列？）之类的问题。在 Claude Desktop 中，请把 `{"patchcompass": {"command": "/absolute/path/scripts/mcp.sh"}}` 添加到配置文件的 `mcpServers` 中。

- 它是只读的：不能登记或删除资产，并且以只读方式连接数据库。
- 它在正在运行的容器内通过标准输入和标准输出运行，因此不会开放任何端口。只有能在这台机器上使用 Docker 的人才能使用它。
- 它的措辞（判定结果的理由等）遵循 `.env` 中的 `APP_LANGUAGE`：`en`（默认）、`ja` 或 `zh`。
- **根据所提的问题，资产名称、负责人、版本和漏洞信息会被发送给 AI 服务提供商**。使用前请先确认你所在组织的相关规定。

### 从其他机器使用 (HTTP)

要让其他机器上的人使用同样的工具，请通过 HTTP 运行 MCP 服务器。在 `.env` 中添加两个值，然后启动默认不会启动的 `mcp` 服务：

```sh
echo "MCP_TOKEN=$(openssl rand -hex 32)" >> .env        # what assistants must send
echo "MCP_DB_PASSWORD=$(openssl rand -hex 24)" >> .env  # for a database role that can only read
docker compose --profile mcp up -d
```

它监听 `127.0.0.1:8001`，路径为 `/mcp`。与 Web 一样，请在它前面放置你的 TLS 反向代理，然后把地址和令牌告知使用者：

```sh
claude mcp add --transport http patchcompass https://patchcompass.example.com/mcp --header "Authorization: Bearer <MCP_TOKEN>"
```

- **该令牌是一个共享密钥，而不是某个成员**。任何持有它的人，无论其在 Web 界面中的角色如何，都能读取这些工具返回的内容（资产、版本、漏洞、处置决定），而且调用不会按人记录。要收回访问权限，请更改 `MCP_TOKEN` 并再次运行 `up` 命令。如果令牌不足 32 个字符，服务器不会启动。
- 它以 `patchcompass_mcp` 角色连接数据库，该角色由 api 在设置了 `MCP_DB_PASSWORD` 时创建。该角色只能读取，并且看不到成员、会话和审计日志。如果没有设置 `MCP_DB_PASSWORD`，它会使用应用程序自身的角色，并以只读事务运行。
- `MCP_RATE_LIMIT_PER_MINUTE` 对每个客户端地址进行限制（0 = 不限制，为默认值）：每分钟允许该数量的请求，每小时允许其十倍，所有地址合计每分钟允许其四倍；超出部分会以 `429` 响应。与 Web 的限制一样，它需要 `TRUSTED_PROXY_HOPS`。向助手提一个问题会产生 1 到 15 次请求。
- `MCP_ALLOWED_HOSTS`（例如 `patchcompass.example.com`）会拒绝以任何其他主机名发起的请求。
- 每个请求都是独立的：没有会话，因此服务重启时也不会有会话丢失。
- 在之后的 `docker compose` 命令中（升级时的 `up -d --build`、`down`）请带上 `--profile mcp`，否则该服务会保持原样不变。

### 在其他助手中使用

服务器使用标准的 MCP 协议（标准输入输出和 Streamable HTTP），并不限于 Claude。下面的命令依据 2026 年 12 月时 [Qwen Code](https://qwenlm.github.io/qwen-code-docs/zh/users/features/mcp/) 和 [Codex](https://developers.openai.com/codex/mcp) 的文档编写，我们没有用这些工具实际运行过。上文的注意事项（只读、会发送给 AI 服务商的信息、共享的令牌）同样适用。

在线演示：

```sh
qwen mcp add --scope user --transport http patchcompass-demo https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
codex mcp add patchcompass-demo --url https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
```

在运行 PatchCompass 的机器上：

```sh
qwen mcp add --scope user patchcompass "$PWD/scripts/mcp.sh"
codex mcp add patchcompass -- "$PWD/scripts/mcp.sh"
```

通过 HTTP 并使用令牌连接时，Qwen Code 写在 `~/.qwen/settings.json` 中，Codex 写在 `~/.codex/config.toml` 中（Codex 会从其中指定名称的环境变量读取令牌）：

```json
{"mcpServers": {"patchcompass": {"httpUrl": "https://patchcompass.example.com/mcp", "headers": {"Authorization": "Bearer <MCP_TOKEN>"}}}}
```

```toml
[mcp_servers.patchcompass]
url = "https://patchcompass.example.com/mcp"
bearer_token_env_var = "PATCHCOMPASS_MCP_TOKEN"
```

其他读取 `mcpServers` 配置的助手（Cursor、Cline 等）也使用同样的地址或同样的 `scripts/mcp.sh` 命令；键名因工具而异，请查阅各工具的文档。

## 配置

各项设置写在 `.env` 中。完整列表参见 [.env.example](.env.example)。

- **`NVD_API_KEY`**：[可免费申请](https://nvd.nist.gov/developers/request-an-api-key)；可加快数据获取速度。
- **`CVE_LIST_SYNC`**：设为 `1` 后，还会每 10 分钟读取一次 [CVE List](https://github.com/CVEProject/cvelistV5)。涉及已安装产品的新 CVE 会在 NVD 收录之前显示（NVD 每 2 小时获取一次）。NVD 的记录到达后会将其替换。默认关闭。
- **`SLACK_WEBHOOK_URL`**：未设置时不会发送任何通知。
- **`APP_LANGUAGE`**：Slack 通知和 MCP 服务器所用的语言，`en`（默认）、`ja` 或 `zh`。修改后请运行 `docker compose up -d`。
- **添加产品**：在 `backend/catalog/` 中添加一个 YAML 文件，然后运行 `docker compose restart api worker`。格式参见 [default.yaml](backend/catalog/default.yaml)。

### 语言

Web 界面默认为英文，同时提供日文和简体中文。使用页眉中的语言菜单进行切换；所选语言会按浏览器保存在 `lang` cookie 中，有效期一年。不会使用浏览器的语言设置。日期和时间按 `.env` 中 `TZ` 指定的时区显示（默认为 `Asia/Tokyo`）。API 返回的文本（例如判定结果的理由和错误消息）遵循所选的语言。Slack 通知和 MCP 服务器则遵循 `APP_LANGUAGE`。

旁边的菜单用于在浅色和深色主题之间切换。在做出选择之前，页面会跟随设备的设置；所选主题保存在 `theme` cookie 中，有效期一年。

### 在组织内部开放访问

对攻击者而言，资产清单就是一张标出你薄弱环节的地图。**请勿将 PatchCompass 暴露到互联网**。

默认情况下，它只接受来自本机的连接。要在内部开放访问，请在它前面放置一个 TLS 反向代理，并设置 `PUBLIC_URL`。代理必须传递原始的主机名；否则页面虽能加载，但登记和删除操作会失败。nginx 的配置示例：

```nginx
location / {
  proxy_pass http://127.0.0.1:3000;
  proxy_set_header Host $http_host;   # keeps the port, which the cross-site check compares
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
  client_max_body_size 3m;
}
```

另外还要在 `.env` 中设置以下各项：

- **`PUBLIC_URL`**：用户实际打开的地址（例如 `https://patchcompass.example.internal`）。发给新成员的邀请信息会链接到该地址；如果以 `https://` 开头，登录 cookie 将仅限 HTTPS。请在该地址确实可用之后再设置：如果值为 `https://` 而通过明文 `http://` 登录，会被退回到登录页面，因为浏览器会丢弃该 cookie。
- **`TRUSTED_PROXY_HOPS=1`**：告诉 PatchCompass 有一层你自己的反向代理在设置 `X-Forwarded-For`，这样登录失败的限制就会按每个人的地址计算。没有代理时请保持为 `0`；此时该请求头会被忽略，因为任何人都可以伪造它。
- **`RATE_LIMIT_PER_MINUTE`**（可选）：单个地址每分钟可以发出的请求数；超出部分会以 `429` 响应。登录尝试同样被限制为每分钟 10 次。它需要 `TRUSTED_PROXY_HOPS`，并且在 web 容器的内存中计数。`0`（默认值）表示不限制。

如果要把 PatchCompass 作为演示向公众展示，还需设置 `DEMO_ACCOUNT` 和 `DEMO_PASSWORD`。该成员是一个查看者，其 ID 和密码会显示在登录页面上；它的密码和角色无法在应用内修改，并且会有横幅提示访问者这些数据是示例数据。请只在数据可以公开的前提下使用，并同时配合 `RATE_LIMIT_PER_MINUTE`。

在 Google Cloud 上部署的示例（通过 IAP 实现 SSO，或作为公开演示）见 [infra/gcp](infra/gcp/README.md)。

### 备份与升级

备份（转储文件包含全部内容，包括成员及其密码哈希）：

```sh
docker compose exec -T db pg_dump -U patchcompass -Fc patchcompass > patchcompass.dump
```

升级（请先做好备份）：

```sh
git fetch --tags && git checkout vX.Y.Z                  # the release you want, from CHANGELOG.md (git pull instead follows unreleased changes)
docker compose build --pull && docker compose pull db   # also pick up base image fixes
docker compose up -d                                     # database changes are applied at startup
```

恢复。此操作会替换当前的全部数据，因此成员、密码和会话都会回到转储时的状态。恢复前会先清空数据库，否则由较新版本添加的表会残留下来，导致 api 无法启动：

```sh
docker compose stop api worker web
docker compose exec -T db psql -U patchcompass -d patchcompass -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
docker compose exec -T db pg_restore -U patchcompass -d patchcompass --no-owner --single-transaction < patchcompass.dump
docker compose up -d
```

恢复后的转储，请用生成它时所用的 PatchCompass 版本或更新的版本来运行。当前运行的版本显示在页面页脚。如果升级后要回退到旧版本，请检出旧版本的标签，并恢复升级前所做的转储。

## 局限性

- **操作系统软件包（`distro`）需要填写 `os`**。如果没有，落在上游受影响范围内的漏洞一律为“无法判定”。
- **来自第三方仓库却登记为 `distro` 的软件包会被判为“无法判定”**，因为操作系统的修复数据不适用于它们。如果它们与上游构建相同，请登记为 `upstream`。
- **基于 RHEL 的系统会有更多“无法判定”的结果**。对于旧的模块流（module stream）以及没有操作系统数据的 CVE，不会断言“不受影响”。
- **已停止支持的系列会有更多“无法判定”的结果**，因为对于之后公布的漏洞，发布方往往不再评估这些系列。
- 仅在 Ubuntu Pro（ESM）中修复的漏洞，除非已应用该修复，否则为“受影响”。
- **捆绑库中的漏洞可能被漏报**，如果该 CVE 只登记在库本身名下（例如 Tomcat 捆绑的 Commons FileUpload 中的 CVE-2025-48976、OpenJDK 捆绑的 FreeType 中的 CVE-2026-23865）。
- **OpenJDK 依据 Oracle 的 CVE 判定**。OpenJDK 有时会把 Oracle 未列出的某个系列标记为受影响，这会导致漏报。Oracle 仅针对 Performance Pack 构建（`8u401-perf`）列出的 CVE，对 OpenJDK 8 为“无法判定”。
- 不考虑配置以及实际使用的功能。如果没有用到受影响的功能，“受影响”的结果可能并无实际影响。
- 在做出最终决定之前，请务必以厂商的官方信息为准进行确认。
- 升级计划不考虑配置或 API 的兼容性，也不考虑数据迁移的工作量。各系列的最新版本取决于 endoflife.date。

比对的准确率及其测量方法见 [docs/accuracy.md](docs/accuracy.md)。

## 数据来源

| 来源 | 用途 | 更新间隔 |
|---|---|---|
| [NVD API](https://nvd.nist.gov/developers)（包括 CVE 发布方的数据） | 漏洞及受影响范围 | 2 小时 |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 已确认的在野利用 | 1 小时 |
| [EPSS](https://www.first.org/epss/)（FIRST） | 被利用概率 | 1 天 |
| [Ubuntu](https://ubuntu.com/security/cves)（通过 [OSV](https://osv.dev/)） | 操作系统的修复版本 | 2 小时 |
| [Debian Security Tracker](https://security-tracker.debian.org/) | 操作系统的修复版本 | 12 小时 |
| [Red Hat](https://access.redhat.com/security/data)、[AlmaLinux](https://errata.almalinux.org/)、[Rocky Linux](https://errata.rockylinux.org/)（部分通过 OSV） | 操作系统的修复版本 | 12 到 24 小时 |
| [endoflife.date](https://endoflife.date/) | 最新发行版本和支持终止日期 | 1 天 |
| [JVN](https://jvn.jp/) / [JVN iPedia](https://jvndb.jvn.jp/) | 日文安全公告 | 1 小时 |
| [OSV](https://osv.dev/) | 应用程序库中的漏洞 | 2 小时（以及导入后立即执行） |

本产品使用 NVD API，但未获得 NVD 的认可或认证。使用各数据提供方的数据时，请遵守其各自的使用条款。资产详情绝不会被发送给这些数据来源，但发往 NVD 和 OSV 的查询会透露已登记的产品、你查询过的产品、操作系统的种类，以及你的应用程序所使用的库。

## 开发

设计说明见 [docs/architecture.md](docs/architecture.md)，贡献方式见 [CONTRIBUTING.md](CONTRIBUTING.md)，漏洞报告方式见 [SECURITY.md](SECURITY.md)。

## 许可证

[Apache License 2.0](LICENSE)
