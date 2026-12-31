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

**4. 公开准确率，任何人都可以重新测量**。对 6 个产品（nginx、Tomcat、PostgreSQL、Apache HTTP Server、OpenSSL 和 Node.js）的官方构建进行测量，在 1321 个受影响的情形中，1310 个判定一致，6 个漏报，5 个无法判定，另有 24 个误报（截至 2026 年 12 月 20 日）。以厂商官方漏洞列表为基准测得的[完整结果](docs/accuracy.md)，以及所用的脚本，都包含在仓库中。

**5. 无需登记资产即可查询产品**。[只需输入产品名称](#查询产品)，就能看到相关漏洞和升级目标，内置目录之外的产品也可以查询。

**6. 也检查应用程序的库**。它可以从锁文件或 SBOM [导入应用程序所使用的库](#检查应用程序的库)（例如 Next.js），并与 OSV 进行比对。

此外还提供：基于已确认的在野利用（CISA KEV）、被利用概率（EPSS）和是否暴露在互联网上而给出的优先级与处理期限，产品和操作系统的支持终止日期，Slack 通知，来自 JVN 的日文安全公告，[带角色的成员管理](#成员与角色)，以及供 Claude 等 AI 助手使用的[只读 MCP 服务器](#在-claude-等-ai-助手中使用-mcp)。

Web 界面提供英文（默认）、日文和简体中文，并支持浅色和深色主题。参见[语言](#语言)。

### 其他工具更合适的场景

Trivy、Vuls 等扫描器会报告当前已安装软件中的漏洞，通常还会给出每个漏洞的修复版本。PatchCompass 回答的是下一个问题：针对每个可以升级到的版本，比较哪些漏洞会消除、哪些会残留、哪些会新增，以及该版本的支持期限到何时。它只覆盖为数不多的中间件，而不是所有软件包。

因此，根据你的目标，下列工具可能更适合你。它们也可以与 PatchCompass 配合使用。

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

每个人都使用自己的 ID 和密码登录，角色分为查看者、编辑者和管理员。第一个管理员来自 `.env` 中的 `INITIAL_ADMIN_ID` 和 `INITIAL_ADMIN_PASSWORD`；首次登录后，请在 **Account**（账户）页面修改该密码。

邀请成员、各角色可执行的操作、登录失败的限制以及密码重置，参见 [docs/members.zh-CN.md](docs/members.zh-CN.md)。

## 在 Claude 等 AI 助手中使用 (MCP)

在运行 PatchCompass 的机器上执行以下命令：

```sh
claude mcp add --scope user patchcompass -- "$PWD/scripts/mcp.sh"
```

之后你就可以提出诸如“What should I update first?”（我应该先更新什么？）或“Which PostgreSQL line should I move to?”（我应该迁移到 PostgreSQL 的哪个系列？）之类的问题。

- 它是只读的，也不会开放任何端口：它在正在运行的容器内通过标准输入和标准输出运行。
- **根据所提的问题，资产名称、负责人、版本和漏洞信息会被发送给 AI 服务提供商**。使用前请先确认你所在组织的相关规定。

Claude Desktop 的配置、从其他机器通过 HTTP 使用，以及在 Qwen Code、Codex 等支持 MCP 的其他助手中使用，参见 [docs/mcp.zh-CN.md](docs/mcp.zh-CN.md)。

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

### 供团队使用

对攻击者而言，资产清单就是一张标出你薄弱环节的地图。**请勿将 PatchCompass 暴露到互联网**。默认情况下，它只接受来自本机的连接。

如何在它前面放置 TLS 反向代理以便在组织内部开放访问，以及如何备份、升级和恢复，参见 [docs/operations.zh-CN.md](docs/operations.zh-CN.md)。在 Google Cloud 上部署的示例见 [infra/gcp](infra/gcp/README.md)。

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

## 关注我们

我们在 [Bluesky](https://bsky.app/profile/patchcompass.bsky.social) 上发布新近被利用的漏洞和严重漏洞（附修复版本），以及版本发布消息（英文）。项目动态也发布在 [X](https://x.com/PatchCompassOSS)（日文）和 [Threads](https://www.threads.com/@patchcompass)（繁体中文）。

## 开发

设计说明见 [docs/architecture.md](docs/architecture.md)，贡献方式见 [CONTRIBUTING.md](CONTRIBUTING.md)，漏洞报告方式见 [SECURITY.md](SECURITY.md)。

## 许可证

[Apache License 2.0](LICENSE)
