# 在 Claude 等 AI 助手中使用 (MCP)

[English](mcp.md) | [日本語](mcp.ja.md) | **简体中文**

在运行 PatchCompass 的机器上执行以下命令：

```sh
claude mcp add --scope user patchcompass -- "$PWD/scripts/mcp.sh"
```

之后你就可以提出诸如“What should I update first?”（我应该先更新什么？）或“Which PostgreSQL line should I move to?”（我应该迁移到 PostgreSQL 的哪个系列？）之类的问题。在 Claude Desktop 中，请把 `{"patchcompass": {"command": "/absolute/path/scripts/mcp.sh"}}` 添加到配置文件的 `mcpServers` 中。

- 它是只读的：不能登记或删除资产，并且以只读方式连接数据库。
- 它在正在运行的容器内通过标准输入和标准输出运行，因此不会开放任何端口。只有能在这台机器上使用 Docker 的人才能使用它。
- 它的措辞（判定结果的理由等）遵循 `.env` 中的 `APP_LANGUAGE`：`en`（默认）、`ja` 或 `zh`。
- **根据所提的问题，资产名称、负责人、版本和漏洞信息会被发送给 AI 服务提供商**。使用前请先确认你所在组织的相关规定。

## 从其他机器使用 (HTTP)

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

## 在其他助手中使用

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
