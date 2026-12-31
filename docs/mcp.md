# Use it from Claude and other AI assistants (MCP)

**English** | [日本語](mcp.ja.md) | [简体中文](mcp.zh-CN.md)

Run the following on the machine that hosts PatchCompass:

```sh
claude mcp add --scope user patchcompass -- "$PWD/scripts/mcp.sh"
```

You can then ask questions such as "What should I update first?" or "Which PostgreSQL line should I move to?". In Claude Desktop, add `{"patchcompass": {"command": "/absolute/path/scripts/mcp.sh"}}` to `mcpServers` in the configuration file.

- It is read-only: it cannot register or delete assets, and it connects to the database read-only.
- It runs inside the running container over standard input and output, so it opens no ports. Only people who can use Docker on this machine can use it.
- Its wording (reasons for results and so on) follows `APP_LANGUAGE` in `.env`: `en` (default), `ja` or `zh`.
- **Depending on the question, asset names, owners, versions and vulnerabilities are sent to the AI provider.** Check your organization's policies before using it.

## From other machines (HTTP)

To let people on other machines use the same tools, run the MCP server over HTTP. Add two values to `.env`, then start the `mcp` service, which is not started by default:

```sh
echo "MCP_TOKEN=$(openssl rand -hex 32)" >> .env        # what assistants must send
echo "MCP_DB_PASSWORD=$(openssl rand -hex 24)" >> .env  # for a database role that can only read
docker compose --profile mcp up -d
```

It listens on `127.0.0.1:8001` at the path `/mcp`. Put your TLS reverse proxy in front of it, as for the web, and give people the address and the token:

```sh
claude mcp add --transport http patchcompass https://patchcompass.example.com/mcp --header "Authorization: Bearer <MCP_TOKEN>"
```

- **The token is one shared secret, not a member.** Anyone who has it can read what the tools return (assets, versions, vulnerabilities, decisions), whatever their role in the web UI, and calls are not recorded per person. To withdraw access, change `MCP_TOKEN` and run the `up` command again. The server does not start without a token of at least 32 characters.
- It connects to the database as the role `patchcompass_mcp`, which the api creates when `MCP_DB_PASSWORD` is set. The role can only read, and cannot see members, sessions or the audit log. Without `MCP_DB_PASSWORD` it uses the application's own role with read-only transactions.
- `MCP_RATE_LIMIT_PER_MINUTE` limits each client address (0 = no limit, the default): that many requests per minute, ten times as many per hour, and four times as many per minute from all addresses together; more are answered with `429`. It needs `TRUSTED_PROXY_HOPS`, like the web's limit. A question to an assistant makes 1 to 15 requests.
- `MCP_ALLOWED_HOSTS` (for example `patchcompass.example.com`) refuses requests made under any other host name.
- Each request stands alone: there are no sessions to lose when the service restarts.
- Include `--profile mcp` in later `docker compose` commands (`up -d --build` when upgrading, `down`), or the service is left as it is.

## From other assistants

The server speaks standard MCP (standard input and output, and Streamable HTTP), so it is not tied to Claude. The commands below follow the documentation of [Qwen Code](https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/) and [Codex](https://developers.openai.com/codex/mcp) as of December 2026; we have not run them with those tools ourselves. The notes above (read-only, what is sent to the AI provider, the shared token) apply in the same way.

The public demo:

```sh
qwen mcp add --scope user --transport http patchcompass-demo https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
codex mcp add patchcompass-demo --url https://patchcompass-mcp-892122857266.asia-northeast1.run.app/mcp
```

On the machine that hosts PatchCompass:

```sh
qwen mcp add --scope user patchcompass "$PWD/scripts/mcp.sh"
codex mcp add patchcompass -- "$PWD/scripts/mcp.sh"
```

Over HTTP with the token, in `~/.qwen/settings.json` for Qwen Code and in `~/.codex/config.toml` for Codex (which reads the token from the environment variable named there):

```json
{"mcpServers": {"patchcompass": {"httpUrl": "https://patchcompass.example.com/mcp", "headers": {"Authorization": "Bearer <MCP_TOKEN>"}}}}
```

```toml
[mcp_servers.patchcompass]
url = "https://patchcompass.example.com/mcp"
bearer_token_env_var = "PATCHCOMPASS_MCP_TOKEN"
```

Other assistants that read an `mcpServers` setting (Cursor, Cline and others) take the same address or the same `scripts/mcp.sh` command; the key names differ from tool to tool, so check the tool's documentation.
