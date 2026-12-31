# Members and roles

**English** | [日本語](members.ja.md) | [简体中文](members.zh-CN.md)

Each person signs in with their own ID and password. The first administrator comes from `INITIAL_ADMIN_ID` and `INITIAL_ADMIN_PASSWORD` in `.env`, and is created only while there are no members; changing `.env` later does not change existing members. After the first sign-in, change that password on **Account**, so that the one written in `.env` no longer works.

| Role | Can do |
|---|---|
| Viewer | View everything except member management |
| Editor | Also add, change and delete assets and apps, add products, record decisions, and start a data update |
| Administrator | Also delete products and manage members |

To add someone, an administrator opens **Members**, enters an ID, a display name and a role, and sends the invitation shown on screen to that person. It contains the address, the ID and an initial password that works for 7 days; on first sign-in the person sets their own password (12 characters or more). The initial password is shown only once. If someone forgets their password or it expires, an administrator issues a new initial password on their member page.

- To stop someone signing in, disable them; they are signed out at once. Disabled members can be deleted. The audit log keeps their ID.
- Administrators cannot change their own role or status, so at least one active administrator always remains.
- Failed sign-ins are counted over 15 minutes, and further tries are refused for up to 15 minutes after:
  - 10 failures for the same ID from the same address. Without a reverse proxy and `TRUSTED_PROXY_HOPS`, all addresses count as one, so this is 10 failures for the ID from anyone.
  - 50 failures for the same ID from any addresses, or 50 failures from the same address for any IDs.

  So someone on your network can keep a member out by failing on purpose. A new initial password from an administrator ends the lock.
- If an administrator is locked out or forgets their password, run `./scripts/reset-password.sh ID` on the host (the stack must be running; not for `AUTH_MODE=iap`). It prints a new initial password and ends the lock.
- Changing your password signs you out in your other browsers. Ten wrong entries of the current password stop the change form for 15 minutes.
- The audit log has no page yet. To read it: `docker compose exec db psql -U patchcompass -c "SELECT at, actor, action, detail FROM audit_logs ORDER BY id DESC LIMIT 50"`. It is never trimmed automatically.
- IDs are not recycled safely: audit logs and decisions record the ID as text, so a new member given a former member's ID appears under the same name.
- Sessions end after 12 hours without use, and after 7 days at most.
- Automatic reports from servers (`/ingest`) and the MCP server do not use members: reports carry a token per asset, the MCP server runs with your access to Docker on the host, and over HTTP it takes one shared token.

With `AUTH_MODE=iap` (Google Cloud), people sign in with their Google account and are added by email address; see [infra/gcp](../infra/gcp/README.md).
