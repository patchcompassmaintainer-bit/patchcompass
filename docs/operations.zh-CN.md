# 运维

[English](operations.md) | [日本語](operations.ja.md) | **简体中文**

## 在组织内部开放访问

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

在 Google Cloud 上部署的示例（通过 IAP 实现 SSO，或作为公开演示）见 [infra/gcp](../infra/gcp/README.md)。

## 备份与升级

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
