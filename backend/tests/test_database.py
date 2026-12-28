"""Integration tests on PostgreSQL. Run only when TEST_DATABASE_URL is set (use a dedicated empty DB)."""

import json
import os
import re

import pytest

URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL is not set")
H = {"x-api-token": "test", "x-actor": "tester%40example.com"}
JA = {**H, "accept-language": "ja"}
JAPANESE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff]")


@pytest.fixture(scope="module")
def client(api):
    from app.db import pool
    from app.sources.nvd import UPSERT, _row

    cve = {"id": "CVE-2099-0001", "published": "2026-01-01T00:00:00", "lastModified": "2026-01-01T00:00:00",
           "descriptions": [{"lang": "en", "value": "x"}], "references": [{"url": "javascript:alert(1)"}],
           "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1", "baseScore": 9.8, "vectorString": "v"}}]},
           "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "versionEndExcluding": "1.30.5",
                                                       "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}]}]}]}
    with pool.connection() as conn:
        conn.execute(UPSERT, _row(cve))
        conn.execute("""INSERT INTO product_vulnerabilities (product_id, cve_id)
                        SELECT id, 'CVE-2099-0001' FROM products WHERE slug = 'nginx'""")
    yield api


def add(client, version="1.30.4", **kw):
    body = {"asset": "web-01", "product": "nginx", "version": version, "internet_facing": True} | kw
    return client.post("/api/installations", json=body, headers=H)


def items(client):
    return client.get("/api/findings", headers=H).json()["items"]


def query(sql):
    from app.db import pool

    with pool.connection() as conn:
        return conn.execute(sql).fetchall()


def test_requires_token(client):
    assert client.get("/api/assets").status_code == 401
    assert client.get("/api/assets", headers={"x-api-token": "bad"}).status_code == 401
    assert client.get("/healthz").status_code == 200


def test_settings_show_due_days(client):
    assert client.get("/api/settings", headers=H).json() == {"sla_days": {"critical": 3, "high": 7, "medium": 30, "low": None}}


def test_finding_lifecycle(client):
    assert add(client).status_code == 201
    [f] = items(client)
    assert (f["priority"], f["fixed_version"]) == ("high", "1.30.5")

    add(client, internet_facing=False)  # Making it not public changes priority and due date
    assert items(client)[0]["priority"] == "medium"

    add(client, version="1.30.5")  # Updating resolves it
    assert items(client) == []

    add(client, version="1.30.4")  # Reverting makes it recur
    assert len(items(client)) == 1
    assert query("SELECT count(*) AS n FROM findings")[0]["n"] == 1
    assert query("SELECT actor FROM audit_logs WHERE action = 'installation.upsert' LIMIT 1")[0]["actor"] == "tester@example.com"


def test_language(client):
    """Same request returns Japanese if Accept-Language is ja, else English. No Japanese in English responses."""
    add(client)
    en = H | {"accept-language": "en-US,en;q=0.9"}
    [f_en], [f_ja] = items(client), client.get("/api/findings", headers=JA).json()["items"]
    assert (f_en["reason"], f_ja["reason"]) == ("Affected range <1.30.5", "影響範囲 <1.30.5")
    assert f_en | {"reason": ""} == f_ja | {"reason": ""}  # Field names and enum values don't change
    assert client.get("/api/findings", headers=en).json()["items"] == [f_en]

    query("UPDATE products SET nvd_synced_at = now() WHERE slug = 'nginx' RETURNING 1")
    try:
        lookup = client.get("/api/lookup/nginx?version=1.30.4", headers=JA).json()
        assert lookup["items"][0]["reason"] == "影響範囲 <1.30.5"
        for path in ("/api/dashboard", "/api/findings?status=all&triage=all", "/api/plan", "/api/assets", "/api/products",
                     "/api/products/nginx", "/api/vulnerabilities/CVE-2099-0001", "/api/lookup/nginx?version=1.30.4",
                     "/api/lookup?q=nginx", "/api/applications", "/api/app-findings?status=all"):
            res = client.get(path, headers=H)
            assert res.status_code == 200 and not JAPANESE.search(res.text), (path, res.text[:300])
        assert client.get("/api/lookup/nginx?version=1.30.4", headers=H).json()["items"][0]["reason"] == "Affected range <1.30.5"
    finally:
        query("UPDATE products SET nvd_synced_at = NULL WHERE slug = 'nginx' RETURNING 1")

    assert client.get("/api/products/nope", headers=H).json() == {"detail": "Product not found"}
    assert client.get("/api/products/nope", headers=JA).json() == {"detail": "製品が見つかりません"}
    assert client.get("/api/applications/0", headers=H).json() == {"detail": "Application not found"}

    def import_errors(headers):
        return client.post("/api/import", files={"file": ("a.csv", "asset,product,version\nx,nope,\n")}, headers=headers).json()["detail"]

    assert import_errors(H) == ["Line 2: version is empty", "Unknown product: nope"]
    assert import_errors(JA) == ["2行目: version が空です", "未登録の製品です: nope"]
    accept = {"finding_ids": [f_en["id"]], "state": "accepted"}
    assert client.post("/api/decisions", json=accept, headers=H).json()["detail"] == "Enter a reason for accepting the risk"
    assert client.post("/api/lookup", json={"q": "！"}, headers=H).json()["detail"] == "Enter the product name using letters and digits"
    assert client.post("/api/lookup", json={"q": "！"}, headers=JA).json()["detail"] == "製品名は英数字で入力してください"

    # Text saved in Japanese before migration is also shown in English
    query("UPDATE findings SET reason = '影響範囲 <1.30.5。OS 標準版は修正が移植済みの可能性あり' RETURNING 1")
    query("INSERT INTO source_runs (source, finished_at, ok, message) VALUES ('kev', now(), false, "
          "'RuntimeError: 取得失敗: a (他の製品は更新済み)') RETURNING 1")
    assert items(client)[0]["reason"] == "Affected range <1.30.5. The OS package may already include a backported fix"
    assert client.get("/api/findings", headers=JA).json()["items"][0]["reason"] == "影響範囲 <1.30.5。OS 標準版は修正が移植済みの可能性あり"
    [kev] = [s for s in client.get("/api/dashboard", headers=H).json()["sources"] if s["source"] == "kev"]
    assert kev["message"] == "RuntimeError: Failed: a (other products were updated)"
    add(client)  # Recompute replaces it with a language-neutral form
    assert query("SELECT reason FROM findings")[0]["reason"] == '["m.range","<1.30.5"]'
    query("DELETE FROM source_runs RETURNING 1")


def test_notify_once_and_retry_on_failure(client, monkeypatch):
    import httpx

    from app import notify

    add(client)
    sent = []
    status = 500

    def post(url, json, timeout):
        sent.append(json["text"])
        return httpx.Response(status, request=httpx.Request("POST", url))

    monkeypatch.setattr(notify.httpx, "post", post)
    monkeypatch.setattr(notify, "settings", type("S", (), {"slack_webhook_url": "https://x", "public_url": "http://b"}))
    with pytest.raises(httpx.HTTPStatusError):
        notify.notify_new_findings()
    status = 200
    assert notify.notify_new_findings() == 1
    assert notify.notify_new_findings() == 0
    assert len(sent) == 2 and "update to 1.30.5 or later" in sent[1]  # APP_LANGUAGE defaults to English


def test_csv_is_all_or_nothing(client):
    csv = "asset,product,version\nnew-01,nginx,1.0\nnew-02,nope,1.0\n"
    res = client.post("/api/import", files={"file": ("a.csv", csv)}, headers=H)
    assert res.status_code == 422 and "nope" in res.json()["detail"][0]
    assert "new-01" not in [a["name"] for a in client.get("/api/assets", headers=H).json()]


def test_delete_removes_empty_asset(client):
    [asset] = client.get("/api/assets", headers=H).json()
    assert client.delete(f"/api/installations/{asset['installations'][0]['id']}", headers=H).status_code == 200
    assert client.get("/api/assets", headers=H).json() == []
    assert items(client) == []
    assert client.get("/api/vulnerabilities/CVE-2099-0001", headers=H).json()["refs"] == []


def test_mcp_tools(client):
    import asyncio

    from mcp import Client

    from app.mcp_server import server

    add(client, internet_facing=True)

    async def scenario():
        async with Client(server) as c:
            tools = (await c.list_tools()).tools
            assert len(tools) == 10 and all(t.annotations.read_only_hint for t in tools)
            assert not any(JAPANESE.search(t.description + json.dumps(t.input_schema, ensure_ascii=False)) for t in tools)

            async def call(tool, /, **args):
                r = await c.call_tool(tool, args)
                return r.is_error, r.structured_content, r.content

            assert (await call("get_overview"))[1]["counts"]["high"] == 1
            [found] = (await call("search_findings", product="nginx"))[1]["items"]
            assert (found["fixed_version"], found["reason"]) == ("1.30.5", "Affected range <1.30.5")
            assert (await call("get_vulnerability", cve_id="cve-2099-0001"))[1]["findings"][0]["asset"] == "web-01"
            assert (await call("list_assets", name="WEB"))[1]["total"] == 1
            assert (await call("list_products"))[1]["products"]
            assert (await call("get_product", slug="nginx"))[1]["installations"]
            for name, args in [("get_vulnerability", {"cve_id": "CVE-2000-0001"}), ("get_product", {"slug": "nope"}),
                               ("check_version", {"product": "nope", "version": "1"}),
                               ("check_version", {"product": "nginx", "version": "1.0"}),  # Don't report unfetched products as "0"
                               ("check_version", {"product": "nginx", "version": "1.0", "os": "windows"})]:
                assert (await call(name, **args))[0], name
            from app.db import pool
            with pool.connection() as conn:
                conn.execute("UPDATE products SET nvd_synced_at = now() WHERE slug = 'nginx'")
            assert (await call("check_version", product="nginx", version="1.30.4"))[1]["affected"] == 1
            assert (await call("check_version", product="nginx", version="1.30.5"))[1]["affected"] == 0
            assert (await call("check_version", product="nginx", version="1.24.0-2ubuntu7", os="ubuntu:24.04"))[0]

    asyncio.run(scenario())


def test_plan(client):
    from app.db import pool
    add(client)
    with pool.connection() as conn:
        conn.execute("UPDATE products SET nvd_synced_at = NULL")
    assert client.get("/api/plan", headers=H).json()[0]["action"] == "pending"
    with pool.connection() as conn:
        conn.execute("UPDATE products SET nvd_synced_at = now() WHERE slug = 'nginx'")
        conn.execute("""INSERT INTO releases (product_id, cycle, latest, position)
                        SELECT id, '1.30', '1.30.9', 0 FROM products WHERE slug = 'nginx'""")
    plan = client.get("/api/plan?product=nginx", headers=H).json()[0]
    assert (plan["action"], plan["recommended"], plan["candidates"][0]["fixed"]) == ("update", "1.30.9", 1)
    assert client.get("/api/plan?asset=none", headers=H).json() == []
    assert client.get("/api/plan").status_code == 401
    add(client, version="1.30.9")
    with pool.connection() as conn:
        conn.execute("""INSERT INTO releases (product_id, cycle, latest, position)
                        SELECT id, '1.31', '1.31.9', 0 FROM products WHERE slug = 'nginx'""")
    plan = client.get("/api/plan", headers=H).json()[0]  # On the cycle's latest with no impact, don't suggest another cycle
    assert (plan["action"], plan["recommended"], len(plan["candidates"])) == ("ok", None, 1)


HEADER = "asset,environment,owner,internet_facing,product,version,install_type,os\n"


def report(client, asset, body, token=None):
    from app.ingest import token_for
    return client.post(f"/api/ingest?asset={asset}", content=(HEADER + body).encode(),
                       headers=H | {"content-type": "text/csv", "x-ingest-token": token or token_for(asset)})


def test_ingest(client, monkeypatch):
    from app import ingest

    assert report(client, "srv-1", "srv-1,,,,nginx,1.30.4,upstream,\n").status_code == 403  # Rejected if not configured
    monkeypatch.setattr(ingest, "settings", type("S", (), {"ingest_secret": "s3cret"})())
    body = "srv-1,,,,nginx,1.24.0-2ubuntu7,distro,ubuntu:24.04\nsrv-1,,,,openssl,3.0.13-0ubuntu3,distro,ubuntu:24.04\n"
    assert report(client, "srv-1", body, token=ingest.token_for("srv-2")).status_code == 403
    assert report(client, "srv-1", body.replace("srv-1,", "srv-2,", 1)).status_code == 422  # Can't write other assets
    assert report(client, "srv-1", "").status_code == 422
    assert report(client, "srv-1", body).json() == {"products": 2, "changed": True, "skipped": []}
    assert report(client, "srv-1", body).json()["changed"] is False

    def products():
        [a] = [a for a in client.get("/api/assets", headers=H).json() if a["name"] == "srv-1"]
        return {i["slug"]: i["version"] for i in a["installations"]}

    # Keep attributes set in the UI and manually registered products
    add(client, asset="srv-1", product="redis", version="7.2.0", owner="infra", internet_facing=True)
    assert report(client, "srv-1", body.splitlines()[0] + "\nsrv-1/b,,,,openssl,1.1.1k,distro,ubuntu:24.04\n").json()["changed"] is True
    assert products() == {"nginx": "1.24.0-2ubuntu7", "redis": "7.2.0"}
    [a] = [a for a in client.get("/api/assets", headers=H).json() if a["name"] == "srv-1"]
    assert (a["owner"], a["internet_facing"], a["reported_at"] is not None) == ("infra", True, True)
    add(client, asset="srv-1", version="1.30.4", owner="infra")
    assert report(client, "srv-1", body).json()["skipped"] == ["nginx"]
    assert products()["nginx"] == "1.30.4"
    assert "srv-1/b" not in [a["name"] for a in client.get("/api/assets", headers=H).json()]


def test_decisions(client):
    from datetime import date, timedelta
    for a in client.get("/api/assets", headers=H).json():
        for i in a["installations"]:
            client.delete(f"/api/installations/{i['id']}", headers=H)
    add(client)
    [f] = items(client)

    def decide(**kw):
        return client.post("/api/decisions", json={"finding_ids": [f["id"]]} | kw, headers=H)

    def visible():
        counts = client.get("/api/dashboard", headers=H).json()["counts"]
        return len(items(client)), counts["high"] + counts["critical"], counts["accepted"]

    day = (date.today() + timedelta(days=30)).isoformat()
    assert decide(state="accepted", until=day).status_code == 422
    assert decide(state="accepted", reason="x").status_code == 422
    assert decide(state="accepted", reason="x", until="2000-01-01").status_code == 422
    assert decide(state="in_progress", reason="作業中").json() == {"updated": 1}
    assert visible() == (1, 1, 0) and items(client)[0]["triage"] == "in_progress"
    assert decide(state="accepted", reason="無効化済み", until=day).status_code == 200
    assert visible() == (0, 0, 1)
    assert client.get("/api/vulnerabilities/CVE-2099-0001", headers=H).json()["findings"][0]["decision_reason"] == "無効化済み"

    from app.db import pool

    def after(change, undo):
        with pool.connection() as conn:
            conn.execute(change)
        got = [r["reopened"] for r in items(client)]
        with pool.connection() as conn:
            conn.execute(undo)
        return got

    expired = after("UPDATE decisions SET until = current_date - 1", "UPDATE decisions SET until = current_date")
    assert expired == ["Risk acceptance expired"]
    assert after("UPDATE findings SET priority = 'critical'", "UPDATE findings SET priority = 'high'") == ["Priority increased"]
    assert after("UPDATE decisions SET had_fix = false", "UPDATE decisions SET had_fix = true") == ["Fix released"]
    assert after("UPDATE decisions SET status = 'unknown'", "UPDATE decisions SET status = 'affected'") == ["Now judged affected"]
    assert visible() == (0, 0, 1)
    assert decide(state="open").status_code == 200 and visible() == (1, 1, 0)


def test_blank_attributes_are_kept_and_dash_clears(client):
    add(client, owner="infra", environment="本番")
    csv = "asset,product,version\nweb-01,nginx,1.30.4\n"
    assert client.post("/api/import", files={"file": ("a.csv", csv)}, headers=H).status_code == 200

    def asset():
        return next(a for a in client.get("/api/assets", headers=H).json() if a["name"] == "web-01")

    assert (asset()["internet_facing"], asset()["owner"], asset()["environment"]) == (True, "infra", "本番")
    add(client, internet_facing=False, owner="-")
    assert (asset()["internet_facing"], asset()["owner"], asset()["environment"]) == (False, "", "本番")


def test_sla_change_updates_due_date(client, monkeypatch):
    from app import service
    from app.db import pool
    add(client, internet_facing=True)
    before = items(client)[0]["due_date"]
    sla = {"critical": 1, "high": 2, "medium": 3, "low": None}
    monkeypatch.setattr(service, "settings", type("S", (), {"sla_days": sla})())
    with pool.connection() as conn:
        service.recompute_all(conn)
    assert items(client)[0]["due_date"] < before


def test_nvd_failures_are_isolated_and_keep_data(client, monkeypatch):
    from app.db import pool
    from app.sources import nvd
    with pool.connection() as conn:
        product = conn.execute("SELECT * FROM products WHERE slug = 'nginx'").fetchone() | {"nvd_full_synced_at": None}
    links = query("SELECT count(*) AS n FROM product_vulnerabilities")
    monkeypatch.setattr(nvd, "_search", lambda http, params: iter(()))
    with pytest.raises(ValueError):
        nvd.sync_product(None, product)
    assert query("SELECT count(*) AS n FROM product_vulnerabilities") == links

    called = []

    def fail_first(http, p):
        called.append(p["slug"])
        if len(called) == 1:
            raise ValueError("x")
        return 1

    monkeypatch.setattr(nvd, "due_products", lambda conn: [{"slug": "a"}, {"slug": "b"}])
    monkeypatch.setattr(nvd, "sync_product", fail_first)
    with pytest.raises(RuntimeError, match="a "):
        nvd.sync()
    assert called == ["a", "b"]


def test_catalog_change_requests_refresh(client, monkeypatch, tmp_path):
    from app import catalog
    query_count = "SELECT count(*) AS n FROM sync_requests WHERE handled_at IS NULL"
    start = query(query_count)[0]["n"]
    catalog.load_catalog()
    assert query(query_count)[0]["n"] == start
    (tmp_path / "x.yaml").write_text("- {slug: varnish, name: Varnish, deb_packages: [varnish]}")
    monkeypatch.setattr(catalog, "settings", type("S", (), {"catalog_dir": str(tmp_path)})())
    catalog.load_catalog()
    assert query(query_count)[0]["n"] == start + 1
    monkeypatch.setattr(catalog, "settings", type("S", (), {"catalog_dir": str(tmp_path / "none")})())
    with pytest.raises(RuntimeError):
        catalog.load_catalog()


def test_csv_length_limit():
    from app.service import parse_csv
    _, errors = parse_csv(f"asset,product,version\nweb-01,haproxy,{'9' * 5000}:2.8.5-1\n".encode())
    assert errors == ['["csv.long",2,"version",64]']


def test_recompute_failure_does_not_stop_other_products(client, monkeypatch):
    from app import service
    from app.db import pool
    add(client)
    add(client, product="redis", version="7.0.0")
    done, original = [], service.recompute

    def flaky(conn, product_id, ids=None):
        done.append(product_id)
        if len(done) == 1:
            raise ValueError("x")
        return original(conn, product_id, ids)

    monkeypatch.setattr(service, "recompute", flaky)
    with pool.connection() as conn, pytest.raises(RuntimeError):
        service.recompute_all(conn)
    assert len(done) >= 2


def test_manual_upstream_is_kept_when_collected_version_differs(client, monkeypatch):
    from app import ingest
    monkeypatch.setattr(ingest, "settings", type("S", (), {"ingest_secret": "s3cret"})())
    add(client, asset="srv-9", version="1.24.0")
    body = "srv-9,,,,nginx,1.30.9,upstream,\n"
    assert report(client, "srv-9", body).json()["skipped"] == ["nginx"]
    assert query("SELECT i.version FROM installations i JOIN assets a ON a.id = asset_id WHERE a.name = 'srv-9'")[0]["version"] == "1.24.0"


def test_cve_list_links_before_nvd_and_nvd_takes_over(client, monkeypatch):
    from test_inputs import _cve_record

    from app.db import pool
    from app.sources import cvelist, nvd

    add(client)
    cve = "CVE-2099-7001"
    query("UPDATE vulnerabilities SET nvd_status = 'Analyzed' WHERE cve_id = 'CVE-2099-0001' RETURNING 1")
    record = _cve_record()
    listing = {"fetchTime": "t1", "new": [{"cveId": cve, "githubLink": "https://evil.example/x"}, {"cveId": "nonsense"}],
               "updated": [{"cveId": "CVE-2099-0001"}]}
    asked = []

    def get(http, url, **kw):
        if url.endswith("/deltaLog.json"):  # Nothing was published between the reads
            return type("R", (), {"content": json.dumps([listing, {"fetchTime": "t0"}]).encode()})()
        asked.append(url)
        return type("R", (), {"json": lambda self: listing if url.endswith("/delta.json") else record})()

    monkeypatch.setattr(cvelist, "get", get)
    monkeypatch.setattr(cvelist, "_done", None)
    assert cvelist.sync() == (1, "t1")
    # Only the new record is fetched, from the address built here: NVD's own records and the list's links are left alone
    assert asked[1:] == [cvelist.record_url(cve)]
    assert query(f"SELECT via FROM product_vulnerabilities WHERE cve_id = '{cve}'")[0]["via"] == "cve"
    found = [i for i in items(client) if i["cve_id"] == cve]
    assert found and (found[0]["status"], found[0]["fixed_version"], found[0]["source"]) == ("affected", "1.30.9", "CNA")
    assert cvelist.sync() == (0, "t1") and len(asked) == 3  # The same update is not read twice

    record = _cve_record("Something Else")  # The publisher corrects the product: the link and the finding go
    listing = {"fetchTime": "t2", "new": [], "updated": [{"cveId": cve}]}
    assert cvelist.sync() == (0, "t2")
    assert not query(f"SELECT 1 FROM product_vulnerabilities WHERE cve_id = '{cve}'")
    assert not [i for i in items(client) if i["cve_id"] == cve]

    record = _cve_record()
    listing = {"fetchTime": "t3", "new": [], "updated": [{"cveId": cve}]}
    assert cvelist.sync() == (1, "t3")
    with pool.connection() as conn:  # NVD's record arrives and replaces it; the list no longer touches it
        product = conn.execute("SELECT * FROM products WHERE slug = 'nginx'").fetchone()
    theirs = {"id": cve, "published": "2026-12-25T03:18:11", "lastModified": "2026-12-25T03:18:11", "vulnStatus": "Received",
              "descriptions": [{"lang": "en", "value": "From NVD"}],
              "affected": [{"affectedData": record["containers"]["cna"]["affected"]}]}
    monkeypatch.setattr(nvd, "_search", lambda http, params: iter([theirs] if "keywordSearch" in params else []))
    monkeypatch.setattr(nvd, "pace", lambda: None)
    product["nvd_synced_at"] = product["nvd_synced_at"] or query("SELECT now() AS t")[0]["t"]
    product["nvd_full_synced_at"] = product["nvd_synced_at"]
    assert nvd.sync_product(None, product) == 1
    assert query(f"SELECT via FROM product_vulnerabilities WHERE cve_id = '{cve}'")[0]["via"] == "nvd"
    listing = {"fetchTime": "t4", "new": [{"cveId": cve}], "updated": [{"cveId": cve}]}
    before = len(asked)
    assert cvelist.sync() == (0, "t4") and len(asked) == before + 1
    assert query(f"SELECT description FROM vulnerabilities WHERE cve_id = '{cve}'")[0]["description"] == "From NVD"

    record = _cve_record(state="REJECTED")  # A rejection of a record stored from the list removes it
    query(f"UPDATE vulnerabilities SET nvd_status = NULL WHERE cve_id = '{cve}' RETURNING 1")
    listing = {"fetchTime": "t5", "new": [], "updated": [{"cveId": cve}]}
    assert cvelist.sync() == (0, "t5")
    assert not query(f"SELECT 1 FROM product_vulnerabilities WHERE cve_id = '{cve}'")
    assert not [i for i in items(client) if i["cve_id"] == cve]
    query(f"DELETE FROM vulnerabilities WHERE cve_id = '{cve}' RETURNING 1")
    query("UPDATE vulnerabilities SET nvd_status = NULL WHERE cve_id = 'CVE-2099-0001' RETURNING 1")


def test_cve_list_reads_the_updates_published_between_two_reads(client, monkeypatch):
    from test_inputs import _cve_record

    from app.sources import cvelist

    add(client)
    first, between, last = "CVE-2099-7101", "CVE-2099-7102", "CVE-2099-7103"
    entry = lambda stamp, cve: {"fetchTime": stamp, "new": [{"cveId": cve}], "updated": []}  # noqa: E731
    log = [entry("2026-12-27T22:38:05.126Z", first)]
    ranges = []

    def get(http, url, **kw):
        if url.endswith("/delta.json"):
            return type("R", (), {"json": lambda self: log[0]})()
        if url.endswith("/deltaLog.json"):
            ranges.append(kw["headers"]["Range"])
            size = int(kw["headers"]["Range"].split("-")[1]) + 1
            return type("R", (), {"content": json.dumps(log, indent=2).encode()[:size]})()
        record = _cve_record()
        record["cveMetadata"]["cveId"] = url.rsplit("/", 1)[1].removesuffix(".json")
        return type("R", (), {"json": lambda self: record})()

    monkeypatch.setattr(cvelist, "get", get)
    monkeypatch.setattr(cvelist, "_done", None)
    assert cvelist.sync() == (1, log[0]["fetchTime"]) and not ranges  # The first read takes the latest update only
    log[:0] = [entry("2026-12-27T22:49:48.741Z", last), entry("2026-12-27T22:43:58.995Z", between)]
    assert cvelist.sync() == (2, "2026-12-27T22:49:48.741Z (2 updates)")
    assert {r["cve_id"] for r in query("SELECT cve_id FROM product_vulnerabilities WHERE cve_id LIKE 'CVE-2099-71%'")} == {
        first, between, last}

    # A log whose head does not reach back to the last read: more of it is asked for, up to a limit
    monkeypatch.setattr(cvelist, "LOG_BYTES", 600)
    monkeypatch.setattr(cvelist, "LOG_LIMIT", 2400)
    ranges.clear()
    log[:0] = [entry(f"2026-12-27T23:{m:02}:00.000Z", "nonsense") for m in range(40, 0, -1)]
    result = cvelist.sync()
    assert result[1].endswith("earlier updates left to NVD)") and ranges == ["bytes=0-599", "bytes=0-2399"]
    assert cvelist.sync() == (0, "2026-12-27T23:40:00.000Z")
    query("DELETE FROM vulnerabilities WHERE cve_id LIKE 'CVE-2099-71%' RETURNING 1")


def test_cve_list_log_cut_off_mid_entry():
    from app.sources import cvelist

    text = json.dumps([{"fetchTime": "b", "new": [{"cveId": "x"}]}, {"fetchTime": "a"}], indent=2)
    assert cvelist._entries(text) == ([{"fetchTime": "b", "new": [{"cveId": "x"}]}, {"fetchTime": "a"}], True)
    assert cvelist._entries(text[:-20]) == ([{"fetchTime": "b", "new": [{"cveId": "x"}]}], False)
    assert cvelist._entries("") == ([], False) and cvelist._entries("<html>") == ([], False)


def test_rejected_cve_is_not_linked_again(client):
    from app.db import pool
    from app.sources import nvd
    cve = query("SELECT cve_id FROM product_vulnerabilities LIMIT 1")[0]["cve_id"]
    with pool.connection() as conn:
        nvd.reject(conn, [cve])
        assert not conn.execute("SELECT 1 FROM product_vulnerabilities WHERE cve_id = %s", (cve,)).fetchone()
        assert conn.execute("SELECT nvd_status FROM vulnerabilities WHERE cve_id = %s", (cve,)).fetchone()["nvd_status"] == "Rejected"
        conn.rollback()


def test_accepted_findings_of_both_statuses_are_listed(client):
    add(client)
    for s in ("affected", "unknown", "all"):
        assert client.get(f"/api/findings?status={s}&triage=all", headers=H).status_code == 200


def test_total_is_kept_beyond_last_page(client):
    add(client)
    first = client.get("/api/findings", headers=H).json()
    beyond = client.get("/api/findings?page=99", headers=H).json()
    assert first["total"] and beyond["total"] == first["total"] and beyond["items"] == []


def test_split_asset_inherits_attributes(client, monkeypatch):
    from app import ingest
    monkeypatch.setattr(ingest, "settings", type("S", (), {"ingest_secret": "s3cret"})())
    add(client, asset="srv-8", owner="infra", internet_facing=True)
    assert report(client, "srv-8", "srv-8/nginx-b,,,,nginx,1.30.4,upstream,\n").status_code == 200
    sub = query("SELECT owner, internet_facing FROM assets WHERE name = 'srv-8/nginx-b'")[0]
    assert (sub["owner"], sub["internet_facing"]) == ("infra", True)
    report(client, "srv-8", "srv-8/nginx-b,,,false,nginx,1.30.4,upstream,\n")
    report(client, "srv-8", "srv-8/nginx-b,,,,nginx,1.30.9,upstream,\n")
    assert query("SELECT internet_facing FROM assets WHERE name = 'srv-8/nginx-b'")[0]["internet_facing"] is False


def test_readding_product_after_a_while_refetches(client):
    from app.db import pool
    ids = [i["id"] for a in client.get("/api/assets", headers=H).json() for i in a["installations"]]
    for i in ids:
        client.delete(f"/api/installations/{i}", headers=H)
    with pool.connection() as conn:
        conn.execute("UPDATE products SET nvd_synced_at = now() - interval '90 days' WHERE slug = 'nginx'")
    add(client)
    assert query("SELECT nvd_synced_at FROM products WHERE slug = 'nginx'")[0]["nvd_synced_at"] is None


def test_empty_nvd_answer_is_not_a_rejection(monkeypatch):
    from app.sources import nvd
    monkeypatch.setattr(nvd, "_search", lambda http, params: iter(()))
    assert nvd.fetch_cve(None, "CVE-2026-0001") is None


def test_vendor_source_finds_cve_without_product_name(client, monkeypatch):
    from app.db import pool
    from app.sources import nvd
    with pool.connection() as conn:
        product = conn.execute("SELECT * FROM products WHERE slug = 'openssl'").fetchone()
    assert product["cna_sources"] == ["openssl-security@openssl.org"]

    def cve(i, name):
        return {"id": f"CVE-2026-9{i}", "published": "2026-12-01T00:00:00", "lastModified": "2026-12-01T00:00:00",
                "descriptions": [{"lang": "en", "value": "Issue summary"}],
                "affected": [{"affectedData": [{"vendor": "x", "product": name}]}]}

    def search(http, params):
        return iter([cve("0001", "OpenSSL"), cve("0002", "Other")] if "sourceIdentifier" in params else [])

    monkeypatch.setattr(nvd, "_search", search)
    assert nvd.sync_product(None, product) == 1


def test_lookup_flow(client, monkeypatch):
    from app import lookup
    from app.db import pool
    from app.sources import feeds, nvd

    names = [f"cpe:2.3:a:{n}:1.0:*:*:*:*:*:*:*" for n in ("elastic:elasticsearch", "elasticsearch:kibana")]

    def post(path, **body):
        return client.post(f"/api/lookup{path}", json=body, headers=H)

    def read(path):
        return client.get(f"/api/lookup{path}", headers=H).json()

    assert post("", q="NGINX").json() == {"slug": "nginx"}  # Already registered products aren't searched
    assert read("/nginx")["state"] == "fetching"
    assert post("", q="！").status_code == 422
    assert post("/select", cpes=["elastic:elasticsearch"]).status_code == 422  # Reject anything not in the search results

    assert post("", q=" ElasticSearch ").json() == {"slug": None}
    assert read("?q=elasticsearch")["state"] == "searching"

    full = {"id": "CVE-2099-7001", "published": "2026-01-01T00:00:00", "lastModified": "2026-01-01T00:00:00",
            "descriptions": [{"lang": "en", "value": "x"}], "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*", "versionEndExcluding": "8.2.0"}]}]}]}

    class Reply:
        def __init__(self, data):
            self.json = lambda: data

    def release(http, product):
        with pool.connection() as conn:
            conn.execute("""INSERT INTO releases (product_id, cycle, latest, latest_date) VALUES (%s, '8', '8.2.1', '2026-01-02')
                            ON CONFLICT DO NOTHING""", (product["id"],))
        return 1

    def fake_get(http, url, **kw):
        if url == lookup.CPE_URL:
            return Reply({"products": [{"cpe": {"cpeName": n}} for n in names], "totalResults": len(names)})
        return Reply({"result": [{"name": "elasticsearch", "label": "Elasticsearch", "aliases": []}]})

    monkeypatch.setattr(lookup, "get", fake_get)
    monkeypatch.setattr(nvd, "pace", lambda: None)
    monkeypatch.setattr(nvd, "_search", lambda http, params: [full] if "elastic:elasticsearch" in str(params) else [])
    monkeypatch.setattr(feeds, "save_releases", release)
    lookup.run_pending()
    found = read("?q=elasticsearch")
    assert (found["state"], found["candidates"][0]["cpe"]) == ("done", "elastic:elasticsearch")
    assert post("/select", cpes=["elastic:elasticsearch"]).json() == {"slug": "elasticsearch"}
    assert read("/elasticsearch")["state"] == "fetching"
    lookup.run_pending()

    r = read("/elasticsearch?version=8.1.0")
    assert (r["state"], r["affected"], r["items"][0]["cve"], r["plan"]["recommended"]) == ("ready", 1, "CVE-2099-7001", "8.2.1")
    assert r["items"][0]["reason"] == "Affected range <8.2.0"
    assert client.get("/api/lookup/elasticsearch?version=8.1.0", headers=JA).json()["items"][0]["reason"] == "影響範囲 <8.2.0"
    assert read("/elasticsearch?version=8.2.0")["total"] == 0
    odd = read("/elasticsearch?version=latest")
    assert (odd["version_ok"], odd["total"], odd["items"][0]["status"]) == (False, 1, "known")  # Don't show undeterminable as "none"
    assert post("", q="a\x00").status_code == 422
    assert read("/elasticsearch")["items"][0]["status"] == "known"
    assert post("", q="elasticsearch").json() == {"slug": None}  # Don't move automatically, so another candidate can be chosen
    again = read("?q=elasticsearch")
    assert (again["state"], again["products"][0]["slug"]) == ("done", "elasticsearch")
    assert client.get("/api/lookup/nope", headers=H).status_code == 404

    def broken(http, product, learn):
        raise OSError("down")

    monkeypatch.setattr(nvd, "sync_product", broken)
    query("UPDATE products SET nvd_synced_at = NULL WHERE slug = 'elasticsearch' RETURNING 1")
    assert client.post("/api/lookup/elasticsearch/refresh", headers=H).status_code == 202
    lookup.run_pending()
    assert read("/elasticsearch")["state"] == "failed"
    assert read("/elasticsearch")["error"] == "Could not fetch the data (OSError)"
    assert client.get("/api/lookup/elasticsearch", headers=JA).json()["error"] == "情報を取得できませんでした (OSError)"
    listed = {p["slug"]: p for p in client.get("/api/products", headers=H).json()}
    assert (listed["elasticsearch"]["origin"], listed["elasticsearch"]["cpes"], listed["nginx"]["origin"]) == \
        ("user", ["elastic:elasticsearch"], "catalog")
    assert client.delete("/api/products/nginx", headers=H).status_code == 409  # Catalog products can't be deleted
    add(client, product="elasticsearch", version="8.1.0", asset="es-01")
    assert client.delete("/api/products/elasticsearch", headers=H).status_code == 409  # Registered to an asset
    [inst] = [i["id"] for a in client.get("/api/assets", headers=H).json() if a["name"] == "es-01" for i in a["installations"]]
    client.delete(f"/api/installations/{inst}", headers=H)
    assert client.delete("/api/products/elasticsearch", headers=H).status_code == 200
    assert client.get("/api/lookup/elasticsearch", headers=H).status_code == 404
    query("DELETE FROM products WHERE origin = 'user' RETURNING 1")
    query("UPDATE products SET requested_at = NULL, lookup_error = NULL, nvd_synced_at = NULL RETURNING 1")


def test_sync_progress(client):
    from app import worker

    query("DELETE FROM sync_requests RETURNING 1")
    assert client.get("/api/dashboard", headers=H).json()["sync"]["state"] == "none"
    r = client.post("/api/sync", headers=H)
    assert (r.status_code, r.json()["state"]) == (202, "queued")
    assert client.post("/api/sync", headers=H).json()["state"] == "queued"  # Only one, however many times it's pressed
    assert query("SELECT count(*) AS n FROM sync_requests WHERE handled_at IS NULL")[0]["n"] == 1

    seen = []

    def run(name):
        seen.append(client.get("/api/dashboard", headers=H).json()["sync"]["state"])
        if name == "jvn":
            raise OSError("down")

    original = worker.run_source
    worker.run_source = lambda name: _record(name, run)
    try:
        worker.tick()
    finally:
        worker.run_source = original
    s = client.get("/api/dashboard", headers=H).json()["sync"]
    assert seen and set(seen) == {"running"}
    assert (s["state"], s["done"], s["failed"]) == ("done", 7, ["jvn"])
    assert s["finished_at"]


def _record(name, run):
    """Only records to source_runs the same way as the real one."""
    from app.db import pool

    with pool.connection() as conn:
        rid = conn.execute("INSERT INTO source_runs (source) VALUES (%s) RETURNING id", (name,)).fetchone()["id"]
    ok = True
    try:
        run(name)
    except OSError:
        ok = False
    with pool.connection() as conn:
        conn.execute("UPDATE source_runs SET finished_at = now(), ok = %s WHERE id = %s", (ok, rid))


def osv_rec(vid, ranges, cve=None, **extra):
    return {"id": vid, "modified": "2026-01-01T00:00:00.123456789Z", "aliases": [cve] if cve else [], "summary": f"{vid} summary",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "next"}, "ranges": [{"type": "SEMVER", "events": ranges}]}]} | extra


OSV = {
    "GHSA-aaaa": osv_rec("GHSA-aaaa", [{"introduced": "13.4.0"}, {"fixed": "14.1.1"}], "CVE-2099-7001"),
    "GHSA-bbbb": osv_rec("GHSA-bbbb", [{"introduced": "0"}, {"fixed": "14.2.10"}]),
    "GHSA-cccc": osv_rec("GHSA-cccc", [{"introduced": "0"}, {"fixed": "99.0.0"}], withdrawn="2026-02-01T00:00:00Z"),
    "GHSA-dddd": osv_rec("GHSA-dddd", [{"introduced": "14.2.10"}, {"fixed": "14.2.15"}]),  # Remains only in 14.2.10
}
HITS = {"pkg:npm/next@14.0.0": ["GHSA-aaaa", "GHSA-bbbb", "GHSA-cccc"], "pkg:npm/next@14.2.10": ["GHSA-dddd"]}


def lockfile(version):
    return json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"next": "*"}}, "node_modules/next": {"version": version},
        "node_modules/left-pad": {"version": "1.3.0"}, "node_modules/odd": {"version": "1.0.0"}}})


def upload(client, version="14.0.0", **form):
    data = {"name": "shop", "internet_facing": "true"} | form
    return client.post("/api/applications", files={"file": ("package-lock.json", lockfile(version))}, data=data, headers=H)


def test_application_flow(client, monkeypatch):
    from app import worker
    from app.sources import osv

    sent, fetched = [], []

    def querybatch(http, purls):
        sent.extend(purls)
        if "pkg:npm/odd@1.0.0" in purls:
            raise OSError("down")  # Make only this chunk fail
        return [[{"id": i, "modified": "m1"} for i in HITS.get(p, [])] for p in purls]

    def fetch(http, vid):
        fetched.append(vid)
        return OSV[vid]

    monkeypatch.setattr(osv, "_querybatch", querybatch)
    monkeypatch.setattr(osv, "_fetch", fetch)
    monkeypatch.setattr(osv, "BATCH", 2)
    query("INSERT INTO kev (cve_id, date_added) VALUES ('CVE-2099-7001', '2026-01-01') ON CONFLICT DO NOTHING RETURNING 1")

    assert upload(client, asset="nope").status_code == 422  # Unregistered asset
    assert upload(client, internet_facing="maybe").status_code == 422
    bad = client.post("/api/applications", files={"file": ("x.json", "{")}, data={"name": "shop"}, headers=H)
    assert bad.status_code == 422 and bad.json()["detail"] == ["Not valid JSON"]
    res = upload(client)
    assert res.status_code == 200 and res.json() | {"id": 0} == {
        "id": 0, "name": "shop", "format": "package-lock.json", "components": 3, "skipped": 0, "unsupported": 0}
    [app] = client.get("/api/applications", headers=H).json()
    assert (app["components"], app["pending"], app["critical"]) == (3, 3, 0)  # Before querying OSV, it's unchecked, not "0"

    with pytest.raises(RuntimeError, match="querybatch"):
        osv.sync()
    assert {"pkg:npm/next@14.2.10", "pkg:npm/next@14.2.15"} <= set(sent)  # Check the recommended version with OSV too
    assert sorted(fetched) == ["GHSA-aaaa", "GHSA-bbbb", "GHSA-cccc", "GHSA-dddd"]
    detail = client.get(f"/api/applications/{app['id']}", headers=H).json()
    got = {(f["vuln_id"], f["priority"], f["fixed_version"], f["direct"]) for f in detail["findings"]}
    assert got == {("GHSA-aaaa", "critical", "14.1.1", True), ("GHSA-bbbb", "medium", "14.2.10", True)}  # Withdrawn ones aren't counted
    assert detail["findings"][0]["cve_ids"] == ["CVE-2099-7001"] and detail["findings"][0]["cvss_score"] == 7.5
    assert detail["withdrawn"] == ["GHSA-cccc"]
    assert {f["reason"] for f in detail["findings"]} == {"Within the affected range"} and not JAPANESE.search(json.dumps(detail))
    ja = client.get(f"/api/applications/{app['id']}", headers=JA).json()
    assert {f["reason"] for f in ja["findings"]} == {"影響範囲に該当"}
    # 14.2.10 still has another vuln, so recommend 14.2.15, which fixes all
    assert [(u["name"], u["upgrade"]) for u in detail["upgrades"]] == [("next", "14.2.15")]
    assert [u["purl"] for u in detail["unchecked"]] == ["pkg:npm/odd@1.0.0"]  # Failed ones stay unchecked
    assert client.get("/api/dashboard", headers=H).json()["inventory"]["app_findings"] == 2

    # Refetch only changed records. Withdrawn ones stop counting and the recommended version changes
    OSV["GHSA-bbbb"] = OSV["GHSA-bbbb"] | {"withdrawn": "2026-03-01T00:00:00Z"}
    fetched.clear()
    monkeypatch.setattr(osv, "_querybatch", lambda http, purls: [
        [{"id": i, "modified": "m2" if i == "GHSA-bbbb" else "m1"} for i in HITS.get(p, [])] for p in purls])
    query("UPDATE osv_queries SET queried_at = queried_at - interval '1 day' RETURNING 1")
    osv.sync()
    assert fetched == ["GHSA-bbbb"]
    detail = client.get(f"/api/applications/{app['id']}", headers=H).json()
    assert [(u["name"], u["upgrade"]) for u in detail["upgrades"]] == [("next", "14.1.1")] and not detail["unchecked"]
    assert detail["withdrawn"] == ["GHSA-bbbb", "GHSA-cccc"]
    first = client.get("/api/app-findings?application=shop", headers=H).json()
    assert first["total"] == 1 and first["items"][0]["due_date"]

    assert upload(client, "14.2.15", environment="本番").status_code == 200  # Replace: old-version parts and results go away
    osv.sync()
    [app] = client.get("/api/applications", headers=H).json()
    assert (app["components"], app["critical"], app["high"], app["pending"], app["environment"]) == (3, 0, 0, 0, "本番")
    assert {"osv"} <= set(worker.SOURCES) and "osv" in [s["source"] for s in client.get("/api/dashboard", headers=H).json()["sources"]]
    assert client.delete(f"/api/applications/{app['id']}", headers=H).status_code == 200
    assert client.get("/api/applications", headers=H).json() == []


def test_mcp_application_findings(client):
    import asyncio

    from mcp import Client

    from app.mcp_server import server

    async def scenario():
        async with Client(server) as c:
            r = await c.call_tool("list_application_findings", {"application": "none"})
            assert not r.is_error and r.structured_content["total"] == 0 and r.structured_content["apps"] == []

    asyncio.run(scenario())


def test_directory_of_products_outside_the_catalog(client):
    from app import lookup
    from app.db import pool

    listed = [
        {"name": "apache-kafka", "label": "Apache Kafka", "category": "server-app", "aliases": ["kafka"],
         "identifiers": [{"type": "cpe", "id": "cpe:/a:apache:kafka"}, {"type": "cpe", "id": "cpe:2.3:a:apache:kafka"}],
         "links": {"html": "https://endoflife.date/apache-kafka"},
         "releases": [{"name": "4.1", "isEol": False, "latest": {"name": "4.1.2", "date": "2026-11-01"}}, {"name": "2.8", "isEol": True}]},
        {"name": "caddy", "label": "Caddy", "category": "server-app", "releases": [{"name": "2", "isEol": False}]},
        {"name": "nginx", "label": "nginx", "category": "server-app", "identifiers": [{"type": "cpe", "id": "cpe:2.3:a:f5:nginx"}]},
        {"name": "mongodb", "label": "MongoDB Server", "category": "database", "releases": []},
    ]
    with pool.connection() as conn:
        assert lookup.save_directory(conn, listed) == 4

    d = client.get("/api/lookup/directory", headers=H).json()
    assert [i["name"] for i in d["items"]] == ["apache-kafka", "caddy", "mongodb"]  # Don't show the catalog's nginx
    assert d["total"] == 3 and {c["name"]: c["count"] for c in d["categories"]} == {"server-app": 2, "database": 1}
    kafka = d["items"][0]
    assert (kafka["cpes"], kafka["latest"], kafka["supported"], kafka["product"]) == (["apache:kafka"], "4.1.2", True, None)
    assert [i["name"] for i in client.get("/api/lookup/directory?category=database", headers=H).json()["items"]] == ["mongodb"]
    assert [i["name"] for i in client.get("/api/lookup/directory?q=KAFKA", headers=H).json()["items"]] == ["apache-kafka"]

    def choose(name):
        return client.post("/api/lookup/directory", json={"name": name}, headers=H)

    assert [i["name"] for i in client.get("/api/lookup/directory", headers=H).json()["items"]] == ["apache-kafka", "caddy", "mongodb"]
    assert choose("apache-kafka").json() == {"slug": "apache-kafka", "q": None}  # With an identifier, fetch starts at once
    row = query("SELECT eol_slug, cpes, origin, requested_at IS NOT NULL AS asked FROM products WHERE slug = 'apache-kafka'")[0]
    assert row == {"eol_slug": "apache-kafka", "cpes": ["apache:kafka"], "origin": "user", "asked": True}
    assert choose("apache-kafka").json()["slug"] == "apache-kafka"  # 2nd time is the same product
    assert client.get("/api/lookup/directory?q=kafka", headers=H).json()["items"][0]["product"] == "apache-kafka"
    assert choose("caddy").json() == {"slug": None, "q": "Caddy"}  # Without an identifier, go to search
    assert choose("nope").status_code == 422
    assert choose("../x").status_code == 422
    query("INSERT INTO products (slug, name, cpes, origin) VALUES ('next-js', 'next.js', '{vercel:next.js}', 'user') RETURNING 1")
    with pool.connection() as conn:
        ids = [{"type": "purl", "id": "pkg:github/vercel/next.js"}]
        assert lookup.link_eol(conn, [{"name": "nextjs", "label": "Next.js", "aliases": ["next-js"], "identifiers": ids}]) == 1
    assert query("SELECT eol_slug FROM products WHERE slug = 'next-js'") == [{"eol_slug": "nextjs"}]

    import asyncio

    from mcp import Client

    from app.mcp_server import server

    async def scenario():
        async with Client(server) as c:
            r = (await c.call_tool("browse_product_directory", {"category": "server-app"})).structured_content
            assert (r["total"], [i["name"] for i in r["items"]]) == (2, ["apache-kafka", "caddy"])
            assert (r["items"][0]["product"], r["items"][0]["has_nvd_id"], r["items"][1]["has_nvd_id"]) == ("apache-kafka", True, False)

    asyncio.run(scenario())
    query("DELETE FROM products WHERE origin = 'user' RETURNING 1")
    query("DELETE FROM eol_products RETURNING 1")


def test_edit_installation(client):
    def add(asset, product, version, **kw):
        body = {"asset": asset, "product": product, "version": version, "environment": "本番", "owner": "基盤"} | kw
        assert client.post("/api/installations", json=body, headers=H).status_code == 201

    add("edit-a", "nginx", "1.0.0", internet_facing=False)
    add("edit-a", "openssl", "3.0.0")
    add("edit-b", "nginx", "1.30.0")
    assets = {a["name"]: a for a in client.get("/api/assets", headers=H).json()}
    inst = next(i for i in assets["edit-a"]["installations"] if i["slug"] == "nginx")

    body = {"asset": "edit-a2", "environment": "", "owner": "アプリ", "internet_facing": True, "os": "ubuntu:24.04",
            "version": "1.30.0", "install_type": "upstream"}
    assert client.put(f"/api/installations/{inst['id']}", json=body, headers=H).json() == {"ok": True}
    after = {a["name"]: a for a in client.get("/api/assets", headers=H).json()}
    a = after["edit-a2"]
    assert "edit-a" not in after and (a["environment"], a["owner"], a["internet_facing"], a["os"]) == ("", "アプリ", True, "ubuntu:24.04")
    got = {i["slug"]: i for i in a["installations"]}
    assert got["nginx"]["version"] == "1.30.0" and got["openssl"]["version"] == "3.0.0"  # Don't change other products' versions

    assert client.put(f"/api/installations/{inst['id']}", json=body | {"asset": "edit-b"}, headers=H).status_code == 409
    assert client.put("/api/installations/999999", json=body, headers=H).status_code == 404
    assert client.put(f"/api/installations/{inst['id']}", json=body | {"version": ""}, headers=H).status_code == 422
    assert query("SELECT action FROM audit_logs WHERE action = 'installation.edit'")
    for x in client.get("/api/assets", headers=H).json():
        if x["name"].startswith("edit-"):
            for i in x["installations"]:
                client.delete(f"/api/installations/{i['id']}", headers=H)
