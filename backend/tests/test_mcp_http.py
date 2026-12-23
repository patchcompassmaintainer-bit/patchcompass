"""MCP over HTTP: who may call it, how often, and what the database lets it read."""

import dataclasses
import os
import subprocess
import sys
import time

import httpx
import psycopg
import pytest
from starlette.datastructures import Headers
from starlette.testclient import TestClient

from app import db, mcp_http

TOKEN = "t" * 32
ACCEPT = {"accept": "application/json, text/event-stream"}
LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


def configure(monkeypatch, **changes):
    monkeypatch.setattr(mcp_http, "settings", dataclasses.replace(mcp_http.settings, **changes))


def test_rate_limiter_counts_per_key_and_window():
    hit = mcp_http.rate_limiter(2, window=60, max_keys=3)
    assert [hit("a", 0), hit("a", 1), hit("a", 2), hit("b", 2)] == [0, 0, 58, 0]
    assert hit("a", 59.5) == 1 and hit("a", 60) == 0
    for key in "cdef":  # More keys than fit: old windows go first, then everything, and counting carries on
        assert hit(key, 61) == 0
    assert hit("zz", 200) == 0 and hit("zz", 200) == 0 and hit("zz", 200) == 60


def test_client_ip_is_the_entry_the_trusted_proxy_added():
    def ip(value, hops):
        return mcp_http.client_ip(Headers({"x-forwarded-for": value}), hops)

    assert ip("6.6.6.6, 203.0.113.9", 1) == "203.0.113.9"  # What the client wrote itself is not believed
    assert ip("203.0.113.9, 10.0.0.1", 2) == "203.0.113.9"
    assert ip("2001:DB8::1", 1) == "2001:db8::1"
    assert ip("203.0.113.9", 0) == "" and ip("203.0.113.9", 2) == "" and ip("nonsense", 1) == "" and ip("", 1) == ""


@pytest.mark.parametrize(("changes", "expected"), [
    ({"mcp_token": TOKEN}, None),
    ({"mcp_token": ""}, "MCP_TOKEN is required"),
    ({"mcp_token": "short"}, "at least 32"),
    ({"mcp_token": "", "demo_account": "demo"}, "needs MCP_RATE_LIMIT_PER_MINUTE"),
    ({"mcp_token": "", "demo_account": "demo", "mcp_rate_limit": 30}, "needs TRUSTED_PROXY_HOPS"),
    ({"mcp_token": "", "demo_account": "demo", "mcp_rate_limit": 30, "trusted_proxy_hops": 1}, None),
    ({"mcp_token": TOKEN, "mcp_rate_limit": 30}, "needs TRUSTED_PROXY_HOPS"),
])
def test_refuses_to_start_open_or_unlimited(monkeypatch, changes, expected):
    configure(monkeypatch, **({"demo_account": "", "mcp_rate_limit": 0, "trusted_proxy_hops": 0} | changes))
    problem = mcp_http.check_settings()
    assert (problem is None) if expected is None else (expected in problem), problem


def test_token_is_required(api, monkeypatch):
    configure(monkeypatch, mcp_token=TOKEN, mcp_rate_limit=0, mcp_allowed_hosts="testserver")
    with TestClient(mcp_http.build()) as c:
        assert c.get("/health").json() == {"status": "ok"}
        for headers in ({}, {"authorization": "Bearer " + "x" * 32}, {"authorization": TOKEN}, {"authorization": "Basic " + TOKEN}):
            res = c.post("/mcp", json=LIST, headers=ACCEPT | headers)
            assert res.status_code == 401 and res.headers["www-authenticate"] == "Bearer", headers
        res = c.post("/mcp", json=LIST, headers=ACCEPT | {"authorization": f"bearer {TOKEN}"})
        assert res.status_code == 200 and len(res.json()["result"]["tools"]) == 10
        # A name the server was not given is refused, whatever the token
        res = c.post("/mcp", json=LIST, headers=ACCEPT | {"authorization": f"Bearer {TOKEN}", "host": "evil.example"})
        assert res.status_code == 421


def test_open_demo_is_limited_per_address_per_hour_and_in_total(api, monkeypatch):
    monkeypatch.setattr(mcp_http, "HOUR_FACTOR", 2)
    monkeypatch.setattr(mcp_http, "TOTAL_FACTOR", 3)
    configure(monkeypatch, mcp_token="", demo_account="demo", mcp_rate_limit=3, trusted_proxy_hops=1)
    clock = [1000.0]
    monkeypatch.setattr(mcp_http.time, "monotonic", lambda: clock[0])

    with TestClient(mcp_http.build()) as c:
        def call(address):
            return c.post("/mcp", json=LIST, headers=ACCEPT | {"x-forwarded-for": address} if address else ACCEPT)

        assert call("").status_code == 500  # Without an address there is nothing to count by: say so instead of letting it through
        assert [call("6.6.6.6, 198.51.100.1").status_code for _ in range(4)] == [200, 200, 200, 429]
        assert call("7.7.7.7, 198.51.100.1").headers["retry-after"] == "60"  # A forged first entry is the same address
        assert call("198.51.100.2").status_code == 200  # Others are not affected
        clock[0] += 60
        assert [call("198.51.100.1").status_code for _ in range(4)] == [200, 200, 200, 429]
        clock[0] += 60
        res = call("198.51.100.1")  # 6 in the hour already: the hourly limit of 2 x 3
        assert res.status_code == 429 and int(res.headers["retry-after"]) > 3000
        # Everyone together: 3 x 3 a minute. The refused calls above did not count towards it
        codes = [call(f"198.51.100.{n}").status_code for n in range(10, 21)]
        assert codes == [200] * 9 + [429] * 2
        assert c.get("/health").status_code == 200


def test_every_table_is_readable_or_private(api):
    with db.pool.connection() as conn:
        tables = {r["relname"] for r in conn.execute(
            "SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'v', 'm')")}
    assert not set(db.READER_TABLES) & set(db.PRIVATE_TABLES)
    assert tables == set(db.READER_TABLES) | set(db.PRIVATE_TABLES)


def test_http_server_reads_with_its_own_role(api, monkeypatch):
    """The real process, connected as the read-only role: every tool still works, and the role can do nothing else."""
    password = "reader-password"
    monkeypatch.setattr(db, "settings", dataclasses.replace(db.settings, mcp_db_password=password))
    db.ensure_reader()
    db.ensure_reader()  # Again at every start: the role is updated, not created twice

    reader = psycopg.conninfo.make_conninfo(db.settings.database_url, user=db.READER, password=password)
    with psycopg.connect(reader, autocommit=True) as conn:
        assert conn.execute("SELECT count(*) FROM products").fetchone()[0] > 0
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            conn.execute("DELETE FROM products")
        conn.execute("SET default_transaction_read_only = off")  # Even then, the role has no right to write or to see members
        for statement in ("SELECT 1 FROM users", "SELECT 1 FROM sessions", "SELECT 1 FROM audit_logs",
                          "DELETE FROM products", "UPDATE products SET name = name", "CREATE TABLE leak (x int)"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)

    env = os.environ | {"MCP_TOKEN": TOKEN, "MCP_DB_PASSWORD": password, "PORT": "8765", "DEMO_ACCOUNT": ""}
    server = subprocess.Popen([sys.executable, "-m", "app.mcp_server", "--http"], env=env)
    try:
        with httpx.Client(base_url="http://127.0.0.1:8765", headers=ACCEPT | {"authorization": f"Bearer {TOKEN}"}) as c:
            for _ in range(100):
                try:
                    c.get("/health")
                    break
                except httpx.TransportError:
                    assert server.poll() is None, "the server exited"
                    time.sleep(0.2)

            def call(tool, **args):
                body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
                return c.post("/mcp", json=body).json()["result"]

            for tool in ("get_overview", "search_findings", "list_assets", "list_products", "plan_updates",
                         "list_application_findings", "browse_product_directory"):
                assert not call(tool).get("isError"), tool
            assert not call("get_product", slug="nginx").get("isError")
            # These two answer "not found" and "not fetched yet" from the tables they read. A missing right would not say that
            assert "not found" in call("get_vulnerability", cve_id="CVE-2000-0001")["content"][0]["text"]
            with db.pool.connection() as conn:
                conn.execute("UPDATE products SET nvd_synced_at = now() WHERE slug = 'nginx'")
            checked = call("check_version", product="nginx", version="99.0")
            assert not checked.get("isError") and checked["structuredContent"]["product"] == "nginx", checked
            assert c.post("/mcp", json=LIST, headers={"authorization": "Bearer no"}).status_code == 401
    finally:
        server.terminate()
        server.wait(10)


def test_http_server_does_not_start_without_a_token():
    env = os.environ | {"MCP_TOKEN": "", "DEMO_ACCOUNT": "", "PORT": "8766"}
    done = subprocess.run([sys.executable, "-m", "app.mcp_server", "--http"], env=env, capture_output=True, text=True, timeout=30)
    assert done.returncode != 0 and "MCP_TOKEN is required" in done.stderr
