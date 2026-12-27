from datetime import date

from app.i18n import current, render
from app.notify import build_message
from app.service import parse_csv
from app.sources.feeds import parse_jvn

HEAD = "asset,environment,owner,internet_facing,product,version,install_type\n"


def test_csv_encodings():
    body = HEAD + "web01,本番,基盤,true,nginx,1.30.4,\n"
    for enc in ("utf-8", "utf-8-sig", "cp932"):
        rows, errors = parse_csv(body.encode(enc))
        assert not errors
        assert rows[0]["environment"] == "本番" and rows[0]["internet_facing"] is True
        assert rows[0]["install_type"] == "upstream"


def test_csv_errors_have_line_numbers():
    _, errors = parse_csv((HEAD + "web01,,,maybe,nginx,,apt\n").encode())
    assert len(errors) == 3 and all(render(e, "ja").startswith("2行目") for e in errors)
    assert all(render(e, "en").startswith("Line 2:") for e in errors)
    assert "必須の列" in render(parse_csv(b"a,b\n1,2\n")[1][0], "ja")


def test_jvn_feed():
    xml = """<rdf:RDF xmlns="http://purl.org/rss/1.0/" xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
      xmlns:dcterms="http://purl.org/dc/terms/" xmlns:sec="http://jvn.jp/rss/mod_sec/3.0/">
      <item><title>題名</title><link>https://jvn.jp/x</link><description>概要</description>
      <sec:references id="CVE-2026-1234"/><dcterms:modified>2026-12-18T14:26+09:00</dcterms:modified></item>
      <item><title>x</title><link>javascript:alert(1)</link></item></rdf:RDF>"""
    rows = parse_jvn("JVN", xml.encode())
    assert len(rows) == 1 and rows[0][6] == ["CVE-2026-1234"]


def test_slack_message_escapes_user_input():
    row = {"cve_id": "CVE-2026-1", "priority": "critical", "asset": "<!channel>", "product": "nginx",
           "version": "1.0", "fixed_version": None, "due_date": date(2026, 12, 23)}
    text = build_message([row] * 20)  # Language follows APP_LANGUAGE (default English)
    assert "<!channel>" not in text and "5 more" in text and "(due 2026-12-23)" in text
    token = current.set("ja")
    try:
        text = build_message([row] * 20)
    finally:
        current.reset(token)
    assert "ほか 5件" in text and "(期限 2026-12-23)" in text


def _cve_record(product="NGINX Open Source", **meta):
    return {"cveMetadata": {"cveId": "CVE-2099-7001", "state": "PUBLISHED", "assignerShortName": "f5",
                            "datePublished": "2026-12-25T02:51:51", "dateUpdated": "2026-12-25T03:00:00.000Z"} | meta,
            "containers": {"cna": {
                "descriptions": [{"lang": "fr", "value": "non"}, {"lang": "en-US", "value": "Heap overflow"}],
                "affected": [{"vendor": "F5", "product": product, "defaultStatus": "unaffected",
                              "versions": [{"version": "1.30.0", "lessThan": "1.30.9", "status": "affected"}]}],
                "metrics": [{"cvssV4_0": {"version": "4.0", "baseScore": 8.8, "vectorString": "v4"}},
                            {"cvssV3_1": {"version": "3.1", "baseScore": 8.2, "vectorString": "v3"}}],
                "references": [{"url": "https://example.com/a", "tags": ["patch"]}, {"url": "javascript:alert(1)"}]}}}


def test_cve_list_record_becomes_a_row_like_nvds():
    from app.matching import evaluate
    from app.sources import cvelist

    row = cvelist.to_row(_cve_record())
    assert (row["cve_id"], row["nvd_status"], row["description"]) == ("CVE-2099-7001", None, "Heap overflow")
    assert (row["published"], row["modified"]) == ("2026-12-25T02:51:51Z", "2026-12-25T03:00:00.000Z")  # No zone means UTC
    assert (row["cvss_score"], row["cvss_version"]) == (8.2, "3.1")  # 3.1 before 4.0, as with NVD's records
    assert row["refs"] == [{"url": "https://example.com/a", "tags": ["patch"]}] and row["configurations"] == []
    v = evaluate("1.30.4", "upstream", ["f5:nginx"], ["NGINX Open Source"], row["configurations"], row["affected"])
    assert (v.status, v.source, v.fixed_version) == ("affected", "CNA", "1.30.9")
    assert evaluate("1.30.9", "upstream", ["f5:nginx"], ["NGINX Open Source"], [], row["affected"]).status == "not_affected"


def test_cve_list_names_a_product_by_name_or_cpe():
    from app.sources import cvelist

    nginx = {"cpes": ["f5:nginx"], "cna_products": ["NGINX Open Source"]}
    other = _cve_record("Something Else")
    assert cvelist.names(_cve_record(), cvelist.to_row(_cve_record()), nginx)
    assert not cvelist.names(other, cvelist.to_row(other), nginx)
    other["containers"]["cna"]["cpeApplicability"] = [
        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}]}]}]
    assert cvelist.names(other, cvelist.to_row(other), nginx)
    other["containers"]["cna"]["cpeApplicability"][0]["nodes"][0]["cpeMatch"][0]["criteria"] = "cpe:2.3:a:f5:nginx_plus:*"
    assert not cvelist.names(other, cvelist.to_row(other), nginx)  # Another product whose name only starts the same


def test_cve_list_address_is_built_from_the_identifier():
    from app.sources import cvelist

    assert cvelist.record_url("CVE-2026-159626").endswith("/cves/2026/159xxx/CVE-2026-159626.json")
    assert cvelist.record_url("CVE-2024-0001").endswith("/cves/2024/0xxx/CVE-2024-0001.json")
    assert cvelist.record_url("CVE-2026-1/../../x") is None and cvelist.record_url(None) is None


def test_cve_list_is_off_by_default():
    from app import main, worker

    assert "cve" not in worker.SOURCES and "cve" not in main.SOURCES
