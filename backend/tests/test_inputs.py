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
