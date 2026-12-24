"""Display language and message catalog."""

import re

import pytest

from app import i18n
from app.i18n import M, legacy, msg, normalize, render

JAPANESE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uff01-\uff5e]")


@pytest.mark.parametrize("value, lang", [
    ("ja", "ja"), ("ja-JP,en;q=0.8", "ja"), ("JA", "ja"), ("en", "en"), ("en-US,ja;q=0.9", "en"), ("fr", "en"), ("", "en"), (None, "en"),
    ("zh", "zh"), ("zh-CN,zh;q=0.9,en;q=0.8", "zh"), ("zh-TW", "zh")])
def test_language_selection(value, lang):
    assert normalize(value) == lang


def test_catalog_is_complete():
    for key, (en, ja) in M.items():
        assert not JAPANESE.search(en), key
        assert sorted(re.findall(r"\{\d\}", en)) == sorted(re.findall(r"\{\d\}", ja)), key
    assert list(i18n.ZH) == list(M)
    for key, (en, _) in M.items():
        assert sorted(re.findall(r"\{\d\}", en)) == sorted(re.findall(r"\{\d\}", i18n.ZH[key])), key
        assert bool(i18n.ZH[key]) == bool(en), key


def test_mcp_texts_are_complete():
    from app.mcp_server import _TEXT

    for key, (en, ja) in _TEXT.items():
        assert not JAPANESE.search(en) and JAPANESE.search(ja), key
        assert sorted(re.findall(r"\{\d\}", en)) == sorted(re.findall(r"\{\d\}", ja)), key
    from app.mcp_zh import TEXT

    assert list(TEXT) == list(_TEXT)
    for key, (en, _) in _TEXT.items():
        assert sorted(re.findall(r"\{\d\}", en)) == sorted(re.findall(r"\{\d\}", TEXT[key])), key
        assert re.search(r"[\u4e00-\u9fff]", TEXT[key]), key


def test_chinese_messages_render():
    reason = msg("m.backport", msg("m.range", "<1.30.5"))
    text = render(reason, "zh")
    assert "<1.30.5" in text and re.search(r"[\u4e00-\u9fff]", text) and not re.search(r"[\u3040-\u30ff]", text)


def test_nested_messages_render_in_each_language():
    reason = msg("m.backport", msg("m.range", "<1.30.5"))
    assert reason == '["m.backport",["m.range","<1.30.5"]]'  # Stored in the DB in a language-neutral form
    assert render(reason, "en") == "Affected range <1.30.5. The OS package may already include a backported fix"
    assert render(reason, "ja") == "影響範囲 <1.30.5。OS 標準版は修正が移植済みの可能性あり"
    assert render({"items": [{"reason": reason, "n": 1}]}, "en") == {"items": [{"reason": render(reason, "en"), "n": 1}]}
    assert render(i18n.join([msg("applications"), "3"]), "ja") == "アプリ, 3"
    assert render('["not a key"]', "en") == '["not a key"]'  # User input etc. is kept as-is


def test_current_language_is_the_default():
    token = i18n.current.set("ja")
    try:
        assert i18n.t("api.not_found") == "見つかりません"
    finally:
        i18n.current.reset(token)
    assert i18n.t("api.not_found", lang="en") == "Not found"


def test_exception_messages_drop_url_queries():
    assert render(i18n.error(ValueError("GET https://x/?apiKey=secret failed")), "en") == "ValueError: GET https://x/ failed"
    assert render(i18n.error(ValueError(msg("src.empty"))), "ja") == "ValueError: データが空です"


def test_legacy_japanese_text_is_shown_in_english():
    assert legacy("影響範囲 >=1.0 <1.2") == ["m.range", ">=1.0 <1.2"]
    assert render({"reason": "Ubuntu の修正版は未提供（Ubuntu Pro が必要）"}, "en") == {
        "reason": "Ubuntu has not released a fix (Requires Ubuntu Pro)"}
    old = {"message": "RuntimeError: 3/10 件の CVE を取得できません"}
    assert render(old, "en") == {"message": "RuntimeError: Could not fetch 3 of 10 CVEs"}
    assert render(msg("d.no_fix_note", "Red Hat", "修正を保留"), "en") == "Red Hat has not released a fix (Fix deferred)"
    assert render({"reason": "影響範囲 <1"}, "ja") == {"reason": "影響範囲 <1"}
    # Only fields such as verdict reasons are translated
    assert render({"environment": "影響範囲外"}, "en") == {"environment": "影響範囲外"}
    assert render({"reason": "未知の文言"}, "en") == {"reason": "未知の文言"}
