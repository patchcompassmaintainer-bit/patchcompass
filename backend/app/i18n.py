"""Display languages (en by default, ja, zh) and the message catalog.

Messages such as verdict reasons are built as language-neutral ["key", args...] JSON strings (msg()) and stored in the DB in that form.
They are render()ed in the requested language just before going out in API responses, MCP, or Slack.
Japanese messages stored before the migration are mapped via the catalog when shown in English (legacy).
"""

import json
import os
import re
from contextvars import ContextVar

from .i18n_zh import ZH

LANGS = ("en", "ja", "zh")


def normalize(value: str | None) -> str:
    """Value of Accept-Language or APP_LANGUAGE. The first language if it is ja or zh; en otherwise or if empty."""
    first = (value or "").split(",")[0].split(";")[0].strip().lower().split("-")[0]
    return first if first in LANGS else "en"


DEFAULT = normalize(os.getenv("APP_LANGUAGE"))  # Language of the worker (Slack) and the MCP server
current: ContextVar[str] = ContextVar("lang", default=DEFAULT)  # Set per request in the API

# key: (en, ja). Args are {0}, {1} ... Chinese is in i18n_zh.ZH, with the same keys
M: dict[str, tuple[str, str]] = {
    "_join": ("", ""),  # Special case: join the rest with the first argument
    "error": ("{0}: {1}", "{0}: {1}"),
    "applications": ("applications", "アプリ"),
    # ---- Matching (matching.py) ----
    "m.other_scheme": ("The affected range uses a different versioning scheme", "影響範囲のバージョン体系が異なります"),
    "m.non_linux": ("Not applicable to Linux", "Linux は対象外"),
    "m.other_product": ("Vulnerability in another product", "他製品の脆弱性"),
    "m.bad_version": ('Cannot parse version "{0}"', "バージョン「{0}」を解釈できません"),
    "m.conflict": ("Conflicting data: not affected per NVD, but the CNA says: {0}", "NVD は対象外、発行元は{0}としており食い違い"),
    "m.no_data": ("No affected-version data has been published yet", "影響範囲の情報がまだ公開されていません"),
    "m.backport": ("{0}. The OS package may already include a backported fix", "{0}。OS 標準版は修正が移植済みの可能性あり"),
    "m.platform": ("{0}, but only in specific environments ({1})", "{0}。ただし特定環境のみ該当 ({1})"),
    "m.portable_exact": ("Unclear whether affected version {0} covers the portable release {1}",
                         "影響バージョン {0} が移植版 {1} を含むか不明"),
    "m.exact": ("Matches affected version {0}", "影響バージョン {0} に一致"),
    "m.no_range": ("NVD gives no affected version range", "NVD に影響バージョンの範囲指定がありません"),
    "m.bad_range": ('Cannot parse affected range "{0}"', "影響範囲「{0}」を解釈できません"),
    "m.portable_range": ("Unclear whether affected range {0} covers the portable release {1}", "影響範囲 {0} が移植版 {1} を含むか不明"),
    "m.range": ("Affected range {0}", "影響範囲 {0}"),
    "m.bad_affected": ('Cannot parse affected version "{0}"', "影響バージョン「{0}」を解釈できません"),
    "m.all_versions": ("All versions", "全バージョン"),
    "m.fixed_in": ("Fixed in {0}", "{0} で修正済み"),
    "m.not_listed_fixed": ("Not among the versions listed as fixed", "修正済みとして挙げられたバージョンに該当しません"),
    "m.out_of_range": ("Outside the affected range", "影響範囲外"),
    "m.not_assessed": ("The CNA has not assessed this version", "このバージョンは発行元が評価していません"),
    "m.pinned": ("Affected up to {0} (same branch)", "影響範囲 {0} 以下 (同じ系列)"),
    "m.stated_unaffected": ("Explicitly marked as not affected", "影響なしと明記"),
    "m.below": ("Below {0}", "{0} 未満"),
    "m.newer_than_fix": ("Newer than the fixed version", "修正版より新しい"),
    "m.no_branch_fix": ("No fixed version listed for this branch ({0})", "この系列の修正版が示されていません ({0})"),
    "m.perf": ("{0}. Oracle lists only the Performance Pack edition, so the impact on OpenJDK is unclear",
               "{0}。Oracle は Performance Pack 版だけを挙げており、OpenJDK への影響は不明"),
    "m.other_line": ("The affected range is another release line ({0} and earlier)", "影響範囲は別の系列 ({0} 以前)"),
    "m.up_to": ("Affected range: {0} and earlier", "影響範囲 {0} 以前"),
    "m.up_to_same_time": ("Affected range: {0} and earlier (including {1}, released at the same time)",
                          "影響範囲 {0} 以前 (同時期の {1} を含む)"),
    "m.up_to_unclear": ("Affected range: {0} and earlier. Unclear whether {1} includes the fix",
                        "影響範囲 {0} 以前。{1} が修正を含むか不明"),
    "m.beyond_known": ("{0} is newer than the latest known version of this product ({1}) and may not exist, so it was not judged as "
                       "unaffected. Check the version", "{0} はこの製品の既知の最新版 ({1}) より新しく、存在しない版の可能性があるため、"
                       "影響なしとは判定していません。版を確かめてください"),
    "m.windows_only": ("Not assessed: the data covers non-Linux platforms such as Windows",
                       "Windows など Linux 以外向けの情報のため、判定していません"),
    "m.unassessed": ("Published after this release line reached end of support; the vendor has not assessed it",
                     "この系列のサポート終了後に公開され、発行元は影響を評価していません"),
    # ---- OS packages (distro.py) ----
    "d.not_package": ("Not confirmed as a standard {0} package", "{0} の標準パッケージとして確認できません"),
    "d.external": ("Package from an external repository, so {0} data does not apply",
                   "外部リポジトリ版のため、{0} の情報を当てはめられません"),
    "d.unconfirmed": ("Not confirmed as a version shipped by {0}; it may come from an external repository",
                      "{0} が配布した版と確認できません。外部リポジトリ版の可能性あり"),
    "d.not_affected": ("{0} states it is not affected", "{0} は影響を受けないと公表"),
    "d.no_fix": ("{0} has not released a fix", "{0} の修正版は未提供"),
    "d.no_fix_note": ("{0} has not released a fix ({1})", "{0} の修正版は未提供（{1}）"),
    "d.investigating": ("{0} is investigating", "{0} が調査中"),
    "d.other_stream": ("Not a release line that {0} ships; it may come from an external repository",
                       "{0} が配布する系列と異なります。外部リポジトリ版の可能性あり"),
    "d.no_stream_fix": ("{0} has no fix data for this release line; it may be out of support",
                        "この系列向けの修正情報が {0} にありません。系列のサポート終了の可能性あり"),
    "d.ubuntu_unlisted": ("Not in Ubuntu's list of affected CVEs", "Ubuntu の影響一覧に含まれません"),
    "d.no_data": ("No {0} data yet", "{0} の情報がまだありません"),
    "d.older": ("Older than the fixed version {0}", "修正版 {0} より古い"),
    "d.older_note": ("Older than the fixed version {0} ({1})", "修正版 {0} より古い（{1}）"),
    "d.multiple": ("Multiple fixed versions ({0} / {1})", "修正版が複数あります ({0} / {1})"),
    "note.debian_minor": ("Debian rates the impact as minor", "Debian は影響軽微と評価"),
    "note.nodsa": ("No security advisory planned", "緊急対応の対象外"),
    "note.ubuntu_pro": ("Requires Ubuntu Pro", "Ubuntu Pro が必要"),
    "note.wontfix": ("Will not fix", "修正予定なし"),
    "note.deferred": ("Fix deferred", "修正を保留"),
    "note.out_of_scope": ("Out of support scope", "サポート対象外"),
    # ---- Reasons for reopening from accepted risk (open_findings.reopened) ----
    "reopen.expired": ("Risk acceptance expired", "見送りの期限切れ"),
    "reopen.affected": ("Now judged affected", "影響ありと判定"),
    "reopen.priority": ("Priority increased", "優先度が上昇"),
    "reopen.fix": ("Fix released", "修正版が公開"),
    # ---- Libraries (packages.py / sbom.py / apps.py) ----
    "p.in_range": ("Within the affected range", "影響範囲に該当"),
    "p.listed": ("Listed as an affected version", "影響を受ける版の一覧に該当"),
    "p.osv_only": ("Reported by OSV (this version cannot be compared with the ranges)", "OSV が該当と判定 (この版は範囲と比べられません)"),
    "p.conflict": ("Reported by OSV, but outside the listed affected ranges", "OSV は該当とするが、影響範囲の記載では対象外"),
    "p.no_compare": ("Versions cannot be compared", "版を比べられません"),
    "p.no_fix": ("No version fixes all of them", "すべてを解消する版が見つかりません"),
    "p.unverified": ("Not yet verified with OSV", "OSV で未確認"),
    "sbom.json": ("Not valid JSON", "JSON として読めません"),
    "sbom.format": ("Unsupported format. Use package-lock.json, CycloneDX JSON, SPDX JSON or requirements.txt",
                    "対応していない形式です。package-lock.json、CycloneDX JSON、SPDX JSON、requirements.txt のいずれかにしてください"),
    "sbom.npm_v1": ("Use a package-lock.json with lockfileVersion 2 or later (regenerate it with npm 7 or later)",
                    "lockfileVersion 2 以上の package-lock.json にしてください (npm 7 以降で作り直せます)"),
    "sbom.empty": ("No libraries found", "ライブラリが1つもありません"),
    "sbom.too_many": ("You can import up to {0} libraries at a time", "1回に取り込めるのは {0} 件までです"),
    "sbom.long": ("{1} of {0} must be at most {2} characters", "{0} の {1} は {2} 文字以内にしてください"),
    "sbom.control": ("{0} contains control characters", "{0} に制御文字が含まれています"),
    "sbom.encoding": ("Use UTF-8 encoding", "文字コードは UTF-8 にしてください"),
    "apps.unknown_asset": ("Unknown asset: {0}", "未登録の資産です: {0}"),
    # ---- Input (CSV, auto-collection, API) ----
    "csv.encoding": ("Use UTF-8 or Shift_JIS encoding", "文字コードは UTF-8 か Shift_JIS にしてください"),
    "csv.missing": ("Missing required columns: {0}", "必須の列がありません: {0}"),
    "csv.facing": ("Line {0}: internet_facing must be true or false", "{0}行目: internet_facing は true か false にしてください"),
    "csv.install_type": ("Line {0}: install_type must be upstream or distro", "{0}行目: install_type は upstream か distro にしてください"),
    "csv.os": ('Line {0}: os "{1}" is not supported. Leave it blank or use one of {2}',
               "{0}行目: os「{1}」は未対応です。空欄か {2} のいずれかにしてください"),
    "csv.empty": ("Line {0}: {1} is empty", "{0}行目: {1} が空です"),
    "csv.long": ("Line {0}: {1} must be at most {2} characters", "{0}行目: {1} は {2} 文字以内にしてください"),
    "csv.too_many": ("You can import up to {0} rows at a time", "1回に取り込めるのは {0} 行までです"),
    "csv.no_rows": ("No data rows", "データ行がありません"),
    "ingest.asset": ("This asset name is not allowed: {0}", "この資産名は登録できません: {0}"),
    "ingest.duplicate": ("Duplicate rows for the same asset and product", "同じ資産と製品の行が重複しています"),
    "ingest.empty": ("The report contains no products", "製品が1件もありません"),
    "ingest.token": ("Invalid asset name or token", "資産名かトークンが正しくありません"),
    "ingest.usage": ("Usage: scripts/ingest-token.sh ASSET_NAME", "使い方: scripts/ingest-token.sh 資産名"),
    "ingest.no_secret": ("INGEST_SECRET is not set. See docs/collect.md",
                         "INGEST_SECRET が未設定です。docs/collect.ja.md を参照してください"),
    "api.token_required": ("Set API_TOKEN", "API_TOKEN を設定してください"),
    "api.product_not_found": ("Product not found", "製品が見つかりません"),
    "api.catalog_product": ("Catalog products cannot be deleted", "カタログの製品は削除できません"),
    "api.product_in_use": ("The product is registered on assets and cannot be deleted. Remove it from the assets first",
                           "資産に登録されているため削除できません。先に資産から外してください"),
    "api.app_not_found": ("Application not found", "アプリが見つかりません"),
    "api.file_too_large": ("Files must be 2 MB or smaller", "ファイルは 2MB までです"),
    "api.csv_too_large": ("CSV files must be 2 MB or smaller", "CSV は 2MB までです"),
    "api.vuln_not_found": ("Vulnerability not found", "脆弱性が見つかりません"),
    "api.unknown_product": ("Unknown product: {0}", "未登録の製品です: {0}"),
    "api.reason_required": ("Enter a reason for accepting the risk", "見送る理由を入力してください"),
    "api.until_range": ("Set a review date within one year from today", "見直す期限は、今日から1年以内で指定してください"),
    "api.not_found": ("Not found", "見つかりません"),
    "api.asset_taken": ("Another asset is already named {0}", "{0} という名前の資産がすでにあります"),
    # ---- Members and sign-in (members.py) ----
    "auth.required": ("Please sign in", "ログインしてください"),
    "auth.failed": ("The ID or password is incorrect", "ID またはパスワードが正しくありません"),
    "auth.expired_temporary": ("The initial password has expired. Ask an administrator to issue a new one",
                               "初期パスワードの有効期限が切れています。管理者に再発行を依頼してください"),
    "auth.locked": ("Too many failed attempts. Try again in about 15 minutes",
                    "失敗が続いたため、一時的に受け付けを止めています。15分ほど待ってからもう一度試してください"),
    "auth.changed_meanwhile": ("Your password was replaced while you were changing it. Sign in again with the new initial password",
                               "変更中にパスワードが再発行されました。新しい初期パスワードでログインし直してください"),
    "auth.busy": ("Sign-in is busy. Try again in a moment", "ログインが混み合っています。少し待ってからもう一度試してください"),
    "member.self_password": ("Change your own password on the Account page", "自分のパスワードはアカウント画面で変更してください"),
    "auth.not_member": ("{0} is not registered as a member. Ask an administrator to add you",
                        "{0} はメンバーとして登録されていません。管理者に登録を依頼してください"),
    "auth.password_change": ("Set a new password to continue", "続けるには新しいパスワードを設定してください"),
    "auth.forbidden": ("You do not have permission for this operation", "この操作の権限がありません"),
    "auth.local_only": ("Passwords are not used with this sign-in method", "このログイン方式ではパスワードを使いません"),
    "auth.current_wrong": ("The current password is incorrect", "現在のパスワードが正しくありません"),
    "auth.password_short": ("Use at least {0} characters for the password", "パスワードは {0} 文字以上にしてください"),
    "auth.password_long": ("Use at most {0} characters for the password", "パスワードは {0} 文字以内にしてください"),
    "auth.password_same": ("Choose a password different from the ID and the current password",
                           "ID や現在のパスワードとは異なるパスワードにしてください"),
    "member.not_found": ("Member not found", "メンバーが見つかりません"),
    "member.cli_usage": ("Usage: scripts/reset-password.sh ID", "使い方: scripts/reset-password.sh ID"),
    "member.cli_issued": ("New initial password for {0}: {1}\nIt works for {2} days and must be changed at the next sign-in.",
                          "{0} の新しい初期パスワード: {1}\n{2} 日間有効で、次のログイン時に変更が必要です。"),
    "member.cli_disabled": ("This member is disabled and cannot sign in until an administrator enables them.",
                            "このメンバーは無効になっています。管理者が有効に戻すまでログインできません。"),
    "api.auth_mode": ("Set AUTH_MODE to local or iap", "AUTH_MODE には local か iap を設定してください"),
    "member.taken": ("{0} is already registered", "{0} はすでに登録されています"),
    "member.bad_login": ("Use letters, digits and . _ @ + - for the ID (up to 200 characters)",
                         "ID は英数字と . _ @ + - で、200文字以内にしてください"),
    "member.email_required": ("Enter the email address used to sign in with Google",
                              "Google でログインするメールアドレスを入力してください"),
    "member.self": ("You cannot change your own role or status, or delete yourself", "自分自身のロールや状態の変更、削除はできません"),
    "member.demo": ("This is the public demo account. It is set by DEMO_ACCOUNT and DEMO_PASSWORD, and cannot be changed here",
                    "公開デモ用のアカウントです。DEMO_ACCOUNT と DEMO_PASSWORD で設定されており、ここでは変更できません"),
    "member.disable_first": ("Disable the member before deleting them", "削除する前にメンバーを無効にしてください"),
    "member.no_admin": ("At least one active administrator is required", "有効な管理者が少なくとも1人必要です"),
    # ---- Product lookup (lookup.py) ----
    "lookup.not_listed": ("This product is not in the list. Please reload the page", "一覧にない製品です。画面を読み直してください"),
    "lookup.alnum": ("Enter the product name using letters and digits", "製品名は英数字で入力してください"),
    "lookup.busy": ("Too many searches are pending. Please try again later",
                    "検索の依頼が混み合っています。しばらくしてから試してください"),
    "lookup.reselect": ("Please choose a candidate again", "候補を選び直してください"),
    "lookup.expired": ("The candidates have expired. Please search again", "候補の有効期限が切れました。もう一度検索してください"),
    "lookup.cpe_failed": ("Could not fetch the NVD product dictionary ({0})", "NVD の製品一覧を取得できませんでした ({0})"),
    "lookup.fetch_failed": ("Could not fetch the data ({0})", "情報を取得できませんでした ({0})"),
    # ---- Sources (sources/*, worker) ----
    "src.failed_products": ("Failed: {0} (other products were updated)", "取得失敗: {0} (他の製品は更新済み)"),
    "src.failed": ("Failed: {0} (the rest were updated)", "取得失敗: {0} (他は更新済み)"),
    "src.products": ("{0} products", "{0} 製品"),
    "src.versions": ("{0} versions", "{0} 件の版"),
    "src.empty": ("The data is empty", "データが空です"),
    "src.kev_empty": ("The KEV feed is empty", "KEV が空です"),
    "src.epss_empty": ("The EPSS feed is empty", "EPSS が空です"),
    "src.nvd_empty": ("Empty response from NVD", "NVD の応答が空です"),
    "src.nvd_cut": ("The NVD response was cut off", "NVD の応答が途中で途切れました"),
    "src.osv_cut": ("The OSV response was cut off", "OSV の応答が途中で途切れました"),
    "src.cves_failed": ("Could not fetch {0} of {1} CVEs", "{0}/{1} 件の CVE を取得できません"),
    "src.recompute_failed": ("Recomputation failed for some products (IDs: {0})", "再計算に失敗した製品があります (ID: {0})"),
    "src.catalog": ("Cannot read the product catalog: {0}. Check that the files exist and are readable",
                    "製品カタログを読めません: {0}。ファイルの有無と読み取り権限を確認してください"),
    # ---- Slack (notify.py) ----
    "slack.title": ("*New vulnerabilities that need action: {0}*", "*新しく対応が必要な脆弱性: {0}件*"),
    "slack.critical": (":rotating_light: Critical", ":rotating_light: 緊急"),
    "slack.high": (":warning: High", ":warning: 高"),
    "slack.fix": (" → update to {0} or later", " → {0} 以降へ更新"),
    "slack.due": (" (due {0})", " (期限 {0})"),
    "slack.more": ("{0} more: {1}", "ほか {0}件: {1}"),
}


def msg(key: str, *args) -> str:
    """Language-neutral message. Passing msg() results as args nests them."""
    if key not in M:
        raise KeyError(key)
    return json.dumps([key, *(_decode(a) or (a if isinstance(a, int | float) else str(a)) for a in args)],
                      ensure_ascii=False, separators=(",", ":"))


def join(items, sep: str = ", ") -> str:
    return msg("_join", sep, *items)


def error(e: BaseException) -> str:
    """Turn an exception into a "type: detail" message. Drop URL queries so secrets like connection strings don't reach the UI."""
    text = str(e)
    return msg("error", type(e).__name__, text if _decode(text) else re.sub(r"\?\S*", "", text)[:500])


def _decode(value) -> list | None:
    if isinstance(value, str) and value.startswith('["'):
        try:
            data = json.loads(value)
        except ValueError:
            return None
        if isinstance(data, list) and data and data[0] in M:
            return data
    return None


def _text(data: list, lang: str) -> str:
    key, *args = data
    args = [_text(a, lang) if isinstance(a, list) else _arg(a, lang) for a in args]
    if key == "_join":
        return args[0].join(args[1:]) if args else ""
    return (ZH[key] if lang == "zh" else M[key][LANGS.index(lang)]).format(*args)


def _arg(value, lang: str) -> str:
    if lang == "en" and isinstance(value, str) and _JA.search(value) and (old := legacy(value)):
        return _text(old, lang)
    return str(value)


def t(key: str, *args, lang: str | None = None) -> str:
    return render(msg(key, *args), lang)


# Fields that may hold messages stored in Japanese before the migration
LEGACY_FIELDS = {"reason", "reopened", "error", "lookup_error", "message", "upgrade_note", "note", "detail"}


def render(value, lang: str | None = None, field: str | None = None):
    """Walk dict / list / str and render msg() messages as display strings in lang (default: current)."""
    lang = lang or current.get()
    if isinstance(value, str):
        if data := _decode(value):
            return _text(data, lang)
        if field in LEGACY_FIELDS and lang == "en" and _JA.search(value) and (old := legacy(value)):
            return _text(old, lang)
        return value
    if isinstance(value, dict):
        return {k: render(v, lang, k) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [render(v, lang, field) for v in value]
    return value


_JA = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uff01-\uff5e]")
_LEGACY = sorted(
    ((re.compile(re.sub(r"\\\{(\d)\\\}", r"(?P<a\1>.+?)", re.escape(ja))), key) for key, (_, ja) in M.items()
     if _JA.search(ja)), key=lambda p: -len(p[0].pattern))


def legacy(text: str) -> list | None:
    """Turn a Japanese message back into [key, args...]. None if not in the catalog."""
    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_.]*): (.+)", text, re.S)  # "exception type: detail" recorded by the worker
    if m and (inner := legacy(m[2])):
        return ["error", m[1], inner]
    for pattern, key in _LEGACY:
        if m := pattern.fullmatch(text):
            return [key, *(legacy(g) or g for _, g in sorted(m.groupdict().items()))]
    return None
