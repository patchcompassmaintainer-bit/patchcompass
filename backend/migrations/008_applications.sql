-- アプリケーションが使うライブラリ (npm など) の照合。脆弱性は OSV から取得する
CREATE TABLE applications (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name            text NOT NULL UNIQUE,
  environment     text NOT NULL DEFAULT '',
  owner           text NOT NULL DEFAULT '',
  internet_facing boolean NOT NULL DEFAULT false,
  asset_id        bigint REFERENCES assets ON DELETE SET NULL,  -- 動いている資産 (任意)
  source_format   text NOT NULL DEFAULT '',                     -- 最後に取り込んだ形式
  uploaded_at     timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE app_components (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  application_id bigint NOT NULL REFERENCES applications ON DELETE CASCADE,
  purl           text NOT NULL,   -- 版を含む識別子。例 pkg:npm/next@16.5.3
  package        text NOT NULL,   -- 版を除いた purl
  ecosystem      text NOT NULL,   -- OSV の名前 (npm, PyPI など)。照合できない種類は ''
  name           text NOT NULL,
  version        text NOT NULL,
  direct         boolean,         -- 直接の依存か。分からなければ NULL
  upgrade        text,            -- 既知の脆弱性をすべて解消する最小の版
  upgrade_note   text NOT NULL DEFAULT '',
  UNIQUE (application_id, purl)
);
CREATE INDEX ON app_components (purl);

-- OSV の記録。CVE の別名で KEV / EPSS / JVN と結び付ける
CREATE TABLE osv_vulns (
  id          text PRIMARY KEY,
  modified    text NOT NULL DEFAULT '',  -- 変わったときだけ取り直すため、OSV の値をそのまま持つ
  published   timestamptz,
  withdrawn   timestamptz,
  aliases     text[] NOT NULL DEFAULT '{}',
  cve_ids     text[] NOT NULL DEFAULT '{}',
  summary     text NOT NULL DEFAULT '',
  severity    text,                       -- GitHub の評価 (CRITICAL / HIGH / MODERATE / LOW)
  cvss_score  numeric(3,1),
  cvss_vector text,
  affected    jsonb NOT NULL DEFAULT '[]',
  fetched_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON osv_vulns USING gin (cve_ids);

-- パッケージと版ごとの問い合わせ結果。推奨する版の確認にも使う
CREATE TABLE osv_queries (
  purl       text PRIMARY KEY,
  package    text NOT NULL,
  version    text NOT NULL,
  vuln_ids   text[] NOT NULL DEFAULT '{}',
  queried_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON osv_queries (package);

CREATE TABLE app_findings (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  component_id   bigint NOT NULL REFERENCES app_components ON DELETE CASCADE,
  vuln_id        text NOT NULL REFERENCES osv_vulns ON DELETE CASCADE,
  status         text NOT NULL CHECK (status IN ('affected', 'unknown')),
  priority       text NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
  reason         text NOT NULL,
  fixed_version  text,
  first_seen     timestamptz NOT NULL DEFAULT now(),
  priority_since timestamptz NOT NULL DEFAULT now(),
  due_date       date,
  resolved_at    timestamptz,
  UNIQUE (component_id, vuln_id)
);
CREATE INDEX ON app_findings (vuln_id);
