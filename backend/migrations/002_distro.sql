-- OS ごとの修正情報との照合
ALTER TABLE products
  ADD COLUMN deb_packages text[] NOT NULL DEFAULT '{}',  -- ソースパッケージ名。{major} {minor} を展開する
  ADD COLUMN rpm_packages text[] NOT NULL DEFAULT '{}',
  ADD COLUMN stream text NOT NULL DEFAULT 'minor' CHECK (stream IN ('major', 'minor'));

ALTER TABLE assets ADD COLUMN os text NOT NULL DEFAULT '';  -- 例 ubuntu:24.04

CREATE TABLE distro_status (
  source        text NOT NULL,   -- 取得元。再取得時の入れ替え単位
  os            text NOT NULL,
  package       text NOT NULL,
  cve_id        text NOT NULL,
  status        text NOT NULL CHECK (status IN ('fixed', 'affected', 'not_affected', 'unknown')),
  fixed_version text,
  stream        text,            -- モジュールの系列 (例 1.24)。無ければ NULL
  note          text NOT NULL DEFAULT '',
  minor         boolean NOT NULL DEFAULT false
);
CREATE INDEX ON distro_status (package, os, cve_id);
CREATE INDEX ON distro_status (source, cve_id);

CREATE TABLE distro_fetches (
  source     text NOT NULL,
  key        text NOT NULL DEFAULT '',  -- CVE 番号や「OS/パッケージ」。一括取得では空
  fetched_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (source, key)
);

-- NVD では製品に紐付かず、OS の修正情報から見つかった CVE を区別する
ALTER TABLE product_vulnerabilities ADD COLUMN via text NOT NULL DEFAULT 'nvd' CHECK (via IN ('nvd', 'distro'));

CREATE TABLE os_releases (
  os       text PRIMARY KEY,
  eol_date date,
  is_eol   boolean NOT NULL DEFAULT false
);
