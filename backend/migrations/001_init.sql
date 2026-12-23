CREATE TABLE products (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  slug           text NOT NULL UNIQUE,
  name           text NOT NULL,
  eol_slug       text,
  cpes           text[] NOT NULL DEFAULT '{}',   -- "vendor:product"
  cna_products   text[] NOT NULL DEFAULT '{}',   -- Product name used by the CVE issuer (CNA)
  keyword        text,                           -- Search terms to catch CVEs without CPEs
  nvd_synced_at      timestamptz,
  nvd_full_synced_at timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE releases (
  product_id   bigint NOT NULL REFERENCES products ON DELETE CASCADE,
  cycle        text NOT NULL,
  release_date date,
  latest       text,
  latest_date  date,
  is_eol       boolean NOT NULL DEFAULT false,
  eol_date     date,
  link         text,
  position     int NOT NULL DEFAULT 0,
  PRIMARY KEY (product_id, cycle)
);

CREATE TABLE assets (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name            text NOT NULL UNIQUE,
  environment     text NOT NULL DEFAULT '',
  owner           text NOT NULL DEFAULT '',
  internet_facing boolean NOT NULL DEFAULT false,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE installations (
  id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  asset_id     bigint NOT NULL REFERENCES assets ON DELETE CASCADE,
  product_id   bigint NOT NULL REFERENCES products,
  version      text NOT NULL,
  install_type text NOT NULL DEFAULT 'upstream' CHECK (install_type IN ('upstream', 'distro')),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (asset_id, product_id)
);
CREATE INDEX ON installations (product_id);

CREATE TABLE vulnerabilities (
  cve_id          text PRIMARY KEY,
  published       timestamptz,
  modified        timestamptz,
  nvd_status      text,
  description     text NOT NULL DEFAULT '',
  cvss_score      numeric(3,1),
  cvss_version    text,
  cvss_vector     text,
  refs            jsonb NOT NULL DEFAULT '[]',
  configurations  jsonb NOT NULL DEFAULT '[]',   -- NVD's assessment data (original)
  affected        jsonb NOT NULL DEFAULT '[]',   -- CNA's assessment data (original)
  fetched_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE product_vulnerabilities (
  product_id bigint NOT NULL REFERENCES products ON DELETE CASCADE,
  cve_id     text NOT NULL REFERENCES vulnerabilities ON DELETE CASCADE,
  PRIMARY KEY (product_id, cve_id)
);
CREATE INDEX ON product_vulnerabilities (cve_id);

-- KEV / EPSS are updated independently of CVE records, so keep them separate
CREATE TABLE kev (
  cve_id          text PRIMARY KEY,
  date_added      date NOT NULL,
  due_date        date,
  required_action text,
  ransomware      boolean NOT NULL DEFAULT false
);
CREATE TABLE epss (
  cve_id     text PRIMARY KEY,
  score      real NOT NULL,
  percentile real NOT NULL
);

CREATE TABLE findings (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  installation_id bigint NOT NULL REFERENCES installations ON DELETE CASCADE,
  cve_id          text NOT NULL REFERENCES vulnerabilities ON DELETE CASCADE,
  status          text NOT NULL CHECK (status IN ('affected', 'unknown')),
  priority        text NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
  reason          text NOT NULL,
  source          text NOT NULL,
  fixed_version   text,
  first_seen      timestamptz NOT NULL DEFAULT now(),
  priority_since  timestamptz NOT NULL DEFAULT now(),
  due_date        date,
  resolved_at     timestamptz,
  notified_priority text,
  UNIQUE (installation_id, cve_id)
);
CREATE INDEX ON findings (status, priority) WHERE resolved_at IS NULL;
CREATE INDEX ON findings (cve_id);

CREATE TABLE advisories (
  id          text PRIMARY KEY,
  source      text NOT NULL,
  title       text NOT NULL,
  description text NOT NULL DEFAULT '',
  link        text NOT NULL,
  published   timestamptz,
  cve_ids     text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX ON advisories USING gin (cve_ids);
CREATE INDEX ON advisories (published DESC);

CREATE TABLE source_runs (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source      text NOT NULL,
  started_at  timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  ok          boolean,
  items       int,
  message     text
);
CREATE INDEX ON source_runs (source, started_at DESC);

CREATE TABLE sync_requests (
  id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  requested_at timestamptz NOT NULL DEFAULT now(),
  handled_at   timestamptz
);

CREATE TABLE audit_logs (
  id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at     timestamptz NOT NULL DEFAULT now(),
  actor  text NOT NULL,
  action text NOT NULL,
  detail jsonb NOT NULL DEFAULT '{}'
);
