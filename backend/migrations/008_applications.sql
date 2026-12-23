-- Matching of libraries used by applications (npm etc.). Vulnerabilities come from OSV
CREATE TABLE applications (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name            text NOT NULL UNIQUE,
  environment     text NOT NULL DEFAULT '',
  owner           text NOT NULL DEFAULT '',
  internet_facing boolean NOT NULL DEFAULT false,
  asset_id        bigint REFERENCES assets ON DELETE SET NULL,  -- asset it runs on (optional)
  source_format   text NOT NULL DEFAULT '',                     -- format last imported
  uploaded_at     timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE app_components (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  application_id bigint NOT NULL REFERENCES applications ON DELETE CASCADE,
  purl           text NOT NULL,   -- identifier including version, e.g. pkg:npm/next@16.5.3
  package        text NOT NULL,   -- purl without version
  ecosystem      text NOT NULL,   -- OSV ecosystem name (npm, PyPI, etc.). '' for types that can't be matched
  name           text NOT NULL,
  version        text NOT NULL,
  direct         boolean,         -- whether a direct dependency; NULL if unknown
  upgrade        text,            -- lowest version that resolves all known vulnerabilities
  upgrade_note   text NOT NULL DEFAULT '',
  UNIQUE (application_id, purl)
);
CREATE INDEX ON app_components (purl);

-- OSV records. Linked to KEV / EPSS / JVN via CVE aliases
CREATE TABLE osv_vulns (
  id          text PRIMARY KEY,
  modified    text NOT NULL DEFAULT '',  -- keeps OSV's value as-is to refetch only when it changes
  published   timestamptz,
  withdrawn   timestamptz,
  aliases     text[] NOT NULL DEFAULT '{}',
  cve_ids     text[] NOT NULL DEFAULT '{}',
  summary     text NOT NULL DEFAULT '',
  severity    text,                       -- GitHub severity (CRITICAL / HIGH / MODERATE / LOW)
  cvss_score  numeric(3,1),
  cvss_vector text,
  affected    jsonb NOT NULL DEFAULT '[]',
  fetched_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON osv_vulns USING gin (cve_ids);

-- query results per package and version. Also used to check recommended versions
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
