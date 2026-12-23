-- Matching against per-OS fix data
ALTER TABLE products
  ADD COLUMN deb_packages text[] NOT NULL DEFAULT '{}',  -- Source package names. {major} {minor} are expanded
  ADD COLUMN rpm_packages text[] NOT NULL DEFAULT '{}',
  ADD COLUMN stream text NOT NULL DEFAULT 'minor' CHECK (stream IN ('major', 'minor'));

ALTER TABLE assets ADD COLUMN os text NOT NULL DEFAULT '';  -- e.g. ubuntu:24.04

CREATE TABLE distro_status (
  source        text NOT NULL,   -- Data source. Unit of replacement on refetch
  os            text NOT NULL,
  package       text NOT NULL,
  cve_id        text NOT NULL,
  status        text NOT NULL CHECK (status IN ('fixed', 'affected', 'not_affected', 'unknown')),
  fixed_version text,
  stream        text,            -- Module stream (e.g. 1.24). NULL if none
  note          text NOT NULL DEFAULT '',
  minor         boolean NOT NULL DEFAULT false
);
CREATE INDEX ON distro_status (package, os, cve_id);
CREATE INDEX ON distro_status (source, cve_id);

CREATE TABLE distro_fetches (
  source     text NOT NULL,
  key        text NOT NULL DEFAULT '',  -- CVE ID or "OS/package". Empty for bulk fetches
  fetched_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (source, key)
);

-- Distinguishes CVEs not linked to the product in NVD but found from OS fix data
ALTER TABLE product_vulnerabilities ADD COLUMN via text NOT NULL DEFAULT 'nvd' CHECK (via IN ('nvd', 'distro'));

CREATE TABLE os_releases (
  os       text PRIMARY KEY,
  eol_date date,
  is_eol   boolean NOT NULL DEFAULT false
);
