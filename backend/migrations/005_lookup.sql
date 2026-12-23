-- Lookup of any product. Products not in the catalog can be added from NVD's product list
ALTER TABLE products
  ADD COLUMN origin text NOT NULL DEFAULT 'catalog' CHECK (origin IN ('catalog', 'user')),
  ADD COLUMN requested_at timestamptz,  -- When a fetch was requested from the UI. Cleared when the fetch finishes
  ADD COLUMN lookup_error text;

CREATE TABLE lookups (
  q            text PRIMARY KEY,        -- Lowercased search term
  requested_at timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz,
  error        text,
  truncated    boolean NOT NULL DEFAULT false,
  candidates   jsonb NOT NULL DEFAULT '[]'
);
