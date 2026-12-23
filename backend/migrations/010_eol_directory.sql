-- Products listed on endoflife.date, so products not in the catalog can be picked from a list
CREATE TABLE eol_products (
  name        text PRIMARY KEY,                 -- product ID on endoflife.date
  label       text NOT NULL,
  category    text NOT NULL DEFAULT '',
  aliases     text[] NOT NULL DEFAULT '{}',
  cpes        text[] NOT NULL DEFAULT '{}',     -- "vendor:product", where endoflife.date lists the NVD identifier
  latest      text,
  latest_date date,
  supported   boolean NOT NULL DEFAULT false,   -- whether any release line is still supported
  link        text,
  fetched_at  timestamptz NOT NULL DEFAULT now()
);
