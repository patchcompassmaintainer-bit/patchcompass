-- endoflife.date に載っている製品の一覧。カタログにない製品を一覧から選べるようにする
CREATE TABLE eol_products (
  name        text PRIMARY KEY,                 -- endoflife.date の製品ID
  label       text NOT NULL,
  category    text NOT NULL DEFAULT '',
  aliases     text[] NOT NULL DEFAULT '{}',
  cpes        text[] NOT NULL DEFAULT '{}',     -- "vendor:product"。endoflife.date が NVD の識別子を載せているもの
  latest      text,
  latest_date date,
  supported   boolean NOT NULL DEFAULT false,   -- サポート中の系列があるか
  link        text,
  fetched_at  timestamptz NOT NULL DEFAULT now()
);
