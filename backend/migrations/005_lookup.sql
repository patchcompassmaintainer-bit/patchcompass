-- 任意の製品の検索。カタログにない製品も、NVD の製品一覧から追加できる
ALTER TABLE products
  ADD COLUMN origin text NOT NULL DEFAULT 'catalog' CHECK (origin IN ('catalog', 'user')),
  ADD COLUMN requested_at timestamptz,  -- 画面から取得を求められた日時。取得が終わると消す
  ADD COLUMN lookup_error text;

CREATE TABLE lookups (
  q            text PRIMARY KEY,        -- 小文字にそろえた検索語
  requested_at timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz,
  error        text,
  truncated    boolean NOT NULL DEFAULT false,
  candidates   jsonb NOT NULL DEFAULT '[]'
);
