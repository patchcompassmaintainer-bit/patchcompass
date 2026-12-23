-- 製品ごとの版の体系。java と openjdk は 8u392 や 1.8.0_392 を読み、Oracle の「最後の影響版」の書き方に従う
ALTER TABLE products ADD COLUMN version_scheme text NOT NULL DEFAULT '';
