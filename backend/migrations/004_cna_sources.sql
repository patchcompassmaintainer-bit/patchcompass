-- NVD の sourceIdentifier。説明文に製品名がなく、NVD の分析も済んでいない CVE を拾う
ALTER TABLE products ADD COLUMN cna_sources text[] NOT NULL DEFAULT '{}';
