-- NVD sourceIdentifier. Catches CVEs whose description lacks the product name and that NVD hasn't analyzed
ALTER TABLE products ADD COLUMN cna_sources text[] NOT NULL DEFAULT '{}';
