-- newest known version of the product. Warns when a nonexistent version (e.g. another product's) is registered
ALTER TABLE products ADD COLUMN known_latest text;
