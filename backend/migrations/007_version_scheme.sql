-- Version scheme per product. java and openjdk read 8u392 and 1.8.0_392 and follow Oracle's "last affected version" style
ALTER TABLE products ADD COLUMN version_scheme text NOT NULL DEFAULT '';
