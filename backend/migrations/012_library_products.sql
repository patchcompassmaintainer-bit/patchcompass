-- Whether it's a component built into apps (frameworks/libraries installed via npm, etc.). Points to "Apps" when added as an asset
ALTER TABLE eol_products ADD COLUMN library boolean NOT NULL DEFAULT false;
