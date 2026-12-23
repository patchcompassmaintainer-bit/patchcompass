-- アプリに組み込む部品 (npm などで入れるフレームワーク・ライブラリ) か。資産として登録しようとしたときに「アプリ」へ案内する
ALTER TABLE eol_products ADD COLUMN library boolean NOT NULL DEFAULT false;
