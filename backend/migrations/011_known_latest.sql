-- その製品で知られている最も新しい版。存在しない版 (別製品の版の取り違えなど) が登録されたときに警告する
ALTER TABLE products ADD COLUMN known_latest text;
