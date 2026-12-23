-- 「今すぐ情報を更新」の進み具合を画面に出すため、完了日時を記録する
ALTER TABLE sync_requests ADD COLUMN finished_at timestamptz;
UPDATE sync_requests SET finished_at = handled_at WHERE handled_at IS NOT NULL;
