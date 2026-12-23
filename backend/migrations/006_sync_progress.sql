-- Record the completion time to show the progress of "Update data now" in the UI
ALTER TABLE sync_requests ADD COLUMN finished_at timestamptz;
UPDATE sync_requests SET finished_at = handled_at WHERE handled_at IS NOT NULL;
