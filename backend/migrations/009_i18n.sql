-- 見送りから戻った理由を、言語に依存しない文言 (app/i18n.py) で返す。API が要求の言語で表示する。
-- findings.reason などに保存済みの日本語の文言は、worker の起動時の再計算で置き換わる。それまでは API が読み替える。
CREATE OR REPLACE VIEW open_findings AS
SELECT x.*,
  CASE WHEN x.state IS NULL THEN 'open'
       WHEN x.state = 'in_progress' THEN 'in_progress'
       WHEN x.reopened IS NOT NULL THEN 'open'
       ELSE 'accepted' END AS triage
FROM (
  SELECT f.*, d.state, d.reason AS decision_reason, d.until AS decision_until, d.decided_by, d.decided_at,
    CASE WHEN d.state <> 'accepted' THEN NULL
         WHEN d.until < current_date THEN '["reopen.expired"]'
         WHEN d.status = 'unknown' AND f.status = 'affected' THEN '["reopen.affected"]'
         WHEN array_position(ARRAY['critical', 'high', 'medium', 'low'], f.priority)
            < array_position(ARRAY['critical', 'high', 'medium', 'low'], d.priority) THEN '["reopen.priority"]'
         WHEN f.fixed_version IS NOT NULL AND NOT d.had_fix THEN '["reopen.fix"]'
    END AS reopened
  FROM findings f LEFT JOIN decisions d ON d.finding_id = f.id
  WHERE f.resolved_at IS NULL
) x;
