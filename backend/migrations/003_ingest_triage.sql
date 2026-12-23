-- automatic collection from servers
ALTER TABLE assets ADD COLUMN reported_at timestamptz;                        -- time of the last automatic collection report
ALTER TABLE installations ADD COLUMN collected boolean NOT NULL DEFAULT false; -- registered by automatic collection; deleted when it drops out of the report

-- triage status. "Accepted risk" has a due date and returns to the list automatically if its premises change
CREATE TABLE decisions (
  finding_id bigint PRIMARY KEY REFERENCES findings ON DELETE CASCADE,
  state      text NOT NULL CHECK (state IN ('in_progress', 'accepted')),
  reason     text NOT NULL DEFAULT '',
  until      date,
  -- state at decision time, used to detect changes
  status     text NOT NULL,
  priority   text NOT NULL,
  had_fix    boolean NOT NULL,
  decided_by text NOT NULL,
  decided_at timestamptz NOT NULL DEFAULT now(),
  CHECK (state <> 'accepted' OR (reason <> '' AND until IS NOT NULL))
);

CREATE VIEW open_findings AS
SELECT x.*,
  CASE WHEN x.state IS NULL THEN 'open'
       WHEN x.state = 'in_progress' THEN 'in_progress'
       WHEN x.reopened IS NOT NULL THEN 'open'
       ELSE 'accepted' END AS triage
FROM (
  SELECT f.*, d.state, d.reason AS decision_reason, d.until AS decision_until, d.decided_by, d.decided_at,
    CASE WHEN d.state <> 'accepted' THEN NULL
         WHEN d.until < current_date THEN '見送りの期限切れ'
         WHEN d.status = 'unknown' AND f.status = 'affected' THEN '影響ありと判定'
         WHEN array_position(ARRAY['critical', 'high', 'medium', 'low'], f.priority)
            < array_position(ARRAY['critical', 'high', 'medium', 'low'], d.priority) THEN '優先度が上昇'
         WHEN f.fixed_version IS NOT NULL AND NOT d.had_fix THEN '修正版が公開'
    END AS reopened
  FROM findings f LEFT JOIN decisions d ON d.finding_id = f.id
  WHERE f.resolved_at IS NULL
) x;
