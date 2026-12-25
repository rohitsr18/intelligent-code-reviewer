-- View: vw_recurring_anti_patterns
-- Identifies most frequently triggered (actually matched) historical rules

WITH latest_rules AS (
    SELECT rule_id, title, language, category, severity, guidance
    FROM `{{project_id}}.{{dataset_id}}.historical_rules`
    WHERE is_active = TRUE
    QUALIFY ROW_NUMBER() OVER (PARTITION BY rule_id ORDER BY created_at DESC) = 1
)
SELECT
    hr.rule_id,
    hr.title,
    hr.language,
    hr.category,
    hr.severity,
    hr.guidance,
    COUNT(DISTINCT re.review_id) AS total_enforcements,
    COUNT(DISTINCT re.user_id) AS engineers_affected,
    MAX(re.timestamp) AS last_detected_at
FROM
    latest_rules hr
LEFT JOIN
    `{{project_id}}.{{dataset_id}}.review_events` re
    ON hr.rule_id IN UNNEST(re.matched_rule_ids)
GROUP BY
    hr.rule_id,
    hr.title,
    hr.language,
    hr.category,
    hr.severity,
    hr.guidance
ORDER BY
    total_enforcements DESC;
