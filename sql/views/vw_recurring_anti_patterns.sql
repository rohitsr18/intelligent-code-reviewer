-- View: vw_recurring_anti_patterns
-- Identifies most frequently triggered (actually matched) ACTIVE historical rules.
-- Ranks ALL versions first so newly deactivated (is_active = FALSE) rules stay deactivated.

WITH ranked_rules AS (
    SELECT
        rule_id,
        title,
        language,
        category,
        severity,
        guidance,
        is_active
    FROM `{{project_id}}.{{dataset_id}}.historical_rules`
    QUALIFY ROW_NUMBER() OVER (PARTITION BY rule_id ORDER BY created_at DESC, is_active ASC) = 1
),
latest_rules AS (
    SELECT rule_id, title, language, category, severity, guidance
    FROM ranked_rules
    WHERE is_active = TRUE
),
dedup_events AS (
    SELECT review_id, user_id, matched_rule_ids, timestamp
    FROM `{{project_id}}.{{dataset_id}}.review_events`
    WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 365 DAY)
    QUALIFY ROW_NUMBER() OVER (PARTITION BY review_id ORDER BY timestamp DESC) = 1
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
    dedup_events re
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
