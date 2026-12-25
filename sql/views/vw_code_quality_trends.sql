-- View: vw_code_quality_trends
-- Default team-aggregated time-series quality metrics (partition-bounded & deduplicated).

WITH dedup_events AS (
    SELECT *
    FROM `{{project_id}}.{{dataset_id}}.review_events`
    WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 365 DAY)
    QUALIFY ROW_NUMBER() OVER (PARTITION BY review_id ORDER BY timestamp DESC) = 1
)
SELECT
    DATE(timestamp) AS review_date,
    language,
    COUNT(DISTINCT review_id) AS reviews_submitted,
    COUNT(DISTINCT user_id) AS active_engineers,
    SUM(overall_score) AS daily_score_sum,
    ROUND(AVG(overall_score), 1) AS daily_avg_score,
    ROUND(AVG(prompt_risk_score), 3) AS avg_prompt_risk,
    SUM(sanitized_secrets_count) AS daily_secrets_scrubbed,
    SUM(findings_critical) AS daily_critical_count,
    SUM(findings_high) AS daily_high_count,
    SUM(findings_medium) AS daily_medium_count,
    SUM(findings_low) AS daily_low_count,
    SUM(findings_info) AS daily_info_count,
    SUM(CASE WHEN findings_critical = 0 THEN 1 ELSE 0 END) AS clean_reviews_count,
    SUM(rules_applied_count) AS total_historical_rules_applied,
    ROUND(AVG(evaluation_latency_ms), 1) AS avg_evaluation_latency_ms
FROM
    dedup_events
GROUP BY
    review_date,
    language
ORDER BY
    review_date DESC,
    reviews_submitted DESC;
