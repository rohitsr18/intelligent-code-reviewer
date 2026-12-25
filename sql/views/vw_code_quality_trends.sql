-- View: vw_code_quality_trends
-- Default team-aggregated time-series quality metrics (partition-bounded & deduplicated).

WITH dedup_events AS (
    SELECT
        review_id,
        user_id,
        language,
        overall_score,
        prompt_risk_score,
        sanitized_secrets_count,
        findings_critical,
        findings_high,
        findings_medium,
        findings_low,
        findings_info,
        rules_applied_count,
        evaluation_latency_ms,
        timestamp
    FROM `{{project_id}}.{{dataset_id}}.review_events`
    WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 365 DAY)
    QUALIFY ROW_NUMBER() OVER (PARTITION BY review_id ORDER BY timestamp DESC, user_id ASC) = 1
)
SELECT
    DATE(timestamp) AS review_date,
    language,
    COUNT(DISTINCT review_id) AS reviews_submitted,
    COUNT(DISTINCT user_id) AS active_engineers,
    SUM(COALESCE(overall_score, 0)) AS daily_score_sum,
    ROUND(AVG(overall_score), 1) AS daily_avg_score,
    ROUND(AVG(prompt_risk_score), 3) AS avg_prompt_risk,
    SUM(COALESCE(sanitized_secrets_count, 0)) AS daily_secrets_scrubbed,
    SUM(COALESCE(findings_critical, 0)) AS daily_critical_count,
    SUM(COALESCE(findings_high, 0)) AS daily_high_count,
    SUM(COALESCE(findings_medium, 0)) AS daily_medium_count,
    SUM(COALESCE(findings_low, 0)) AS daily_low_count,
    SUM(COALESCE(findings_info, 0)) AS daily_info_count,
    SUM(CASE WHEN COALESCE(findings_critical, 0) = 0 THEN 1 ELSE 0 END) AS clean_reviews_count,
    SUM(COALESCE(rules_applied_count, 0)) AS total_historical_rules_applied,
    ROUND(AVG(evaluation_latency_ms), 1) AS avg_evaluation_latency_ms
FROM
    dedup_events
GROUP BY
    review_date,
    language;
