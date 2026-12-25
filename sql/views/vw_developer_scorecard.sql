-- View: vw_developer_scorecard
-- Restricted coaching view: groups strictly on pseudonymous user_id + language
-- (no raw user_email PII in GROUP BY) and deduplicates review_events by review_id.

WITH dedup_events AS (
    SELECT
        review_id,
        user_id,
        language,
        overall_score,
        original_line_count,
        sanitized_secrets_count,
        findings_critical,
        findings_high,
        findings_medium,
        findings_low,
        findings_info,
        evaluation_latency_ms,
        timestamp
    FROM `{{project_id}}.{{dataset_id}}.review_events`
    WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 365 DAY)
    QUALIFY ROW_NUMBER() OVER (PARTITION BY review_id ORDER BY timestamp DESC, user_id ASC) = 1
)
SELECT
    user_id,
    language,
    COUNT(DISTINCT review_id) AS total_reviews,
    ROUND(AVG(overall_score), 1) AS avg_code_score,
    ROUND(AVG(original_line_count), 0) AS avg_lines_reviewed,
    SUM(COALESCE(original_line_count, 0)) AS total_lines_reviewed,
    SUM(COALESCE(sanitized_secrets_count, 0)) AS total_secrets_prevented,
    SUM(COALESCE(findings_critical, 0)) AS total_critical_findings,
    SUM(COALESCE(findings_high, 0)) AS total_high_findings,
    SUM(COALESCE(findings_medium, 0)) AS total_medium_findings,
    SUM(COALESCE(findings_low, 0)) AS total_low_findings,
    SUM(COALESCE(findings_info, 0)) AS total_info_findings,
    ROUND(
        SAFE_DIVIDE(
            SUM(COALESCE(findings_critical, 0) + COALESCE(findings_high, 0)) * 1000,
            NULLIF(SUM(COALESCE(original_line_count, 0)), 0)
        ),
        2
    ) AS high_severity_defect_density_per_kloc,
    ROUND(AVG(evaluation_latency_ms), 1) AS avg_review_latency_ms,
    MAX(timestamp) AS last_review_at
FROM
    dedup_events
GROUP BY
    user_id,
    language;
