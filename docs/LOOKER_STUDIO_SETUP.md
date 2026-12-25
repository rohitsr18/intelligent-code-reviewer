# Looker Studio Analytics & Dashboard Setup Guide

This guide explains how to connect **Google Looker Studio** to the BigQuery analytical views provisioned for **Code Sarathi** (`code_reviewer_analytics`).

> **Privacy & Employee Monitoring Notice:** Start with **team-aggregated dashboards** (`vw_code_quality_trends`, `vw_recurring_anti_patterns`) by default. Before exposing individual-level metrics (`vw_developer_scorecard`, which groups strictly on pseudonymous `user_id` — sourced from IAP `sub`, falling back to email only if `sub` is absent — with no raw `user_email`), review applicability of GDPR, Works Council consultation requirements, and internal engineering-culture guidelines. Do not use automated review scores as punitive HR performance rankings. See [docs/PRIVACY.md](PRIVACY.md).

---

## 1. Architecture Overview

```
[ Code Review Submissions ]
             │
             ▼ (Partitioned by Day, Clustered by user_id, language; deduplicated by review_id)
    [ BigQuery Table: review_events ]
             │
   ┌─────────┴───────────────────────┬──────────────────────────────┐
   ▼                                 ▼                              ▼
[ vw_code_quality_trends ]   [ vw_recurring_anti_patterns ]  [ vw_developer_scorecard ]
   │ (default team view)        │ (default team view)           │ (restrict access)
   └─────────┬──────────────────┴───────────────────────────────┘
             ▼
 [ Looker Studio Dashboards ]
```

---

## 2. Connecting Looker Studio to BigQuery Views

1. Open [Google Looker Studio](https://lookerstudio.google.com/).
2. Click **Create** > **Data Source** and choose **BigQuery**.
3. Authorize access to your GCP project.
4. Select:
   - **Project:** `<YOUR_GCP_PROJECT_ID>`
   - **Dataset:** `code_reviewer_analytics`
   - **Views:** `vw_code_quality_trends`, `vw_recurring_anti_patterns`, and (only if approved by privacy/HR policy) `vw_developer_scorecard`.
5. Click **Connect**.

---

## 3. Recommended Dashboard Layouts

### Dashboard 1: Team Engineering Health (Default — `vw_code_quality_trends`)
Uses **only** `vw_code_quality_trends` (no individual user identifiers):
- **Scorecards:**
  - **Total Reviews Completed:** `SUM(reviews_submitted)`
  - **Weighted Average Code Quality Score:** `SUM(daily_score_sum) / SUM(reviews_submitted)` (Target: ≥ 85)
  - **Secrets Masked Before AI:** `SUM(daily_secrets_scrubbed)`
  - **Clean Submission Ratio:** `SUM(clean_reviews_count) / SUM(reviews_submitted)`
  - **Critical Findings:** `SUM(daily_critical_count)`
- **Time-Series Area Chart:**
  - Dimension: `review_date`, Breakdown: `language`, Metric: `SUM(daily_score_sum) / SUM(reviews_submitted)` (or single-language `daily_avg_score`)
- **Bar Chart:**
  - Dimension: `language`, Metric: `SUM(reviews_submitted)`

### Dashboard 2: Recurring Anti-Pattern & Policy Radar (Default — `vw_recurring_anti_patterns`)
Shows active rules only (deactivated rule versions are excluded after ranking all versions with fail-closed `is_active ASC` tie-breaking in SQL):
- **Table:**
  - Dimensions: `rule_id`, `title`, `category`, `severity`
  - Metrics: `total_enforcements`, `engineers_affected`, `last_detected_at`
- **Donut Chart:**
  - Dimension: `category` (e.g. `security`, `bug`, `performance`, `architecture`), Metric: `SUM(total_enforcements)`

### Dashboard 3: Aggregate Learning & Focus Areas (Optional — `vw_developer_scorecard`, Restricted Access)
- Use `vw_developer_scorecard` **only** where legally permitted and transparently communicated to developers for coaching and onboarding support.
- Metrics available: `total_reviews`, `avg_code_score`, `total_secrets_prevented`, `high_severity_defect_density_per_kloc`, `avg_review_latency_ms`.
- Avoid framing individual averages as punitive labels; prefer neutral focus-band names such as `On Track`, `Watch`, and `Review Support Recommended`.

---

## 4. Reference Calculated Fields

| Field Name | View | Formula | Purpose |
| :--- | :--- | :--- | :--- |
| **Weighted Avg Score** | `vw_code_quality_trends` | `SUM(daily_score_sum) / SUM(reviews_submitted)` | Accurate rollup across dates & languages |
| **Clean Submission Ratio** | `vw_code_quality_trends` | `SUM(clean_reviews_count) / SUM(reviews_submitted)` | Share of reviews with zero critical findings |
| **Quality Band** | `vw_developer_scorecard` | `CASE WHEN avg_code_score >= 85 THEN 'On Track' WHEN avg_code_score >= 70 THEN 'Watch' ELSE 'Support Recommended' END` | Neutral coaching band |

---

## 5. Access Control & Retention
- Restrict dashboard access to your Google Workspace organization domain with least-privilege sharing.
- BigQuery `review_events` partitions expire automatically per `telemetry_retention_days` (default `365` days), and all views filter to the trailing 365 days using explicit column projections (no `SELECT *`).
- Views intentionally omit top-level `ORDER BY` clauses so Looker Studio applies sorting per chart without redundant query sort cost.
- For small teams, consider adding a k-anonymity filter (for example `active_engineers >= 5`) directly in Looker Studio charts built on `vw_code_quality_trends` so team trends cannot indirectly single out an individual contributor.
