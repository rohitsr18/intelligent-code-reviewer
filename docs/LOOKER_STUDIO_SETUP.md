# Looker Studio Analytics & Dashboard Setup Guide

This guide explains how to connect **Google Looker Studio** to the BigQuery analytical views provisioned for **Code Sarathi** (`code_reviewer_analytics`).

> **Privacy & Employee Monitoring Notice:** Start with **team-aggregated dashboards** (`vw_code_quality_trends`, `vw_recurring_anti_patterns`) by default. Before exposing individual-level metrics (`vw_developer_scorecard`), review applicability of GDPR, Works Council consultation requirements, and internal engineering-culture guidelines. Do not use automated review scores as punitive HR performance rankings. See [docs/PRIVACY.md](PRIVACY.md).

---

## 1. Architecture Overview

```
[ Code Review Submissions ]
             │
             ▼ (Partitioned by Day, Clustered by user_id, language)
    [ BigQuery Table: review_events ]
             │
   ┌─────────┴───────────────────────┬──────────────────────────────┐
   ▼                                 ▼                              ▼
[ vw_code_quality_trends ]   [ vw_recurring_anti_patterns ]  [ vw_developer_scorecard ]
   │ (default team view)        │ (default team view)           │ (restrict access)
   └────────────────────────────┼────────────────────────────────┘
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

### Dashboard 1: Team Engineering Health (Default)
- **Scorecards:**
  - **Total Reviews Completed:** `COUNT(review_id)`
  - **Average Code Quality Score:** `AVG(avg_code_score)` (Target: ≥ 85)
  - **Secrets Masked Before AI:** `SUM(total_secrets_prevented)`
  - **Critical Defect Density:** `AVG(high_severity_defect_density_per_kloc)`
- **Time-Series Area Chart (`vw_code_quality_trends`):**
  - Dimension: `review_date`, Breakdown: `language`, Metric: `daily_avg_score`
- **Bar Chart:**
  - Dimension: `language`, Metric: `reviews_submitted`

### Dashboard 2: Recurring Anti-Pattern & Policy Radar (Default)
- **Table (`vw_recurring_anti_patterns`):**
  - Dimensions: `rule_id`, `title`, `category`, `severity`
  - Metrics: `total_enforcements`, `engineers_affected`, `last_detected_at`
- **Donut Chart:**
  - Dimension: `category` (e.g. `security`, `bug`, `performance`, `architecture`), Metric: `total_enforcements`

### Dashboard 3: Aggregate Learning & Focus Areas (Optional — Restricted Access)
- Use `vw_developer_scorecard` **only** where legally permitted and transparently communicated to developers for coaching and onboarding support.
- Avoid framing individual averages as punitive labels; prefer neutral focus-band names such as `On Track`, `Watch`, and `Review Support Recommended`.

---

## 4. Reference Calculated Fields

| Field Name | Formula | Purpose |
| :--- | :--- | :--- |
| **Quality Band** | `CASE WHEN avg_code_score >= 85 THEN 'On Track' WHEN avg_code_score >= 70 THEN 'Watch' ELSE 'Support Recommended' END` | Neutral coaching band |
| **Clean Submission Ratio** | `SUM(CASE WHEN total_critical_findings = 0 THEN 1 ELSE 0 END) / COUNT(total_reviews)` | Share of reviews without critical findings |

---

## 5. Access Control & Retention
- Restrict dashboard access to your Google Workspace organization domain with least-privilege sharing.
- BigQuery `review_events` partitions expire automatically per `telemetry_retention_days` (default `365` days).
