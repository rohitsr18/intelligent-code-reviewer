# Privacy Notice & Data Handling Policy

*Last updated: 2026-12-25. This document describes the technical data flows implemented in Code Sarathi. Deploying organizations remain the data controller and must adapt this notice to applicable jurisdictions and contractual commitments.*

## 1. Data Inventory & Retention

| Data Category | Examples | Storage Location | Default Retention |
| :--- | :--- | :--- | :--- |
| **User Identity** | `user_id` (IAP `sub`, falling back to email only if `sub` is absent), email address, display name, hosted domain (`hd`), role | Google Cloud IAP JWT (in transit); Firestore `users` profile, review, and session records | `reviews`/`sessions`: `REVIEW_RETENTION_DAYS` (default `90` days) via `expires_at` TTL. `users` profile: retained until erasure via `DELETE /api/v1/privacy/me` (no automatic TTL) |
| **Submitted Code & Diffs** | Source code, unified diffs, filename, optional PR context (redacted prior to LLM calls) | Firestore (`reviews` payloads; `sessions` stores session/revision metadata, not full repo code); processed in memory by FastAPI & static analyzers | `REVIEW_RETENTION_DAYS` (default `90` days) via native UTC `expires_at` Timestamp + Terraform `google_firestore_field` TTL policies |
| **Review Outputs & Feedback** | Scores, findings, triage summary, star rating, feedback comment, `author_user_id` | Firestore (`reviews`) | `REVIEW_RETENTION_DAYS` (default `90` days) via `expires_at` TTL |
| **Analytics Telemetry** | `review_id`, `user_id`, **keyed pseudonymized** `user_email` (`pseudo-<hmac-sha256[:24]>` using Secret Manager `ANALYTICS_PSEUDONYM_KEY`), language, filename, counts, score, latency, rule IDs | BigQuery (`review_events`), day-partitioned and clustered by `user_id, language` | `TELEMETRY_RETENTION_DAYS` (default `365` days) via BigQuery partition expiration |
| **Team Policy Rules** | Rule ID, title, guidance, tags, `created_by` (email masked as `team-policy` for non-reviewers in API responses) | BigQuery (`historical_rules`) | Retained until deactivated or overwritten with `'deleted-user'` upon `DELETE /api/v1/privacy/me` |
| **Operational Logs** | Request ID, HTTP status, method, path, `AUDIT` events (redacted via `SafeJsonFormatter` / `SafeTextFormatter`) | Cloud Logging / stdout | Organization Cloud Logging retention policy (backups/PITR follow Firestore 7-day PITR window when enabled) |
| **Optional GitHub PR Comments** | Escaped review summaries and findings posted by `scripts/pr_review_bot.py` | GitHub Pull Request comments | Governed by repository retention policy (outside automatic `DELETE /api/v1/privacy/me` scope) |

> Note: Keyed HMAC-SHA256 pseudonymization (`ANALYTICS_PSEUDONYM_KEY`) protects against offline dictionary reversal, but **pseudonymized data remains personal data under GDPR Art. 4(5)** — it is not irreversible anonymization (Recital 26) as long as the pepper key exists. In addition, pre-LLM redaction cannot guarantee 100% detection of every novel secret format — rotate any credential submitted accidentally.

## 2. Lawful Basis & Purpose Limitation (GDPR Art. 5 & Art. 6)

Deploying organizations typically rely on **legitimate interest** (GDPR Art. 6(1)(f)) — maintaining software security, reliability, and code quality — or **employment contract necessity** (Art. 6(1)(b)), subject to local labor law and Works Council assessment. Data collected for code review must **not** be repurposed for covert surveillance or automated HR decisions.

## 3. Sub-Processors & International Transfers

When self-hosted on Google Cloud Platform, data is processed by:

- **Google Cloud Platform** (Cloud Run, Vertex AI, BigQuery, Firestore, Cloud Logging, Identity-Aware Proxy) — regional residency controlled by `GCP_LOCATION` / `region`.
- **GitHub** (only if the deploying organization enables `.github/workflows/pr_reviewer.yml` to post PR comments to `api.github.com`).

Cross-border transfers outside the EEA/UK/Switzerland must rely on applicable transfer mechanisms (for example, EU Standard Contractual Clauses or adequacy decisions such as the EU–U.S. Data Privacy Framework as covered by the controller's Google Cloud Data Processing Addendum).

## 4. AI Processing Distinction: Vertex AI vs. Google AI Studio

- **Production Recommended — Google Cloud Vertex AI (IAM / ADC):** When deployed with Vertex AI IAM authentication (`GEMINI_API_KEY` unset), requests stay within your configured GCP project region and are governed by your Google Cloud Terms / Cloud Data Processing Addendum (CDPA), including enterprise data-use commitments.
- **Development / Optional — Google AI Studio (`GEMINI_API_KEY`):** Production startup fails closed when `GEMINI_API_KEY` is set unless `ALLOW_API_KEY_IN_PROD=true` is explicitly configured. Free-tier or consumer API keys may be subject to different data-logging and training terms than Vertex AI enterprise agreements.

## 5. Data Subject Rights (GDPR Art. 15, 16, 17, 18, 20, 21)

Authenticated users can exercise self-service rights via API or the **History & Privacy** tab of the web workbench:

- **Access & Portability (`GET /api/v1/privacy/export` — Art. 15/20):** Exports the caller's stored Firestore reviews (projected to omit legacy `secured_prompt`), sessions, growth profile, cross-user `authored_feedback` entries (where `feedback.author_user_id == user_id`), and paginated BigQuery `telemetry_events` (500-row pages up to 5,000 rows) as structured JSON. Collaborator session revisions are attributed strictly to `session.email` to avoid exposing third-party reviewer PII (Art. 15(4)).
- **Erasure (`DELETE /api/v1/privacy/me` — Art. 17):**
  - Deletes the caller's reviews, sessions, and growth profile from Firestore (using batched writes in production) and clears cross-user `authored_feedback` fields (`feedback_cleared`).
  - Evicts only the caller's tenant-scoped entries from the serving replica's in-process review cache (`invalidate_user(user_id)` — other Cloud Run replicas expire entries on TTL).
  - Executes parameterized BigQuery DML to delete rows in `review_events` matching `user_id` and overwrite `historical_rules.created_by` with `'deleted-user'` where `LOWER(TRIM(created_by)) IN (@email, @pseudo)`.
  - **Streaming-Buffer & Error Statuses:** Returns HTTP `202 Accepted` (`status: "pending_erasure"`) if rows remain inside BigQuery's streaming buffer (~90 minutes after ingestion) so callers know erasure must be retried after flush, and HTTP `503 Service Unavailable` if BigQuery returns an erasure error. All telemetry partitions also expire automatically at `TELEMETRY_RETENTION_DAYS` (default `365` days).
  - **Backups & External Copies:** Firestore PITR snapshots (7-day default when enabled), Cloud Logging archives, and externally posted GitHub PR comments follow their respective retention schedules.
- **Rectification, Restriction & Objection (Art. 16, 18, 21):** Users may submit feedback corrections on individual reviews, request reviewer-mediated rule updates, or contact the deploying organization's Data Protection Officer (DPO) to request temporary processing restriction or object to automated analytics profiling.

## 6. Personal Data Breach Notification (GDPR Art. 33)

In accordance with GDPR Art. 33, the deploying organization (as data controller) should establish incident-response playbooks to assess suspected breaches (using `AUDIT` logs in Cloud Logging) and notify the relevant supervisory authority within **72 hours** of becoming aware of a breach posing a risk to individuals' rights and freedoms.

## 7. Employee Monitoring & EU Works Council Notice

Code Sarathi provides **advisory engineering feedback** — it is not designed for individual performance surveillance or automated HR decisions. Before enabling developer-identifiable dashboards (such as `vw_developer_scorecard` in Looker Studio, which groups on pseudonymous `user_id` without raw `user_email`), organizations operating in the EU/EEA or regulated jurisdictions should:

1. Consult applicable Works Councils or employee-representative bodies.
2. Complete a Data Protection Impact Assessment (DPIA) where required under GDPR Art. 35.
3. Prefer team-aggregated views (`vw_code_quality_trends`, `vw_recurring_anti_patterns`) by default over individual leaderboards.

## 8. Security Controls Summary

- Fail-closed production authentication via Google Cloud IAP (pure PyCA `cryptography` ES256/RS256 JWT verification, optional Workspace `hd` domain allowlist, server-side RBAC).
- Strict CSP (`script-src 'self'`, zero external CDNs, zero inline scripts/handlers) and security response headers (`HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, applied across error responses as well).
- Pre-LLM best-effort DLP (21 named secret patterns, URI/header/assignment scanners, dual Shannon entropy checks, PII detectors) plus prompt-boundary wrapping (`PromptGuard`) that blocks LLM invocation when `risk_score >= 0.9` and strips Trojan Source bidi/zero-width/Unicode-tag characters.
- Active log redaction via `SafeJsonFormatter` / `SafeTextFormatter` and audit logging for cross-user reads, feedback overrides, session revisions, rule uploads, and privacy operations.

## 9. Contact & Controller Configuration

Deploying organizations must replace this section with their Data Protection Officer (DPO) or Privacy Team contact address and supervisory authority details before production rollout.
