# Privacy Notice & Data Handling Policy

*Last updated: 2026-12-25. This document describes the technical data flows implemented in Code Sarathi. Deploying organizations remain the data controller and must adapt this notice to applicable jurisdictions and contractual commitments.*

## 1. Data Inventory

| Data Category | Examples | Storage Location | Default Retention |
| :--- | :--- | :--- | :--- |
| **User Identity** | `user_id`, email address, display name, domain (`hd`), role | Google Cloud IAP JWT (in transit); Firestore review/session/profile records | Until erasure or `REVIEW_RETENTION_DAYS` (default `90` days) |
| **Submitted Code & Diffs** | Source code, unified diffs, filename, optional PR context (redacted prior to LLM calls) | Firestore (`reviews`, `sessions`); processed in memory by FastAPI & static analyzers | `REVIEW_RETENTION_DAYS` (default `90` days); configure Firestore TTL policies in GCP |
| **Review Outputs & Feedback** | Scores, findings, triage summary, star rating, feedback comments | Firestore | `REVIEW_RETENTION_DAYS` (default `90` days) |
| **Telemetry & Team Rules** | Aggregate review metrics, rule IDs, finding counts, developer ID/email | BigQuery (`review_events`, `historical_rules`) partitioned by day | `TELEMETRY_RETENTION_DAYS` (default `365` days) via Terraform partition expiration |
| **Operational Logs** | Request ID, HTTP status, method, path, audit events (redacted via `SafeJsonFormatter`) | Cloud Logging / stdout | Organization Cloud Logging retention policy |

> Note: Code Sarathi does **not** store raw unredacted credentials intentionally and runs best-effort pre-LLM regex and entropy redaction before sending payloads to AI providers. Redaction cannot guarantee 100% detection of every novel secret format — rotate any credential submitted accidentally.

## 2. AI Processing Distinction: Vertex AI vs. Google AI Studio

- **Production Recommended — Google Cloud Vertex AI (IAM / ADC):** When deployed with Vertex AI IAM authentication (`GEMINI_API_KEY` unset), requests stay within your configured GCP project region and are governed by your Google Cloud Terms / Cloud Data Processing Addendum (CDPA), including enterprise data-use commitments.
- **Development / Optional — Google AI Studio (`GEMINI_API_KEY`):** Production startup fails closed when `GEMINI_API_KEY` is set unless `ALLOW_API_KEY_IN_PROD=true` is explicitly configured. Free-tier or consumer API keys may be subject to different data-logging and training terms than Vertex AI enterprise agreements.

## 3. Data Subject Rights (GDPR Art. 15, 17, 20)

Authenticated users can exercise self-service data rights via API or the **History & Privacy** tab of the web workbench:

- **Access & Portability (`GET /api/v1/privacy/export`):** Exports the caller's stored reviews, sessions, and growth profile as structured JSON.
- **Erasure (`DELETE /api/v1/privacy/me`):** Deletes the caller's stored reviews, sessions, and growth profile from Firestore (or the bounded local emulator). Audit logs record only the event type, `user_id`, and deletion counts.
- **BigQuery Telemetry Limitation:** `DELETE /api/v1/privacy/me` does not execute synchronous BigQuery DML against `review_events` (to respect BigQuery streaming-buffer constraints). Telemetry rows expire automatically after `TELEMETRY_RETENTION_DAYS` (default `365` days). For immediate erasure of a user's historical BigQuery rows, a GCP project administrator must run a parameterized BigQuery `DELETE` after the streaming buffer flushes.

## 4. Employee Monitoring & EU Works Council Notice

Code Sarathi provides **advisory engineering feedback** — it is not designed for individual performance surveillance or automated HR decisions. Before enabling developer-identifiable dashboards (such as `vw_developer_scorecard` in Looker Studio), organizations operating in the EU/EEA or regulated jurisdictions should:

1. Consult applicable Works Councils or employee-representative bodies.
2. Complete a Data Protection Impact Assessment (DPIA) where required under GDPR Art. 35.
3. Prefer team-aggregated views (`vw_code_quality_trends`, `vw_recurring_anti_patterns`) by default over individual leaderboards.

## 5. Security Controls Summary

- Fail-closed production authentication via Google Cloud IAP (pure PyCA `cryptography` ES256/RS256 JWT verification, optional Workspace `hd` domain allowlist, server-side RBAC).
- Strict CSP (`script-src 'self'`, zero external CDNs, zero inline scripts/handlers) and security response headers (`HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`).
- Pre-LLM best-effort DLP (21 named secret patterns, URI/header/assignment scanners, dual Shannon entropy checks, PII detectors) plus prompt-boundary wrapping (`PromptGuard`) and Trojan Source bidi sanitization.
- Active log redaction via `SafeJsonFormatter` and audit logging for cross-user reads, rule uploads, and privacy operations.

## 6. Contact & Controller Configuration

Deploying organizations should replace this section with their Data Protection Officer (DPO) or Privacy Team contact address before production rollout.
