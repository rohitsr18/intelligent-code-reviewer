<p align="left">
  <img src="docs/architecture/codeclap-logo.svg" alt="CodeClap logo" width="240" />
</p>

# CodeClap — Automated Code Review Platform

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com)
[![Google Cloud](https://img.shields.io/badge/GCP-Cloud%20Run%20%7C%20Vertex%20AI%20%7C%20BigQuery-4285F4.svg)](https://cloud.google.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An automated code review workbench built for **Google Cloud Platform**. CodeClap combines best-effort pre-LLM secret/PII redaction, deterministic static security and architecture analyzers, Google Gemini models on Vertex AI (or optional dev-only AI Studio API keys), team coding standards in BigQuery, and AST/delimiter fix checks.

> **Advisory notice:** Automated reviews, scores, and offline dependency baselines augment human peer review — they do not replace manual approval, security testing, or legal review. See [docs/TERMS.md](docs/TERMS.md).

---

## Architecture & Google Cloud Stack

```
[ Developer / CI/CD ]
         │ (HTTPS via Load Balancer + Cloud Armor)
         ▼
[ Google Cloud Identity-Aware Proxy (IAP) ]
         │ (ES256/RS256 JWT assertion verified via PyCA cryptography)
         ▼
[ Cloud Run (FastAPI Microservice, non-root UID 10001, read-only /app) ]
   ├── Pre-LLM Guardrails        (Best-effort DLP, PromptGuard, SAST, Diff Pruner)
   ├── Concurrency & Caching     (Multi-file batching, bounded RLock LRU cache)
   ├── Review Engine             (Gemini on Vertex AI IAM / ADC with structured JSON)
   ├── Verification Layer        (Python/JSON AST parse, delimiter checks, Tarjan SCC linter)
   ├── BigQuery Integration      (Team rules, day-partitioned pseudonymized telemetry)
   └── Firestore Storage         (Transactional reviews, sessions, growth profiles, TTL, GDPR ops)
         │
         ▼
[ Looker Studio ] (Team Quality Trends & Active Anti-Pattern Dashboards)
```

### System Diagrams

- **Cloud Architecture Diagram:** [docs/architecture/architecture_diagram.jpg](docs/architecture/architecture_diagram.jpg) (vector: [docs/architecture/architecture_diagram.svg](docs/architecture/architecture_diagram.svg))
- **End-to-End Review Pipeline:** [docs/architecture/process_flow_diagram.jpg](docs/architecture/process_flow_diagram.jpg) (vector: [docs/architecture/process_flow_diagram.svg](docs/architecture/process_flow_diagram.svg))

| GCP Service | Role |
| :--- | :--- |
| **Cloud Run** | Hosts the containerized FastAPI service with scale-to-zero support (`min_instance_count=0`) and internal/LB ingress when IAP is enabled. |
| **Vertex AI (Gemini)** | Powers structured code review reasoning via IAM/ADC (recommended for production). |
| **Identity-Aware Proxy (IAP)** | Enforces access control via cryptographic JWT assertions, optional `hd` domain allowlist, and server-side RBAC. |
| **BigQuery** | Stores team coding standards (`historical_rules`) and day-partitioned review telemetry (`review_events`). |
| **Firestore** | Stores reviews, sessions, developer growth profiles, feedback, native `expires_at` TTL policies, and backs GDPR export/erasure endpoints. |
| **Looker Studio** | Visualizes team quality trends and recurring anti-patterns via SQL views sourced from `sql/views/*.sql`. |

---

## Key Capabilities

### 1. Security & Pre-LLM Guardrails
- **Best-Effort Pre-LLM DLP:** Scans source code, diffs, filenames, and PR context using **21 named secret patterns**, auth/URI/assignment rules, linear private-key parsing, dual general + hex Shannon entropy checks, and structured PII detectors (email, SSN, Luhn-checked cards, phone, IPv4/IPv6) while preserving original line numbers.
- **Prompt Boundary Defense (`PromptGuard`):** Wraps untrusted code, PR metadata, and team rules in isolated boundary tags, neutralizes tag breakout attempts, strips/flags Trojan Source bidirectional, zero-width, and Unicode tag characters, and **blocks LLM calls** on high-risk prompt injection (`risk_score >= 0.9`, returning static-only results + warning).
- **Fail-Closed Auth & Headers:** Pure PyCA `cryptography` RFC 7515 ES256/RS256 JWT verification, server-side RBAC (ignoring untrusted JWT `role` claims), global ASGI body-size middleware, bounded rate limiting, strict CORS, and zero-CDN CSP (`script-src 'self'`, applied on error responses too).
- **Static SAST Checks:** Rule- and AST-based checks for command execution, unsafe deserialization, dynamic code execution, weak crypto, path traversal, and credential patterns.
- **Offline Dependency & License Audit:** Parses `requirements.txt`, `package.json`, `pyproject.toml`, `go.mod`, `pom.xml`, and `Cargo.toml` against an **offline curated baseline** (not a live CVE feed or legal opinion).

### 2. Review Engine & Calibrated Scoring
- **Multi-Pillar Review:** Dedicated `LLMReviewOutput` schema with typed `CategoryScores` (compatible with both Vertex AI and direct Gemini API) evaluating bugs, security, performance, architecture, and maintainability with severity-calibrated score caps (`<= 45` for Critical, `<= 70` for High) and `REQUEST_CHANGES` verdict enforcement.
- **Truncation & Fallback Transparency:** Repairs truncated JSON streams where possible and explicitly flags recovered (`is_truncated`) or deterministic fallback (`is_fallback`) responses — never caching them as authoritative.
- **Multi-File Diff Batching & Pruning:** C-quoted git path parser handles spaces/octal escapes/renames/symlinks while excluding generated assets and lockfiles from LLM prompts and preserving supply-chain URL/integrity checks on lockfiles.

### 3. Fix Checks & Static Analyzers
- **Honest Fix Verification:** Runs `ast.parse` for Python and `json.loads` (`parse_constant` strict) for JSON. Other languages use comment- and string-aware delimiter checks labeled `delimiter-only` rather than compiler-verified.
- **Architecture & Layering Linter:** Detects circular imports via Tarjan's SCC (`O(V+E)`) and layering violations across Python modules.
- **Schema / Contract Drift Detector:** Flags breaking changes in route definitions, typed models, and database migrations.
- **Artifact & Intent Sweeper:** Flags stray debug artifacts, conflict markers, and scope mismatches against PR context.
- **Test Coverage Auditor:** Checks modified functions for test presence, empty/tautological assertions, and brittle patterns.

### 4. Privacy & GDPR Self-Service
- `GET /api/v1/privacy/export` exports the authenticated user's Firestore reviews, sessions, growth profile, and BigQuery `telemetry_events`.
- `DELETE /api/v1/privacy/me` deletes the authenticated user's Firestore records (batched writes), clears the in-process review cache, deletes matching BigQuery `review_events` rows, and anonymizes `historical_rules.created_by` (gracefully reporting deferred status during BigQuery's streaming-buffer window). See [docs/PRIVACY.md](docs/PRIVACY.md).

### 5. Self-Hosted Web Workbench UI
- Strict-CSP HTML5/CSS/JS workbench with zero external CDNs, zero inline scripts/handlers, DOM-only rendering (no `innerHTML`), and `https:`-only external links.
- Four tabs: **Review Studio**, **History & Privacy** (with filters, pagination, and past-review viewer), **Growth Profile** (including weaknesses and score history), and **Team Rules** (role-gated CSV import with validation error display).
- Designed with WCAG 2.1 AA contrast targets, skip link, roving `tabindex` keyboard navigation, focused `aria-live` announcements, print stylesheet, Markdown/JSON report download, and drag-and-drop file upload (500 KB/binary guard). *(No formal third-party accessibility audit has been completed yet.)*

### 6. Separated ReactJS Websites & 13-Microservice Architecture
- **Application & Product Website (`apps/website/` → `services/public_site/static/`, `GET /site`, `GET /pricing`)**: Standalone React 19 + Vite app (zero admin code in bundle, strict CSP, zero CDNs). Features animated review simulator, macOS/Windows workflow switcher, 34-country currency & indicative indirect tax quoting, and live checkout sync.
- **Admin Operations Console (`apps/admin/` → `services/admin_portal/static/`, `GET /admin`)**: Standalone React 19 + Vite app (strictly `Role.ADMIN`-gated). Tracks 24×7 performance telemetry, multi-currency billing, subscriptions, payments, alerts, and audit logs.
- **13 Fault-Isolated Microservices (`services/`)**: `gateway`, `security-dlp`, `static-analysis`, `analytics-rules`, `storage-privacy`, `review-orchestrator`, `integrations`, `autofix`, `tuning-adapters`, `billing-tax`, `monitoring-alerts`, `public-site`, and `admin-portal` (monolith `app/main.py` also remains supported for single-process runs).
- **Build / Dev**: `npm --prefix apps/website run build` and `npm --prefix apps/admin run build` (dev servers on `:5173` and `:5174` with API proxy).

---

## Supported Languages

Python, JavaScript, TypeScript, Go, Rust, Java, C++, C, C#, Kotlin, Swift, PHP, Ruby, Bash/Shell, SQL, Dockerfile, YAML, JSON, TOML, HTML, CSS, Markdown, INI, and plain text.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/review/models` | List supported flagship & fallback LLM models across Gemini, GPT, and Claude with live availability. |
| `POST` | `/api/v1/review/submit` | Primary review submission (DLP, PromptGuard, static analyzers, and AI review; supports optional `model`). |
| `GET` | `/api/v1/review/{review_id}` | Retrieve a single review record (owner or reviewer/admin). |
| `GET` | `/api/v1/reviews` | Paginated review summaries with filters (omits raw source code). |
| `POST` | `/api/v1/reviews/{review_id}/feedback` | Submit idempotent star rating and sanitized feedback comment. |
| `POST` | `/api/v1/review/detect-language` | Detect programming language with confidence score. |
| `POST` | `/api/v1/review/audit-dependencies` | Offline curated dependency/license manifest audit. |
| `POST` | `/api/v1/review/scan-sast` | Static rule/AST security scanner (sanitized input). |
| `POST` | `/api/v1/review/audit-tests` | Test coverage and assertion density check. |
| `POST` | `/api/v1/review/sweep-artifacts` | Debug artifact, conflict marker, and PR intent check. |
| `POST` | `/api/v1/review/detect-contract-drift` | Breaking change / schema drift detector. |
| `POST` | `/api/v1/review/lint-architecture` | Layering and circular-import linter. |
| `POST` | `/api/v1/sessions` | Create a multi-turn review session. |
| `GET` | `/api/v1/sessions/me` | Get the authenticated user's current IAP session info, role, and hosted domain. |
| `GET` | `/api/v1/sessions/{session_id}` | Fetch a review session by ID. |
| `POST` | `/api/v1/sessions/{session_id}/revise` | Submit a revised snippet within a session. |
| `GET` | `/api/v1/growth/me` | Fetch the authenticated user's growth profile. |
| `GET` | `/api/v1/growth/user/{user_id}` | Fetch a specific user's growth profile (reviewer/admin). |
| `POST` | `/api/v1/review/compress-packet` | Build a DLP-scrubbed, token-compressed Review Packet (zero LLM cost). |
| `POST` | `/api/v1/review/auto-resolve` | Compute auto-resolved findings across previous and current review snapshots. |
| `POST` | `/api/v1/review/detect-slop` | Detect AI slop: dead code, thin wrappers, duplication, hallucinated APIs, untested branches. |
| `POST` | `/api/v1/review/blast-radius` | Compute merge risk score (`LOW`/`MEDIUM`/`HIGH`) and reviewer routing recommendation. |
| `POST` | `/api/v1/review/scan-mcp` | Scan MCP servers and agentic tools for prompt-injection, scope, and auth/IAP bypasses. |
| `GET` | `/api/v1/review/plan-info` | Return flat-pricing, BYOK, and self-hosted VPC deployment metadata (zero secrets). |
| `GET` | `/api/v1/rules` | List active team coding rules (masks creator email for non-reviewers). |
| `GET` | `/api/v1/rules/memory` | List persistent Team Memory rules (postmortems and dismissed PR replies). |
| `POST` | `/api/v1/rules/postmortem` | Convert an incident postmortem note into a sanitized Team Memory rule (reviewer/admin). |
| `POST` | `/api/v1/rules/dismissed-reply` | Save a dismissed PR reply as a repo-level Team Memory suppression rule (reviewer/admin). |
| `GET` | `/api/v1/rules/analytics` | Retrieve review analytics events (engineers see own events; reviewers/admins can query across users). |
| `POST` | `/api/v1/rules/upload-csv` | Upload validated UTF-8 team rules CSV (admin/reviewer). |
| `GET` | `/api/v1/privacy/export` | Export caller's stored Firestore & BigQuery data as JSON (GDPR Art. 15/20). |
| `DELETE` | `/api/v1/privacy/me` | Erase caller's Firestore records, clear cache, delete BigQuery telemetry, and anonymize rule creator (GDPR Art. 17). |
| `GET` | `/api/v1/integrations/status` | Report configured GitHub App / GitLab integration status (no secrets exposed). |
| `POST` | `/api/v1/integrations/webhooks/github` | Signed GitHub App webhook posting inline PR comments (HMAC-SHA256 + replay guard). |
| `POST` | `/api/v1/integrations/webhooks/gitlab` | Verified GitLab webhook posting inline MR discussions (constant-time token + replay guard). |
| `POST` | `/api/v1/autofix/plan` | Build and verify a multi-step Auto-PR patch plan for a stored review. |
| `POST` | `/api/v1/autofix/create-pr` | Open an isolated Draft PR/MR for AST/JSON-verified fixes (reviewer/admin, opt-in). |
| `GET` | `/api/v1/adapters` | List Vertex AI Model Garden enterprise adapters (masks URI/creator for non-admins). |
| `POST` | `/api/v1/adapters/datasets/build` | Curate IP-attested, DLP-scrubbed, prompt-guarded tuning JSONL (admin only). |
| `POST` | `/api/v1/adapters/jobs` | Validate or submit a Vertex AI supervised tuning job (admin only, opt-in). |
| `POST` | `/api/v1/adapters/{adapter_id}/evaluate` | Record adapter evaluation metrics against promotion gate thresholds (admin only). |
| `POST` | `/api/v1/adapters/{adapter_id}/promote` | Promote an eval-passed enterprise adapter to active routing (admin only). |
| `POST` | `/api/v1/adapters/{adapter_id}/rollback` | Roll back an active adapter to previous approved version or base model (admin only). |
| `GET` | `/api/v1/admin/overview` | 24×7 admin operations overview combining performance SLA, multi-currency billing summary, active alerts, and audit log (admin only). |
| `GET` | `/api/v1/admin/auth/bootstrap-status` | Report whether at least one admin account has been configured (no PII). |
| `POST` | `/api/v1/admin/auth/login` | Admin sign-in via email or phone number + PBKDF2-SHA256 password (sets HttpOnly SameSite=Strict session cookie + CSRF token). |
| `POST` | `/api/v1/admin/auth/logout` | Revoke active admin session token and clear cookie. |
| `GET` | `/api/v1/admin/auth/me` | Return current signed-in admin profile, role, permissions, CSRF token, and 45-day password expiry status. |
| `POST` | `/api/v1/admin/auth/change-password` | Change temporary, expired (45-day policy), or current admin password (enforces strict 4-class complexity, blocks reuse of last 5, rotates session + CSRF). |
| `POST` | `/api/v1/admin/auth/forgot-password/request` | Request a 6-digit single-use OTP via email or phone (rate-limited, anti-enumeration safe). |
| `POST` | `/api/v1/admin/auth/forgot-password/reset` | Verify OTP, update PBKDF2-SHA256 password (blocks reuse, resets 45-day timer), and revoke all active sessions for that account. |
| `GET` | `/api/v1/admin/users` | List admin/staff accounts with access roles and permissions (`super_admin` only). |
| `POST` | `/api/v1/admin/users` | Create an admin/staff account with granular role (`super_admin`, `website_manager`, `perf_engineer`, `support_viewer`). |
| `PUT` | `/api/v1/admin/users/{user_id}` | Update user access role or active status with last-Super-Admin lockout protection (`super_admin` only). |
| `DELETE` | `/api/v1/admin/users/{user_id}` | Remove an admin/staff account and revoke its sessions (`super_admin` only). |
| `GET` | `/api/v1/admin/tax-profiles` | List supported ISO country-to-currency and indirect tax profiles (admin only). |
| `POST` | `/api/v1/admin/tax-quote` | Calculate indicative country tax, B2B reverse charge, and total using exact decimal arithmetic (admin only). |
| `GET` | `/api/v1/admin/performance` | Rolling latency percentiles (`p50`/`p95`/`p99`), error rate, availability, and slowest endpoints (admin only). |
| `GET` | `/api/v1/admin/subscriptions` | List customer subscriptions with optional status filter (admin only). |
| `POST` | `/api/v1/admin/subscriptions` | Create a PCI-safe subscription record (admin only, audited). |
| `PUT` | `/api/v1/admin/subscriptions/{subscription_id}/status` | Update subscription status (admin only, audited). |
| `GET` | `/api/v1/admin/payments` | List PCI-safe payment ledger records (admin only). |
| `POST` | `/api/v1/admin/payments` | Record an idempotent payment entry and evaluate billing alerts (admin only, audited). |
| `POST` | `/api/v1/admin/webhooks/stripe` | Fail-closed Stripe billing webhook verified by HMAC-SHA256 + timestamp replay guard. |
| `GET` | `/api/v1/admin/alerts` | Evaluate and list 24×7 performance, billing, and circuit-breaker alerts (admin only). |
| `POST` | `/api/v1/admin/alerts/{alert_id}/acknowledge` | Acknowledge an active alert (admin only, audited). |
| `POST` | `/api/v1/admin/alerts/{alert_id}/resolve` | Resolve an alert (admin only, audited). |
| `GET` | `/api/v1/admin/audit-logs` | View bounded admin operations audit trail (admin only). |
| `GET` | `/api/v1/public/quality-scores` | Return the latest nightly live F1 and Recall scores for Security, Logging, and Testing with exact calculation timestamps (no static/mock data). |
| `POST` | `/api/v1/admin/quality-scores/recalculate` | Trigger an immediate live F1 and Recall evaluation (performance/admin permission, audited). |
| `POST` | `/api/v1/reviews/{review_id}/finding-outcomes` | Record a human-labeled PR finding outcome (`accepted`, `dismissed`, or `missed`) for real-world F1/Recall tracking (owner/reviewer only). |
| `POST` | `/api/v1/admin/quality-scores/outcomes` | Record a verified PR finding outcome from CI/reviewers (performance/admin permission, pseudonymized & audited). |
| `GET` | `/api/v1/admin/quality-scores/outcomes` | View aggregate real-world customer PR TP/FP/FN, Precision, Recall, and F1 counts. |
| `GET` | `/api/v1/public/geo` | Return server-detected geographical country from trusted edge headers (fail-closed default when disabled). |
| `GET` | `/api/v1/public/catalog` | Return localized plans, macOS/Windows platform metadata, features, and country taxes for `/site` (with anti-bypass price floor). |
| `POST` | `/api/v1/public/quote` | Calculate authoritative server-side plan, geo price floor, annual discount, currency, and checkout-country tax quote for `/site`. |
| `POST` | `/api/v1/public/auth/register` | Create a customer account (email or phone, PBKDF2-SHA256) and start an isolated `cs_user_session` cookie. |
| `POST` | `/api/v1/public/auth/login` | Sign in to customer account via email or phone number with lockout protection. |
| `POST` | `/api/v1/public/auth/device-token` | Issue a short-lived Bearer token for downloaded macOS/Windows/CLI CodeClap launchers (rate-limited, lockout-protected). |
| `POST` | `/api/v1/public/auth/change-password` | Change (or initially set for OAuth-only accounts) the signed-in customer password, revoking other active sessions and rotating the current session/CSRF tokens. |
| `PUT` | `/api/v1/public/auth/phone` | Add or update the signed-in customer's unique E.164 phone number (rejects duplicates with `409`; rejects extra fields such as `email`). |
| `DELETE` | `/api/v1/public/auth/phone` | Remove the signed-in customer's phone number so it can be used on another account (blocked with `409` if phone is the sole sign-in identifier). |
| `PUT` | `/api/v1/public/auth/email` | Always returns `403` — account email addresses are immutable. |
| `GET` | `/api/v1/public/auth/providers` | List customer OAuth providers (`github`, `google`, `apple`) and server configuration status (no secrets). |
| `GET` | `/api/v1/public/auth/oauth/{provider}/start` | Initiate PKCE (`S256`) + `nonce` + single-use `state` OAuth flow bound to `mode=login` or `mode=signup` (fail-closed if unconfigured). |
| `GET` | `/api/v1/public/auth/oauth/{provider}/callback` | Complete GitHub / Google OAuth callback; `login` requires an existing account, `signup` creates one with verified email. |
| `POST` | `/api/v1/public/auth/oauth/apple/callback` | Complete Apple Sign In `form_post` callback with ES256 client secret exchange and RS256 JWKS verification. |
| `POST` | `/api/v1/public/auth/logout` | Revoke customer session token and clear cookie. |
| `GET` | `/api/v1/public/auth/me` | Return current customer profile, CSRF token, and subscription entitlements. |
| `GET` | `/api/v1/public/account/entitlement` | Return signed-in customer's own subscriptions and eligible OS download platforms. |
| `POST` | `/api/v1/public/subscribe` | Start a PCI-safe, idempotent 7-day free trial (tokenized global credit card brand, no free tier, checkout-country tax, anti-bypass geo price floor; requires signed-in customer + CSRF). |
| `POST` | `/api/v1/public/subscriptions/{subscription_id}/cancel` | Owner-scoped self-serve cancellation (cancel anytime before day 7 to avoid day-8 auto-charge, or stop period renewal). |
| `POST` | `/api/v1/admin/billing/process-due-trials` | Admin-only idempotent runner for day-8 auto-charges and 8h/24h/48h retries after day 7 (auto-cancels on day 9 after 3 failures). |
| `GET` | `/api/v1/public/subscriptions/{subscription_id}/members` | List users added under a Business subscription (strictly admin/owner-only). |
| `POST` | `/api/v1/public/subscriptions/{subscription_id}/members` | Add a user email under a Business subscription (capped at 10 total users including admin: max 9 added per subscription). |
| `DELETE` | `/api/v1/public/subscriptions/{subscription_id}/members/{member_id}` | Remove a user from a Business subscription immediately revoking their download entitlement. |
| `GET` | `/api/v1/public/downloads/{platform}` | Download SHA-256-checksummed `macos` or `windows` bootstrap launcher ZIP (active/trial owners and Business team members unlock both platforms). |
| `POST` | `/api/v1/review/scan-iac` | Scan Terraform, Kubernetes YAML, JSON IAM, and Dockerfiles for AWS/GCP/Azure/container misconfigurations. |
| `POST` | `/api/v1/review/coverage-check` | Parse Cobertura XML (XXE-safe), LCOV, or pytest-cov JSON and enforce total + changed-line diff coverage gates. |
| `POST` | `/api/v1/review/quality-gate` | Evaluate unified PR merge gates across score, severity counts, secrets, IaC, license policy, and coverage (`pass`/`warn`/`block`). |
| `POST` | `/api/v1/review/complexity-smells` | Compute Python AST cyclomatic/nesting/param/length complexity and run extensible builtin + custom smell rule packs. |
| `POST` | `/api/v1/review/generate-docstrings` | Synthesize AST-verified Google-style Python docstrings or JSDoc stubs for undocumented symbols. |
| `POST` | `/api/v1/review/sbom` | Export CycloneDX 1.5 or SPDX 2.3 JSON SBOM with `purl` identifiers and SHA-256 digest from dependency manifests. |
| `POST` | `/api/v1/review/pr-chat` | Evidence-grounded, DLP-sanitized, PromptGuard-protected Q&A on PR diffs and recorded findings. |
| `POST` | `/api/v1/review/jira-scope` | Verify changed files and diff hunks against Jira ticket acceptance criteria and allowed paths (flags scope creep). |
| `POST` | `/api/v1/review/scan-repo` | Multi-file full-repository analyzer (path-traversal safe) running DLP, SAST, IaC, complexity, smells, and slop scoring. |
| `POST` | `/api/v1/autofix/batch-plan` | Generate AST-verified batch auto-fix diffs across up to 500 deterministic findings (human review required). |
| `POST` | `/api/v1/integrations/suggestion` | Format provider-native one-click committable suggestion blocks for GitHub, GitLab, Bitbucket, and Azure DevOps. |
| `POST` | `/api/v1/integrations/webhooks/bitbucket` | Fail-closed Bitbucket Cloud PR webhook verified by HMAC-SHA256 `X-Hub-Signature`. |
| `POST` | `/api/v1/integrations/webhooks/azure-devops` | Fail-closed Azure DevOps Service Hook verified by constant-time shared token. |
| `GET` | `/api/v1/rules/prompts` | List customizable team/repo review prompt profiles filtered by org. |
| `POST` | `/api/v1/rules/prompts` | Create a PromptGuard-validated team/repo review prompt profile. |
| `POST` | `/api/v1/dashboards/events` | Record review quality, coverage, and PR cycle-time SLA telemetry events. |
| `GET` | `/api/v1/dashboards/quality` | Org/repo/team Code Quality Dashboard (average score, coverage, smells, complex functions). |
| `GET` | `/api/v1/dashboards/security` | Security Dashboard with severity breakdown, categories, open/resolved counts, and MTTR. |
| `POST` | `/api/v1/dashboards/remediation` | Create a tracked remediation finding (`open` → `triaged` → `in_progress` → `resolved` / `accepted_risk`). |
| `PUT` | `/api/v1/dashboards/remediation/{finding_id}` | Update remediation finding status (owner-scoped or `Role.ADMIN`). |
| `GET` | `/api/v1/dashboards/productivity` | Developer productivity report with PR cycle time avg/p50/p95 and SLA attainment %. |
| `GET` | `/api/v1/reports/audit/export` | Export one-click formula-safe CSV or pure-Python PDF 1.4 security/quality/compliance audit reports (`X-Content-SHA256`). |
| `GET` | `/health` | Service health alias (minimal disclosure). |
| `GET` | `/health/live` | Liveness probe. |
| `GET` | `/health/ready` | Readiness probe (version and status). |

---

## Automated PR Bot & Local Git Hooks

- **Local `pre-push` hook:** Install the outgoing-commit scanner with:
  ```bash
  bash scripts/install_git_hooks.sh
  ```
- **Manual CLI scan:**
  ```bash
  PYTHONPATH=. python3 -m scripts.pr_review_bot --mode=local
  ```
- **GitHub Actions PR Review:** `.github/workflows/pr_reviewer.yml` runs `python -m scripts.pr_review_bot --mode=pr`, enforces HTTPS when sending bearer tokens, restricts GitHub PR comment posting strictly to `api.github.com`, and scans only **added lines** in local mode so secret-removal PRs pass.

---

## Local Development

### Prerequisites
- **Python 3.11+** (matches `Dockerfile` and CI; code remains Python 3.9+ syntax compatible).
- Optional: Google Cloud CLI (`gcloud`) with Application Default Credentials for Vertex AI, or `GEMINI_API_KEY` for local development only.

### Setup

```bash
git clone https://github.com/rohitsr18/intelligent-code-reviewer.git
cd intelligent-code-reviewer

python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt

cp .env.example .env
# Edit .env for local development (ENVIRONMENT=development, ENABLE_MOCK_AUTH=true)

pytest -q
uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080) to use the web workbench. Interactive OpenAPI docs (`/docs`) are served only in local environments.

GitHub Actions CI (`.github/workflows/ci.yml`) is configured to run `ruff`, `black --check`, `mypy`, blocking `pip-audit`, `node --check`, `bash -n`, bot CLI smoke check, `pytest --cov-fail-under=90`, and non-root Docker build validation. *(Run these tools locally or in GitHub Actions to verify each PR.)*

---

## Production Deployment

Production deployments must use **Vertex AI IAM/ADC**, **Google Cloud IAP behind an HTTPS Load Balancer**, `--no-allow-unauthenticated`, `--ingress=internal-and-cloud-load-balancing`, and an explicit service account. See [docs/DEPLOYMENT_RUNBOOK.md](docs/DEPLOYMENT_RUNBOOK.md) and [docs/LOOKER_STUDIO_SETUP.md](docs/LOOKER_STUDIO_SETUP.md).

## Microservices Architecture Mode

In addition to the default single-service entrypoint (`app.main:app`), CodeClap can run as **9 fault-isolated microservices** (`gateway`, `security-dlp`, `static-analysis`, `review-orchestrator`, `storage-privacy`, `analytics-rules`, `integrations`, `autofix`, `tuning-adapters`) with least-privilege IAM, OIDC/shared-token internal auth, circuit breakers, bulkheads, and hard deadlines so one degraded service does not hamper peers. Run locally with `docker compose up --build`, or deploy to Cloud Run via `terraform -var="deploy_microservices=true"` and `.github/workflows/cd-microservices.yml`. See [docs/MICROSERVICES_ARCHITECTURE.md](docs/MICROSERVICES_ARCHITECTURE.md).

---

## Documentation, Security & Legal

- [Microservices Architecture Guide](docs/MICROSERVICES_ARCHITECTURE.md)
- [Self-Hosted VPC, BYOK & Flat Pricing](docs/SELF_HOSTED_AND_PRICING.md)
- [Privacy Notice & Data Handling](docs/PRIVACY.md)
- [Terms of Use & Advisory Disclaimer](docs/TERMS.md)
- [Security Policy](SECURITY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Deployment Runbook](docs/DEPLOYMENT_RUNBOOK.md)
- [Looker Studio Setup Guide](docs/LOOKER_STUDIO_SETUP.md)
- [Enterprise Features Guide](docs/ENTERPRISE_FEATURES.md)
- [VS Code & Cloud Shell Extension](extensions/vscode-codeclap/README.md)
- [JetBrains Plugin Scaffold](extensions/jetbrains-codeclap/README.md)
- [Visual Studio Extension Scaffold](extensions/visualstudio-codeclap/README.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Changelog](CHANGELOG.md)

## License

Licensed under the MIT License — see [LICENSE](LICENSE).
