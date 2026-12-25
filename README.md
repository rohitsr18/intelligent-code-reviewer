# Code Sarathi — Automated Code Review Platform

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com)
[![Google Cloud](https://img.shields.io/badge/GCP-Cloud%20Run%20%7C%20Vertex%20AI%20%7C%20BigQuery-4285F4.svg)](https://cloud.google.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An automated code review workbench built for **Google Cloud Platform**. Code Sarathi combines best-effort pre-LLM secret/PII redaction, deterministic static security and architecture analyzers, Google Gemini models on Vertex AI (or optional dev-only AI Studio API keys), team coding standards in BigQuery, and AST/delimiter fix checks.

> **Advisory notice:** Automated reviews, scores, and offline dependency baselines augment human peer review — they do not replace manual approval, security testing, or legal review. See [docs/TERMS.md](docs/TERMS.md).

---

## Architecture & Google Cloud Stack

```
[ Developer / CI/CD ]
         │ (HTTPS via Load Balancer)
         ▼
[ Google Cloud Identity-Aware Proxy (IAP) ]
         │ (ES256/RS256 JWT assertion verified via PyCA cryptography)
         ▼
[ Cloud Run (FastAPI Microservice, non-root UID 10001) ]
   ├── Pre-LLM Guardrails        (Best-effort DLP, PromptGuard, SAST, Diff Pruner)
   ├── Concurrency & Caching     (Multi-file batching, bounded LRU cache)
   ├── Review Engine             (Gemini on Vertex AI IAM / ADC with structured JSON)
   ├── Verification Layer        (Python/JSON AST parse, delimiter checks, Arch linter)
   ├── BigQuery Integration      (Team rules, partitioned review telemetry)
   └── Firestore Storage         (Reviews, sessions, growth profiles, feedback, GDPR ops)
         │
         ▼
[ Looker Studio ] (Team Quality Trends & Anti-Pattern Dashboards)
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
| **Firestore** | Stores reviews, sessions, developer growth profiles, feedback, and backs GDPR export/erasure endpoints. |
| **Looker Studio** | Visualizes team quality trends and recurring anti-patterns via SQL views. |

---

## Key Capabilities

### 1. Security & Pre-LLM Guardrails
- **Best-Effort Pre-LLM DLP:** Scans source code, diffs, filenames, and PR context using **21 named secret patterns**, auth/URI/assignment rules, dual general + hex Shannon entropy checks, and structured PII detectors (email, SSN, Luhn-checked cards, phone, IPv4/IPv6) while preserving original line numbers.
- **Prompt Boundary Defense (`PromptGuard`):** Wraps untrusted code, PR metadata, and team rules in isolated boundary tags, neutralizes tag breakout attempts, and strips/flags Trojan Source bidirectional and zero-width characters.
- **Fail-Closed Auth & Headers:** Pure PyCA `cryptography` RFC 7515 ES256/RS256 JWT verification, server-side RBAC (ignoring untrusted JWT `role` claims), bounded rate limiting, strict CORS, and zero-CDN CSP (`script-src 'self'`).
- **Static SAST Checks:** Rule- and AST-based checks for command execution, unsafe deserialization, dynamic code execution, weak crypto, and credential patterns.
- **Offline Dependency & License Audit:** Parses `requirements.txt`, `package.json`, `pyproject.toml`, `go.mod`, `pom.xml`, and `Cargo.toml` against an **offline curated baseline** (not a live CVE feed or legal opinion).

### 2. Review Engine & Calibrated Scoring
- **Multi-Pillar Review:** Evaluates bugs, security, performance, architecture, and maintainability with severity-calibrated score caps (`<= 45` for Critical, `<= 70` for High) and `REQUEST_CHANGES` verdict enforcement.
- **Truncation & Fallback Transparency:** Repairs truncated JSON streams where possible and explicitly flags recovered (`is_truncated`) or deterministic fallback (`is_fallback`) responses — never caching them as authoritative.
- **Multi-File Diff Batching & Pruning:** Excludes generated assets and lockfiles from LLM prompts while still scanning pruned lockfiles for suspicious supply-chain URLs (`http://`, `git+http://`, `git+ssh://`).

### 3. Fix Checks & Static Analyzers
- **Honest Fix Verification:** Runs `ast.parse` for Python and `json.loads` for JSON. Other languages use comment- and string-aware delimiter checks and are labeled as delimiter-checked rather than compiler-verified.
- **Architecture & Layering Linter:** Detects circular imports and layering violations across Python modules.
- **Schema / Contract Drift Detector:** Flags breaking changes in OpenAPI definitions, typed schemas, and database migrations.
- **Artifact & Intent Sweeper:** Flags stray debug artifacts, conflict markers, and scope mismatches against PR context.
- **Test Coverage Auditor:** Checks modified functions for test presence, empty assertions, and brittle patterns.

### 4. Privacy & GDPR Self-Service
- `GET /api/v1/privacy/export` exports the authenticated user's Firestore reviews, sessions, and growth profile.
- `DELETE /api/v1/privacy/me` deletes the authenticated user's Firestore records (BigQuery telemetry expires per `TELEMETRY_RETENTION_DAYS`, default `365` days; see [docs/PRIVACY.md](docs/PRIVACY.md)).

### 5. Self-Hosted Web Workbench UI
- Strict-CSP HTML5/CSS/JS workbench with zero external CDNs, zero inline scripts/handlers, and DOM-only rendering (no `innerHTML`).
- Four tabs: **Review Studio**, **History & Privacy**, **Growth Profile**, and **Team Rules** (with CSV import validation).
- Supports drag-and-drop file upload (500 KB/binary guard), `AbortController` timeout/cancel, WCAG-focused keyboard/ARIA support, and honest Online/Offline status reporting.

---

## Supported Languages

Python, JavaScript, TypeScript, Go, Rust, Java, C++, C, C#, Kotlin, Swift, PHP, Ruby, Bash/Shell, SQL, Dockerfile, YAML, JSON, HTML, and CSS.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/review/submit` | Primary review submission (DLP, PromptGuard, static analyzers, and AI review). |
| `GET` | `/api/v1/review/{review_id}` | Retrieve a single review record (owner or reviewer/admin). |
| `GET` | `/api/v1/reviews` | Paginated review summaries (omits raw source code). |
| `POST` | `/api/v1/reviews/{review_id}/feedback` | Submit idempotent star rating and feedback comment. |
| `POST` | `/api/v1/review/detect-language` | Detect programming language with confidence score. |
| `POST` | `/api/v1/review/audit-dependencies` | Offline curated dependency/license manifest audit. |
| `POST` | `/api/v1/review/scan-sast` | Static rule/AST security scanner. |
| `POST` | `/api/v1/review/audit-tests` | Test coverage and assertion density check. |
| `POST` | `/api/v1/review/sweep-artifacts` | Debug artifact, conflict marker, and PR intent check. |
| `POST` | `/api/v1/review/detect-contract-drift` | Breaking change / schema drift detector. |
| `POST` | `/api/v1/review/lint-architecture` | Layering and circular-import linter. |
| `POST` | `/api/v1/sessions` | Create a multi-turn review session. |
| `GET` | `/api/v1/sessions/me` | List the authenticated user's review sessions. |
| `GET` | `/api/v1/sessions/{session_id}` | Fetch a review session by ID. |
| `POST` | `/api/v1/sessions/{session_id}/revise` | Submit a revised snippet within a session. |
| `GET` | `/api/v1/growth/me` | Fetch the authenticated user's growth profile. |
| `GET` | `/api/v1/growth/user/{user_id}` | Fetch a specific user's growth profile (reviewer/admin). |
| `GET` | `/api/v1/rules` | List active team coding rules. |
| `GET` | `/api/v1/rules/analytics` | Team rule enforcement analytics (reviewer/admin scope). |
| `POST` | `/api/v1/rules/upload-csv` | Upload validated team rules CSV (admin/reviewer). |
| `GET` | `/api/v1/privacy/export` | Export caller's stored data as JSON (GDPR Art. 15/20). |
| `DELETE` | `/api/v1/privacy/me` | Delete caller's Firestore reviews, sessions, and profile (GDPR Art. 17). |
| `GET` | `/health` | Service health alias (minimal disclosure). |
| `GET` | `/health/live` | Liveness probe. |
| `GET` | `/health/ready` | Readiness probe (version and status). |

---

## Local Development

### Prerequisites
- **Python 3.11+** (matches `Dockerfile` and CI).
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

---

## Production Deployment

Production deployments must use **Vertex AI IAM/ADC**, **Google Cloud IAP behind an HTTPS Load Balancer**, `--no-allow-unauthenticated`, and `--ingress=internal-and-cloud-load-balancing`. See [docs/DEPLOYMENT_RUNBOOK.md](docs/DEPLOYMENT_RUNBOOK.md) and [docs/LOOKER_STUDIO_SETUP.md](docs/LOOKER_STUDIO_SETUP.md).

---

## Documentation, Security & Legal

- [Privacy Notice & Data Handling](docs/PRIVACY.md)
- [Terms of Use & Advisory Disclaimer](docs/TERMS.md)
- [Security Policy](SECURITY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Deployment Runbook](docs/DEPLOYMENT_RUNBOOK.md)
- [Looker Studio Setup Guide](docs/LOOKER_STUDIO_SETUP.md)

## License

Licensed under the MIT License — see [LICENSE](LICENSE).
