# Microservices Architecture Guide

Code Sarathi supports both:
- **Modular monolith mode** (`app.main:app`) for lightweight local development and existing single-service deployments.
- **Fault-isolated 13-service microservices mode** (`services/*/main.py`) so a crash, hang, traffic spike, quota exhaustion, or credential compromise in one service cannot hamper any other service.
- **Separated ReactJS Frontend Folders**:
  - `apps/website/` — standalone Application & Product Website (`GET /site`, `GET /pricing`, builds to `services/public_site/static/`, zero admin code in bundle).
  - `apps/admin/` — standalone Admin Operations Console (`GET /admin`, builds to `services/admin_portal/static/`, strictly `Role.ADMIN`).

## Topology

```mermaid
flowchart TB
    User["Developer / Browser / VS Code / PR Bot"] --> LB["HTTPS Load Balancer + Cloud Armor + IAP"]
    LB --> GW["gateway"]

    GW --> REV["review-orchestrator"]
    GW --> STO["storage-privacy"]
    GW --> ANA["analytics-rules"]
    GW --> INT["integrations"]
    GW --> AFX["autofix"]
    GW --> TUN["tuning-adapters"]
    GW --> STA["static-analysis"]
    GW --> WEB["public-site (apps/website)"]
    GW --> ADM["admin-portal (apps/admin)"]
    GW --> BIL["billing-tax (Stripe HMAC)"]

    WEB --> BIL
    WEB -.best-effort.-> MON["monitoring-alerts"]
    ADM --> BIL
    ADM --> MON
    MON --> BIL

    REV --> DLP["security-dlp (fail-closed)"]
    REV --> STA
    REV --> STO
    REV --> ANA
    STO --> ANA
    AFX --> STO
```

## Service Inventory & Least-Privilege IAM

| Service | Entrypoint | Ingress | Owned IAM / Secrets | Timeout / Concurrency |
| :--- | :--- | :--- | :--- | :--- |
| `gateway` | `services.gateway.main:app` | LB + IAP | `roles/run.invoker` on internal services only (zero DB/BQ/LLM/SCM secrets) | 65s / 80 |
| `security-dlp` | `services.security_dlp.main:app` | Internal only | None (stateless CPU) | 10s / 16 |
| `static-analysis` | `services.static_analysis.main:app` | Internal only | None (stateless CPU/AST) | 15s / 8 |
| `review-orchestrator` | `services.review_orchestrator.main:app` | Internal only | `roles/aiplatform.user`, optional LLM keys, invoker to DLP/static/storage/analytics | 60s / 20 |
| `storage-privacy` | `services.storage_privacy.main:app` | Internal only | `roles/datastore.user` (sole Firestore owner), invoker to analytics | 20s / 40 |
| `analytics-rules` | `services.analytics_rules.main:app` | Internal only | Dataset-scoped `roles/bigquery.dataEditor` + `bigquery.jobUser`, `ANALYTICS_PSEUDONYM_KEY` | 25s / 40 |
| `integrations` | `services.integrations.main:app` | LB (HMAC webhooks) | Webhook secrets / SCM app tokens | 20s / 40 |
| `autofix` | `services.autofix.main:app` | Internal only | Invoker to `storage-privacy`, opt-in SCM write (`AUTO_PR_ENABLED=false`) | 45s / 10 |
| `tuning-adapters` | `services.tuning_adapters.main:app` | Internal only | `roles/aiplatform.user` (admin-only tuning APIs) | 45s / 10 |
| `billing-tax` | `services.billing_tax.main:app` | LB (Stripe HMAC) + Internal | Billing/tax ledger, FX catalog, `STRIPE_WEBHOOK_SECRET` | 15s / 40 |
| `monitoring-alerts` | `services.monitoring_alerts.main:app` | Internal only | Ring-buffer SLA metrics, `ADMIN_ALERT_WEBHOOK_URL` (SSRF-guarded) | 15s / 40 |
| `public-site` | `services.public_site.main:app` | LB (public website) | Serves `apps/website` bundle only; zero admin/DB/LLM secrets | 15s / 80 |
| `admin-portal` | `services.admin_portal.main:app` | LB + IAP (`Role.ADMIN`) | Serves `apps/admin` bundle only; zero billing DB/LLM secrets | 20s / 40 |

## Resilience & Graceful Degradation

All inter-service calls route through `app.microservices.client.ServiceClient`:
- **Authentication:** Google Cloud OIDC ID tokens (`INTERNAL_AUTH_MODE=oidc`) in Cloud Run, or constant-time `X-Internal-Service-Token` (`INTERNAL_AUTH_MODE=shared_secret`) in local Compose. External `X-Actor-*` and `X-Internal-Service-Token` headers are stripped at `gateway`.
- **Circuit Breakers:** Closed → Open → Half-Open per downstream (`CB_FAILURE_THRESHOLD`, `CB_RECOVERY_TIMEOUT_SECONDS`). Client `4xx` responses never trip breakers.
- **Bulkheads & Hard Deadlines:** Bounded `asyncio.Semaphore` per downstream plus `asyncio.wait_for` hard deadline enforcement. Idempotent `GET`/`HEAD` requests retry transiently; mutating requests never blindly retry.
- **Degradation Policy:**
  - `security-dlp` down → **Fail closed (`503`)**; unredacted code is never sent to an LLM.
  - `static-analysis` down → Emits `SYS-ANALYZER-ERR-001` warning; AI review continues.
  - `analytics-rules` down → Reviews succeed (`degraded_services` header); GDPR erasure returns honest `503`.
  - `storage-privacy` down → Reviews still return analysis with `X-Review-Persisted: false`.
  - `integrations` / `autofix` / `tuning-adapters` down → Zero impact on UI, review, history, growth, or rules.

## Running Locally (Docker Compose)

```bash
export INTERNAL_SERVICE_TOKEN="$(openssl rand -hex 24)"
docker compose up --build
```

Only `gateway` binds to `127.0.0.1:8080`. All 12 internal containers run on the private `code-sarathi-internal` network with `read_only: true`, `no-new-privileges:true`, `cap_drop: [ALL]`, and independent CPU/memory limits.

## Deploying to Cloud Run

1. Enable Terraform microservices provisioning:
   ```bash
   terraform -chdir=terraform apply -var="deploy_microservices=true" ...
   ```
2. Run **GitHub Actions → Deploy Microservices Mesh** ([cd-microservices.yml](../.github/workflows/cd-microservices.yml)) on `main`. It builds one immutable `@sha256:` image digest and rolls out all 13 Cloud Run services independently (`fail-fast: false`).
