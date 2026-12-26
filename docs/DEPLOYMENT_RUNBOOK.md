# Production Deployment Runbook

This runbook outlines infrastructure provisioning, CI/CD configuration, container verification, and rollback procedures for **codeClap** (`intelligent-code-reviewer`) on Google Cloud Platform.

---

## 1. Prerequisites

- `gcloud` CLI (≥ 460.0.0)
- `terraform` (≥ 1.5.0)
- Docker (≥ 24.0.0)
- A Google Cloud project with billing enabled, an Artifact Registry Docker repository (`reviewer-repo` by default), and Workload Identity Federation (WIF) configured for GitHub Actions.
- **State Backend (Recommended):** Create a versioned GCS bucket for remote Terraform state locking and uncomment the `backend "gcs"` block in `terraform/main.tf` before running `terraform init` in production.
- **IAP & Load Balancer:** Either:
  - Set `provision_load_balancer = true` to deploy the optional Global External HTTPS Load Balancer, Serverless NEG, Managed SSL certificate, Cloud Armor rate-limit policy, and IAP backend service defined in `terraform/load_balancer.tf`; **or**
  - Front Cloud Run with an existing HTTPS Load Balancer + IAP and supply `iap_audience` plus `lb_iap_service_account_email` (`service-<PROJECT_NUMBER>@gcp-sa-iap.iam.gserviceaccount.com`).

Authenticate against GCP:
```bash
gcloud auth login
gcloud auth application-default login
gcloud config set project <YOUR_GCP_PROJECT_ID>
```

---

## 2. Infrastructure as Code (Terraform)

Navigate to `terraform/`:

```bash
cd terraform

terraform init

terraform plan \
  -var="project_id=<YOUR_GCP_PROJECT_ID>" \
  -var="region=us-central1" \
  -var="environment=production" \
  -var="container_image=us-central1-docker.pkg.dev/<YOUR_GCP_PROJECT_ID>/reviewer-repo/intelligent-code-reviewer@sha256:<DIGEST>" \
  -var="iap_enabled=true" \
  -var="iap_audience=/projects/<PROJECT_NUMBER>/global/backendServices/<BACKEND_SERVICE_ID>" \
  -var='admin_emails=["admin@your-org.example"]' \
  -var='allowed_cors_origins=["https://<YOUR_APP_DOMAIN>"]' \
  -var='allowed_hosted_domains=["<YOUR_WORKSPACE_DOMAIN>"]'

terraform apply \
  -var="project_id=<YOUR_GCP_PROJECT_ID>" \
  -var="region=us-central1" \
  -var="environment=production" \
  -var="container_image=us-central1-docker.pkg.dev/<YOUR_GCP_PROJECT_ID>/reviewer-repo/intelligent-code-reviewer@sha256:<DIGEST>" \
  -var="iap_enabled=true" \
  -var="iap_audience=/projects/<PROJECT_NUMBER>/global/backendServices/<BACKEND_SERVICE_ID>" \
  -var='admin_emails=["admin@your-org.example"]' \
  -var='allowed_cors_origins=["https://<YOUR_APP_DOMAIN>"]' \
  -var='allowed_hosted_domains=["<YOUR_WORKSPACE_DOMAIN>"]'
```

To provision the optional HTTPS Load Balancer + Cloud Armor + Managed SSL + IAP resources, use a **two-phase bootstrap** (keeps the Terraform dependency graph cycle-free):

1. **Phase 1 — Provision infrastructure and obtain the backend service ID** (leave `iap_audience=""` and omit `lb_iap_service_account_email`; Terraform provisions `google_project_service_identity.iap_sa` automatically when `provision_load_balancer=true`):
   ```bash
   terraform apply \
     -var="project_id=<YOUR_GCP_PROJECT_ID>" \
     -var="region=us-central1" \
     -var="environment=production" \
     -var="container_image=us-central1-docker.pkg.dev/<YOUR_GCP_PROJECT_ID>/reviewer-repo/intelligent-code-reviewer@sha256:<DIGEST>" \
     -var="iap_enabled=true" \
     -var="iap_audience=" \
     -var="provision_load_balancer=true" \
     -var="lb_domain=<YOUR_APP_DOMAIN>" \
     -var="iap_oauth_client_id=<OAUTH_CLIENT_ID>" \
     -var="iap_oauth_client_secret=<OAUTH_CLIENT_SECRET>" \
     -var='iap_allowed_members=["domain:<YOUR_WORKSPACE_DOMAIN>"]' \
     -var='admin_emails=["admin@your-org.example"]' \
     -var='allowed_cors_origins=["https://<YOUR_APP_DOMAIN>"]' \
     -var='allowed_hosted_domains=["<YOUR_WORKSPACE_DOMAIN>"]'
   ```
   Read the generated backend service ID:
   ```bash
   terraform output -raw iap_backend_service_id
   ```
2. **Phase 2 — Re-apply with the concrete `iap_audience`** (and ensure `ANALYTICS_PSEUDONYM_KEY` is configured via Secret Manager or GitHub Actions `cd.yml` before serving live traffic):
   ```bash
   terraform apply \
     ...same variables as Phase 1... \
     -var="iap_audience=/projects/<PROJECT_NUMBER>/global/backendServices/<BACKEND_SERVICE_ID>"
   ```

> **Note:** When `provision_load_balancer=false` and `iap_enabled=true` (existing external LB), Terraform requires both `iap_audience` and `lb_iap_service_account_email` to be non-empty.

Resources provisioned:
- Cloud Run v2 service `intelligent-code-reviewer` (`timeout=60s`, `max_instance_request_concurrency=20`, scale-to-zero `min_instance_count=0`, `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER` when `iap_enabled=true`, and `lifecycle.ignore_changes` on container image so CI/CD owns digest rollouts).
- Optional Global External HTTPS Load Balancer, Serverless NEG, Managed SSL certificate, Cloud Armor rate-limit policy, and IAP backend service (`provision_load_balancer=true`).
- BigQuery dataset `code_reviewer_analytics` (validated without hyphens), tables `historical_rules` & `review_events` (deletion protection enabled, partition expiration configured from `telemetry_retention_days`), and Looker Studio views loaded from `sql/views/*.sql`.
- Firestore Native database (`FIRESTORE_NATIVE`) with point-in-time recovery (`POINT_IN_TIME_RECOVERY_ENABLED`), deletion protection, composite indexes for `GET /api/v1/reviews`, and native TTL policies (`google_firestore_field`) on `expires_at` for `reviews` and `sessions`.
- IAM service account (`sa-code-reviewer`) with dataset-scoped BigQuery Data Editor, BigQuery Job User, Vertex AI User (customizable to `aiplatform.endpoints.predict`), and Datastore User.

> **Production AI Authentication:** Use Vertex AI IAM/ADC by default. Do **not** set `GEMINI_API_KEY` in production unless you explicitly accept API-key data terms and set `ALLOW_API_KEY_IN_PROD=true`.

> **Validation Guards:** Terraform rejects placeholder `admin@company.com`, `:latest` image tags, hyphens in `bq_dataset_id`, `min_instance_count > max_instance_count`, and `iap_enabled = false` in any environment other than `development`, `test`, or `testing`. Production `ALLOWED_CORS_ORIGINS` strictly requires `https://<host>[:<port>]` (`http://` origins are rejected at startup).

---

## 3. GitHub Actions CI/CD Secrets & Variables

In GitHub **Settings** > **Environments** > `production` (recommended with required reviewers) and **Secrets and variables** > **Actions**, configure:

| Name | Type | Description |
| :--- | :--- | :--- |
| `GCP_PROJECT_ID` | Secret | Target Google Cloud project ID |
| `GCP_WIF_PROVIDER` | Secret | Workload Identity Federation provider resource name |
| `GCP_WIF_SA_EMAIL` | Secret | Deployment service account email |
| `IAP_AUDIENCE` | Secret | Expected IAP JWT audience (`/projects/<NUM>/global/backendServices/<ID>`) |
| `ANALYTICS_PSEUDONYM_KEY` | Secret | High-entropy HMAC-SHA256 pepper key for BigQuery email pseudonymization (fail-closed in prod) |
| `ADMIN_EMAILS` | Variable (required) | JSON array of admin emails (must not contain `admin@company.com`) |
| `REVIEWER_EMAILS` | Variable | JSON array of reviewer emails (default `[]`) |
| `ALLOWED_CORS_ORIGINS` | Variable | JSON array of allowed `https://` origins (never `*`, `null`, or `http://`) |
| `ALLOWED_HOSTED_DOMAINS` | Variable | JSON array of permitted Google Workspace `hd` domains |
| `GEMINI_MODEL` | Variable | Vertex AI Gemini model ID (default `gemini-4-neon`) |
| `BQ_DATASET_ID` | Variable | BigQuery dataset ID (default `code_reviewer_analytics`) |
| `GAR_REPO` | Variable | Artifact Registry Docker repo name (default `reviewer-repo`) |
| `REVIEW_RETENTION_DAYS` | Variable | Firestore review/session TTL days (default `90`) |
| `TELEMETRY_RETENTION_DAYS` | Variable | BigQuery partition retention days (default `365`) |

`.github/workflows/cd.yml` runs under `concurrency: deploy-production`, only when `ENABLE_AUTO_CD=true` is set in GitHub Repository Variables after CI passes on a same-repository `push` to `main` (or via manual `workflow_dispatch` on `main`), checks out the regex-validated CI-verified `head_sha`, validates JSON-array variables and serializes all runtime variables into a mode-`0600` temporary `cloudrun-env.yaml` (`env_vars_file`) to prevent comma-splitting, pushes and deploys the regex-validated immutable `@sha256:` image digest with `--service-account=sa-code-reviewer@...`, `--no-allow-unauthenticated`, and `--ingress=internal-and-cloud-load-balancing`, verifies `latestCreatedRevisionName == latestReadyRevisionName` with `Ready=True` via a single `gcloud run services describe --format=json` call, and removes the temporary env file on exit.

---

## 4. Local Container Verification

```bash
# Build production image (Python 3.11)
docker build -t intelligent-code-reviewer:local .

# Confirm non-root UID (10001)
docker run --rm intelligent-code-reviewer:local id -u
# Expected output: 10001

# Smoke test health endpoints in development mode
docker run -d -p 8080:8080 \
  -e ENVIRONMENT=development \
  -e ENABLE_MOCK_AUTH=false \
  --name reviewer-test intelligent-code-reviewer:local
curl -f http://localhost:8080/health/live
curl -f http://localhost:8080/health/ready
curl -f http://localhost:8080/health
docker rm -f reviewer-test
```

---

## 5. Rollback & Incident Response

1. List Cloud Run revisions:
   ```bash
   gcloud run revisions list --service intelligent-code-reviewer --region us-central1
   ```
2. Shift 100% of traffic to the previous healthy revision:
   ```bash
   gcloud run services update-traffic intelligent-code-reviewer \
     --region us-central1 \
     --to-revisions <PREVIOUS_HEALTHY_REVISION_NAME>=100
   ```
3. Verify IAP edge enforcement (anonymous requests should redirect `302` or return `401`/`403`, never `200`), then verify `/health/ready` with an authorized IAP identity token:
   ```bash
   curl -I https://<YOUR_APP_DOMAIN>/health/live
   curl -H "Authorization: Bearer <IAP_ID_TOKEN>" -f https://<YOUR_APP_DOMAIN>/health/ready
   ```

---

## 6. Monitoring & Privacy Operations

- **Cloud Logging:** Filter by `resource.type="cloud_run_revision" AND severity>=ERROR`, or audit events with `"AUDIT "`.
- **BigQuery Erasure Requests:** `DELETE /api/v1/privacy/me` clears Firestore records (including cross-user `authored_feedback`), evicts the caller's tenant-scoped cache entries on the serving replica, deletes matching BigQuery `review_events` rows, and overwrites matching `historical_rules.created_by` rows with `'deleted-user'`. HTTP `202 Accepted` (`"pending_erasure"`) indicates streaming-buffer deferral — retry after ~90 minutes; HTTP `503` indicates a BigQuery error.
