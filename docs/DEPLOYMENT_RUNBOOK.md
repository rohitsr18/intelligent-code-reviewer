# Production Deployment Runbook

This runbook outlines infrastructure provisioning, CI/CD configuration, container verification, and rollback procedures for **Code Sarathi** (`intelligent-code-reviewer`) on Google Cloud Platform.

---

## 1. Prerequisites

- `gcloud` CLI (≥ 460.0.0)
- `terraform` (≥ 1.5.0)
- Docker (≥ 24.0.0)
- A configured **External or Internal HTTPS Load Balancer with Google Cloud IAP** fronting Cloud Run (required so `IAP_AUDIENCE` is enforced on every request; direct `run.app` traffic is blocked when `iap_enabled=true`).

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
  -var="iap_enabled=true" \
  -var="iap_audience=/projects/<PROJECT_NUMBER>/global/backendServices/<BACKEND_SERVICE_ID>" \
  -var="allowed_cors_origins=[\"https://<YOUR_APP_DOMAIN>\"]" \
  -var="iap_allowed_domains=[\"<YOUR_WORKSPACE_DOMAIN>\"]"

terraform apply \
  -var="project_id=<YOUR_GCP_PROJECT_ID>" \
  -var="region=us-central1" \
  -var="environment=production" \
  -var="iap_enabled=true" \
  -var="iap_audience=/projects/<PROJECT_NUMBER>/global/backendServices/<BACKEND_SERVICE_ID>" \
  -var="allowed_cors_origins=[\"https://<YOUR_APP_DOMAIN>\"]" \
  -var="iap_allowed_domains=[\"<YOUR_WORKSPACE_DOMAIN>\"]"
```

Resources provisioned:
- Cloud Run v2 service `intelligent-code-reviewer` with scale-to-zero (`min_instance_count=0`), health probes, and `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER` when `iap_enabled=true`.
- BigQuery dataset `code_reviewer_analytics`, tables `historical_rules` & `review_events` (deletion protection enabled, partition expiration configured from `telemetry_retention_days`), and Looker Studio views.
- Firestore in Native mode (`FIRESTORE_NATIVE`) with deletion protection and `ABANDON` delete policy.
- IAM service account (`sa-code-reviewer`) with dataset-scoped BigQuery IAM and least-privilege Vertex AI/Firestore roles.

> **Production AI Authentication:** Use Vertex AI IAM/ADC by default. Do **not** set `GEMINI_API_KEY` in production unless you explicitly accept API-key data terms and set `ALLOW_API_KEY_IN_PROD=true`.

> **Firestore TTL:** Configure a Firestore TTL policy on your expiration timestamp field in the GCP Console/Terraform to enforce `REVIEW_RETENTION_DAYS` (default `90` days) automatically.

---

## 3. GitHub Actions CI/CD Secrets & Variables

In GitHub **Settings** > **Environments** > `production` (recommended with required reviewers) and **Secrets and variables** > **Actions**, configure:

| Name | Type | Description |
| :--- | :--- | :--- |
| `GCP_PROJECT_ID` | Secret | Target Google Cloud project ID |
| `GCP_WIF_PROVIDER` | Secret | Workload Identity Federation provider resource name |
| `GCP_WIF_SA_EMAIL` | Secret | Deployment service account email |
| `IAP_AUDIENCE` | Secret | Expected IAP JWT audience (`/projects/<NUM>/global/backendServices/<ID>`) |
| `ALLOWED_CORS_ORIGINS` | Secret/Var | JSON array of allowed HTTPS origins (never `*`) |
| `IAP_ALLOWED_DOMAINS` | Secret/Var | JSON array of permitted Google Workspace `hd` domains |
| `ADMIN_EMAILS` / `REVIEWER_EMAILS` | Secret/Var | Server-side RBAC role allowlists |

Deployments in `.github/workflows/cd.yml` deploy with `--no-allow-unauthenticated` and `--ingress=internal-and-cloud-load-balancing`, and run only after CI passes on `main`.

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
3. Verify liveness through the load balancer (or an authenticated IAP check):
   ```bash
   curl -I https://<YOUR_APP_DOMAIN>/health/live
   ```

---

## 6. Monitoring & Privacy Operations

- **Cloud Logging:** Filter by `resource.type="cloud_run_revision" AND severity>=ERROR`, or audit events with `"AUDIT "`.
- **BigQuery Erasure Requests:** `DELETE /api/v1/privacy/me` clears Firestore records synchronously. For immediate removal of historical rows in `code_reviewer_analytics.review_events`, execute a parameterized BigQuery `DELETE` job after the streaming buffer flushes.
