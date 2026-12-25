# Enterprise Features Guide

This guide covers the four enterprise workflow modules added to **Code Sarathi**. All remote side effects are **disabled by default (fail-closed)** and require explicit configuration, allowlists, and human review gates.

---

## 1. Native GitHub App & GitLab Integration

Provides webhook-driven pull request / merge request reviews posting **inline diff comments** strictly on newly added/modified hunk lines (preventing HTTP 422 line-mapping failures).

### Endpoints
- `GET /api/v1/integrations/status` (authenticated — booleans and host allowlists only, zero secrets)
- `POST /api/v1/integrations/webhooks/github` (`X-Hub-Signature-256` constant-time HMAC-SHA256 + `X-GitHub-Delivery` replay guard)
- `POST /api/v1/integrations/webhooks/gitlab` (`X-Gitlab-Token` constant-time compare + `X-Gitlab-Event-UUID` replay guard)

### Key Security Controls
- **Fail-closed defaults:** `GITHUB_APP_ENABLED=false`, `GITLAB_INTEGRATION_ENABLED=false`. Missing webhook secret returns `503`.
- **Advisory-only reviews:** Automated bots emit `REQUEST_CHANGES` or `COMMENT` — **never** an automated GitHub `APPROVE` event.
- **SSRF protection:** Outbound REST clients require `https://`, disallow userinfo/query/fragment, disable redirects (`follow_redirects=False`), block private/loopback/link-local/metadata IP literals, and strictly check `GITHUB_ALLOWED_HOSTS` / `GITLAB_ALLOWED_HOSTS`.
- **Fork isolation & repo allowlist:** Fork PRs/MRs are skipped automatically; `GITHUB_ALLOWED_REPOS` / `GITLAB_ALLOWED_PROJECTS` restrict processed repositories.
- **PyCA RS256 GitHub App JWTs:** Signed via `cryptography` (max 600 s TTL); installation tokens are cached in memory with expiry buffer and never logged.
- **Dedicated webhook path:** In Cloud Run deployments behind IAP, route only `/api/v1/integrations/webhooks/*` through an un-IAP'd HTTPS LB backend protected by Cloud Armor + mandatory webhook HMAC/token verification.

---

## 2. Agentic Multi-Step Auto-PRs

Synthesizes isolated **Draft** pull requests / merge requests for **strictly verified** fixes — **never auto-merges**.

### Endpoints
- `POST /api/v1/autofix/plan` (owner or reviewer/admin — returns verified diffs, skipped findings, step trace, and rollback instructions)
- `POST /api/v1/autofix/create-pr` (`REVIEWER`/`ADMIN` role; defaults to `dry_run=true` and `draft=true`)

### Verification Gates (All Mandatory)
1. **Strict fix eligibility:** Only `is_fix_valid=true` findings with `validation_method` in `{"ast", "json"}` are eligible; heuristic/unverified fixes are skipped.
2. **Protected path blocking:** Rejects traversal (`..`), absolute paths, backslashes, `.git/`, `.github/`, `terraform/`, `infra/`, `.env*`, and key/certificate files.
3. **Post-patch syntax gate:** Re-parses patched Python (`ast.parse`) and JSON (`json.loads` rejecting `NaN`/`Infinity`).
4. **DLP & PromptGuard gate:** Rejects any patch introducing new secret/PII matches or triggering prompt-injection flags.
5. **SAST regression gate:** Rejects any patch introducing new `CRITICAL` or `HIGH` SAST findings.
6. **Fail-closed & allowlisted:** Live PR/MR creation requires `AUTO_PR_ENABLED=true`, `dry_run=false`, and repository membership in `GITHUB_ALLOWED_REPOS` / `GITLAB_ALLOWED_PROJECTS`. Branches use `AUTO_PR_BRANCH_PREFIX/<id>` and never push directly to protected branches.

---

## 3. VS Code & Google Cloud Shell Editor Extension

Located at [extensions/vscode-code-sarathi/](../extensions/vscode-code-sarathi/README.md).

- **Real-time feedback:** Debounced `onDidChangeTextDocument` calls lightweight `/api/v1/review/scan-sast`; file save and manual commands call `/api/v1/review/submit` with per-document `AbortController` cancellation.
- **Quick Fixes:** Code Actions mark fixes as preferred **only** when `is_fix_valid === true` and `validation_method` is `"ast"` or `"json"`; heuristic fixes are explicitly labeled unverified.
- **Auto-PR preview:** Command `Code Sarathi: Plan Verified Auto-PR Fixes` displays verified patches from `/api/v1/autofix/plan`.
- **Token storage & transport:** Bearer/IAP tokens reside exclusively in VS Code `SecretStorage`; remote URLs must use `https://` (`http://` allowed only on loopback). Source code is transmitted over HTTPS for **server-side** DLP redaction before AI calls.

---

## 4. Fine-Tuned Enterprise Adapters (Vertex AI Model Garden)

Curates enterprise SDK supervised-tuning datasets and manages promotion-gated Vertex AI Model Garden adapters using IAM/ADC (no `google-cloud-aiplatform` dependency or consumer API keys).

### Endpoints
- `GET /api/v1/adapters` (authenticated; masks `gcs_dataset_uri` and `created_by` for non-admins)
- `POST /api/v1/adapters/datasets/build` (`ADMIN` only — curates JSONL dataset)
- `POST /api/v1/adapters/jobs` (`ADMIN` only — defaults to `dry_run=true`; live jobs require `VERTEX_TUNING_ENABLED=true`)
- `POST /api/v1/adapters/{adapter_id}/evaluate` (`ADMIN` only — evaluates metrics against promotion thresholds)
- `POST /api/v1/adapters/{adapter_id}/promote` (`ADMIN` only — atomic promotion requiring passing eval gate + valid Vertex endpoint resource name)
- `POST /api/v1/adapters/{adapter_id}/rollback` (`ADMIN` only — restores previous approved adapter or falls back to base Gemini model)

### Data Governance, Legal & Anti-Poisoning Controls
- **IP & Consent Gate:** Both dataset-level and per-example `ip_rights_attested=true` are mandatory before JSONL export.
- **Pre-tuning DLP & PromptGuard:** Scrubs credentials/PII from both input code and target JSON, blocks prompt-injected/Trojan Source examples, validates target JSON against `LLMReviewOutput`, deduplicates examples, and outputs a deterministic `dataset_sha256` manifest digest.
- **Strict GCS URI check:** Requires `gs://<VERTEX_TUNING_GCS_BUCKET>/<object>.jsonl` with zero traversal segments.
- **Eval-gated promotion:** Enforces `VERTEX_ADAPTER_MIN_PRECISION`, `VERTEX_ADAPTER_MIN_RECALL`, `VERTEX_ADAPTER_MIN_SCHEMA_VALIDITY`, and `VERTEX_ADAPTER_MAX_LATENCY_MS` before any adapter can become `active`.
