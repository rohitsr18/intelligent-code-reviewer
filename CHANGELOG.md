# Changelog

All notable changes to Code Sarathi are documented in this file. The format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] — Enterprise Features & Round 2 Post-Remediation Hardening

### Added (Enterprise Features)
- **Native GitHub App & GitLab Integration** (`app/integrations/`, `/api/v1/integrations/*`): HMAC-SHA256 / constant-time token webhook verification, RS256 GitHub App JWT signing (PyCA `cryptography`), SSRF-allowlisted HTTPS clients (`follow_redirects=False`), delivery replay guard, fork isolation, diff hunk line mapping, and advisory-only inline PR/MR review comments.
- **Agentic Multi-Step Auto-PRs** (`app/autofix/`, `/api/v1/autofix/*`): Verified-only patch planner & Draft PR/MR creator gated behind AST/JSON syntax verification, DLP, PromptGuard, SAST regression checks, protected-path blocking, repo allowlists, and `AUTO_PR_ENABLED=false` fail-closed default (never auto-merges).
- **VS Code & Google Cloud Shell Editor Extension** (`extensions/vscode-code-sarathi/`): Real-time debounced SAST diagnostics, save/command full reviews, `SecretStorage` token handling, HTTPS-only remote transport, syntax-verified Quick Fixes, and Auto-PR plan preview.
- **Vertex AI Model Garden Enterprise Adapters** (`app/tuning/`, `/api/v1/adapters/*`): IP-attested, DLP-scrubbed, prompt-guarded JSONL dataset builder, strict GCS URI checks, pluggable Vertex AI IAM/ADC tuning orchestrator, evaluation-gated promotion registry, and instant rollback.
- Documentation in `docs/ENTERPRISE_FEATURES.md` and updated `.env.example` / `README.md`.

### Security
- Eliminated `O(N²)` ReDoS paths in `CodeSanitizer`, `DiffPruner`, `LanguageDetector`, and Maven dependency parsing, and replaced `O(n!)` DFS cycle detection in `arch_linter.py` with Tarjan's SCC (`O(V+E)`).
- Closed unredacted secret/PII side channels across `dependency_auditor.py`, `intent_sweeper.py`, `schema_drift_detector.py`, and `test_auditor.py`.
- Added global ASGI body-size middleware, security headers on error responses, sanitized 422 responses, NFKC + Unicode-tag stripping in `PromptGuard`, high-risk (`>= 0.9`) LLM blocking, and hardened IAP JWT/JWK verification.
- Hardened CSV ingestion (UTF-8 BOM, duplicate/extra header checks, length bounds, prompt/secret inspection on all fields, formula neutralization).
- Enforced Firestore document ID and language allowlist validation, creator email masking for non-reviewers, and cross-user audit logging.
- Hardened `scripts/pr_review_bot.py` (`https://` token protection, `api.github.com` host check, added-lines-only local secret scanning, dynamic fences, 65,536-char truncation) and fixed worktree/module invocation in `scripts/install_git_hooks.sh`.

### Fixed
- Replaced `Dict[str, int]` in the Gemini response schema with `LLMReviewOutput` + typed `CategoryScores`, fixing direct Gemini API compatibility and closing server-flag/`style_nits` override paths.
- Added shared C-quoted unified diff parser (`app/reviewer/diff_utils.py`), preserving spaces, renames, symlinks, and `++counter;` lines across analyzers and batch triage.
- Fixed rule-deactivation resurrection (`QUALIFY` before `WHERE is_active = TRUE`), transactional Firestore RMW updates, native UTC `expires_at` TTL timestamps, fail-closed `user_id` filters, BigQuery `row_ids`, and Firestore-before-BigQuery ordering.
- Fixed `FixValidator`, `SASTScanner`, `DependencyAuditor`, `SchemaContractDriftDetector`, `RepoArchitecturalLinter`, and `TestHealthAuditor` accuracy regressions.

### Added
- Full GDPR export/erasure across Firestore, BigQuery telemetry (`review_events`), `historical_rules.created_by` anonymization, and in-memory cache clearing, with pseudonymized `user_email` in telemetry.
- Optional Terraform HTTPS Load Balancer + Serverless NEG + Managed SSL + Cloud Armor + IAP module (`provision_load_balancer = false`), Firestore composite indexes, native TTL policies, and PITR.
- WCAG 2.1 AA contrast & APG keyboard navigation upgrades, async race guards, security/supply-chain alerts, history filters/pagination/viewer, growth weaknesses/history, and Markdown/JSON/print report export in the web workbench.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `CHANGELOG.md`.

### Changed
- Removed unused `google-cloud-aiplatform` from `requirements.txt`.
- Hardened `Dockerfile` (read-only `/app`, `--no-server-header`, `THIRD_PARTY_NOTICES.md`) and GitHub Actions CI/CD workflows (blocking `pip-audit`, `--cov-fail-under=90`, verified `head_sha` checkout, `@sha256:` digest deploys, explicit `--service-account`).

## [1.0.0] — Initial Production-Hardened Release
- Initial Code Sarathi platform with Cloud Run, Vertex AI/Gemini, IAP JWT auth, pre-LLM DLP, static analyzers, BigQuery views, Firestore storage, and self-hosted strict-CSP Web UI.
