# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` (`main`) | Yes |
| `< 1.0.0` | No — upgrade to `1.0.x` |

## Reporting a Vulnerability

Do **not** open public GitHub issues for suspected security vulnerabilities, exposed credentials, or auth bypasses.

Instead, report vulnerabilities privately to the repository maintainers via **GitHub Security Advisories** (**Security** tab -> **Report a vulnerability**). If private advisories are not enabled on a fork, contact the repository owner privately through their GitHub profile contact channels before publishing any details.

Include:
- Affected component, endpoint, or file path.
- Minimal reproduction steps or proof of concept (without attacking production systems or third-party data).
- Potential impact assessment and any suggested remediation.

### Target Response Times (Best Effort)
- **Acknowledgement:** Within 3 business days.
- **Initial triage & severity assessment:** Within 7 business days.
- **Fix / mitigation plan:** Prioritized by severity (Critical / High / Medium / Low), with coordinated disclosure after a patch is available.

### Good-Faith Research Safe Harbor
Maintainers will not pursue legal action against researchers who act in good faith, avoid accessing or destroying user data they do not own, avoid service disruption/DoS against live deployments, and give maintainers reasonable time to remediate before public disclosure.

## Security Architecture Summary

Code Sarathi follows defense-in-depth defaults:

- **Fail-closed production configuration:** Startup rejects missing `IAP_AUDIENCE`, wildcard/`null`/`http://` CORS, placeholder `admin@company.com`, `ENABLE_MOCK_AUTH=true`, disabled DLP/prompt guards, or unapproved `GEMINI_API_KEY` usage in production.
- **Zero-trust auth & RBAC:** Pure PyCA `cryptography` RFC 7515 ES256/RS256 IAP JWT verification with loop-local key-rotation lock, bounded stale-cache tolerance, strict base64url/`NaN` checks, optional Workspace `hd` domain restriction, and server-side role assignment (untrusted JWT `role` claims are ignored).
- **Pre-LLM DLP & Prompt Defense:** 21 named secret patterns, URI/header/assignment scanners, dual Shannon entropy checks, PII detectors, linear private-key parsing, Trojan Source bidi/zero-width/Unicode-tag stripping, XML boundary wrapping (`PromptGuard`, blocking LLM calls when `risk_score >= 0.9`), and diff pruning that preserves supply-chain checks on lockfiles.
- **Static & Input Hardening:** Global ASGI body-size middleware, Pydantic `max_length` & language allowlists, Firestore doc-ID validation, Tarjan SCC cycle detection (`O(V+E)`), and redaction across all static analyzer fields.
- **Web UI Hardening:** Self-hosted CSS and JS with zero external CDNs, strict CSP (`script-src 'self'`, no `'unsafe-inline'`), zero `innerHTML`, `https:`-only external links, `X-Frame-Options: DENY`, `HSTS`, security headers applied to error responses, and bounded rate limiting.
- **Infrastructure & Supply Chain:** Non-root container runtime (`UID 10001`) with read-only `/app`, `--no-server-header`, `--ingress=internal-and-cloud-load-balancing` when IAP is enabled, `--no-allow-unauthenticated`, dataset-scoped BigQuery IAM, immutable digest-pinned CD deployments with verified `head_sha` checkout, and blocking CI checks (`ruff`, `black`, `mypy`, `pip-audit`, JS/shell syntax checks, `pytest --cov-fail-under=90`).

> Automated security controls reduce risk but do not eliminate it. Always treat static/LLM findings as advisory and perform independent security testing before production exposure.
