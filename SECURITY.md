# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` (`main`) | Yes |
| `< 1.0.0` | No — upgrade to `1.0.x` |

## Reporting a Vulnerability

Do **not** open public GitHub issues for suspected security vulnerabilities, exposed credentials, or auth bypasses.

Instead, report vulnerabilities privately to the repository maintainers via **GitHub Security Advisories** (**Security** tab -> **Report a vulnerability**). If private advisories are not enabled on a fork, contact the repository owner directly through a private channel.

Include:
- Affected component, endpoint, or file path.
- Minimal reproduction steps or proof of concept (without attacking production systems or third-party data).
- Potential impact assessment and any suggested remediation.

### Target Response Times (Best Effort)
- **Acknowledgement:** Within 3 business days.
- **Initial triage & severity assessment:** Within 7 business days.
- **Fix / mitigation plan:** Prioritized by severity (Critical / High / Medium / Low), with coordinated disclosure after a patch is available.

## Security Architecture Summary

Code Sarathi follows defense-in-depth defaults:

- **Fail-closed production configuration:** Startup rejects missing `IAP_AUDIENCE`, wildcard CORS, `ENABLE_MOCK_AUTH=true`, or unapproved `GEMINI_API_KEY` usage in production.
- **Zero-trust auth & RBAC:** Pure PyCA `cryptography` RFC 7515 ES256/RS256 IAP JWT verification with key-rotation lock, optional Workspace `hd` domain restriction, and server-side role assignment (untrusted JWT `role` claims are ignored).
- **Pre-LLM DLP & Prompt Defense:** 21 named secret patterns, URI/header/assignment scanners, dual Shannon entropy checks, PII detectors, Trojan Source bidi stripping, XML boundary wrapping (`PromptGuard`), and diff pruning that preserves supply-chain checks on lockfiles.
- **Web UI Hardening:** Self-hosted CSS and JS with zero external CDNs, strict CSP (`script-src 'self'`, no `'unsafe-inline'`), zero `innerHTML`, `X-Frame-Options: DENY`, `HSTS`, and bounded rate limiting.
- **Infrastructure & Supply Chain:** Non-root container runtime (`UID 10001`), `--ingress=internal-and-cloud-load-balancing` when IAP is enabled, `--no-allow-unauthenticated`, dataset-scoped BigQuery IAM, CI checks (`ruff`, `mypy`, `pip-audit`, coverage gate).

> Automated security controls reduce risk but do not eliminate it. Always treat static/LLM findings as advisory and perform independent security testing before production exposure.
