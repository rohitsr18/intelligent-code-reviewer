# Terms of Use & Advisory Disclaimer

*Last updated: 2026-12-25. Provided for deployments of Code Sarathi alongside the MIT License in [LICENSE](../LICENSE). This document does not constitute legal advice.*

## 1. Advisory-Only Nature of Automated Reviews

Code Sarathi generates automated static-analysis findings, heuristic checks, and AI-assisted code review feedback. All outputs — including quality scores, verdicts (`APPROVE`, `COMMENT`, `REQUEST_CHANGES`), runtime impact notes, and suggested fixes — are **advisory only**:

- Automated approvals do **not** replace mandatory human peer review, security testing, integration testing, or release gating.
- AI-generated explanations and suggested fixes may contain inaccuracies, incomplete context, or subtle logic regressions.
- AST syntax verification validates Python/JSON syntax only; delimiter checks for other languages do not prove compilation, type safety, or functional correctness.
- Dependency vulnerability and license audits use an **offline curated baseline** and are **not** a complete CVE feed, Software Bill of Materials (SBOM), or legal compliance opinion.

## 2. No Warranty or Security Certification

In accordance with the [MIT License](../LICENSE), the software is provided **"AS IS"**, without warranty of any kind, express or implied, including merchantability, fitness for a particular purpose, or non-infringement. Using Code Sarathi does not certify that software complies with OWASP ASVS, SOC 2, ISO 27001, PCI-DSS, HIPAA, GDPR, or any other regulatory or security standard.

## 3. Acceptable Use & Intellectual Property

Users submitting code to a deployed instance must ensure they:

1. Have legal authority (ownership or valid license) to submit the source code, diffs, and team rule CSVs, including under any applicable NDAs or customer contracts.
2. Do **not** intentionally submit active production secrets, regulated personal data (PHI, payment card data, government IDs), or classified material. While best-effort DLP redaction runs before AI calls, automated pattern matching cannot catch every sensitive artifact.
3. Do **not** attempt to probe, bypass authentication/RBAC controls, abuse rate limits, or inject adversarial prompts against the platform.

## 4. Organization-Specific Terms

Enterprises self-hosting Code Sarathi should review these terms with legal counsel and supplement them with internal Acceptable Use Policies, incident-response obligations, and Google Cloud / Vertex AI contractual terms.
