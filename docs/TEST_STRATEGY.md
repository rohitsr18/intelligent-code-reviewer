# Test Strategy & SDET Execution Matrix

Code Sarathi follows a layered test matrix separating fast commit gates from nightly, pre-release, and canary rollout checks.

| Test Type | Suites / Tooling | Run Command | When to Run |
| :--- | :--- | :--- | :--- |
| **Unit Tests** | Existing unit suites (`tests/test_*.py`, `extensions/vscode-code-sarathi/test/extension.test.ts`) | `pytest -m "not e2e and not perf and not uat"` & `node --test extensions/vscode-code-sarathi/test/extension.test.ts` | Every commit / PR |
| **Widget Tests** | Upgraded runtime DOM harness [test_widget_dom.mjs](../tests/ui/test_widget_dom.mjs) + [test_web_ui.py](../tests/test_web_ui.py) | `node --test tests/ui/test_widget_dom.mjs && pytest tests/test_web_ui.py` | Every commit / PR |
| **Golden Tests** | Deterministic token/contrast/layout baseline [test_golden.py](../tests/test_golden.py) + [ui_golden_baseline.json](../tests/golden/ui_golden_baseline.json); CI pixel harness [playwright_golden.spec.mjs](../tests/golden/playwright_golden.spec.mjs) | `pytest -m golden` (CI pixel: `npx playwright test tests/golden/playwright_golden.spec.mjs`) | Every PR / UI change |
| **Integration / E2E** | [test_e2e_workflows.py](../tests/test_e2e_workflows.py) + API/webhook/autofix/adapter suites | `pytest -m e2e` | Nightly & pre-release |
| **Smoke Tests** | [test_smoke.py](../tests/test_smoke.py) | `pytest -m smoke` | Immediately on every fresh build |
| **Sanity Tests** | [test_sanity.py](../tests/test_sanity.py) | `pytest -m sanity` | Right after any patch / hotfix |
| **Regression Tests** | [test_security_regression_matrix.py](../tests/test_security_regression_matrix.py), [test_adversarial_qa_v2.py](../tests/test_adversarial_qa_v2.py), branch hardening suites | `pytest -m regression` | Before every release cut |
| **Performance & Soak** | [test_performance_soak.py](../tests/test_performance_soak.py) (cold start, p95 latency, concurrent burst, bounded RAM soak) | `pytest -m perf` | Pre-release |
| **Compatibility & Network** | [test_compatibility_network.py](../tests/test_compatibility_network.py) (CRLF/LF/BOM/Unicode, timeout/503/offline fallback) | `pytest -m compat` | Pre-release (+ multi-OS CI matrix) |
| **UAT & Canary** | [test_uat_canary.py](../tests/test_uat_canary.py) + [canary_verify.py](../scripts/canary_verify.py) | `pytest -m uat` & `python -m scripts.canary_verify --url https://<CANARY_URL>` | Beta → Production staged rollout (10% → 50% → 100%) |

### Staged Rollout (Cloud Run Canary)
```bash
# 1. Deploy new digest with --no-traffic --tag=canary
# 2. Verify canary health, security headers, error rate, and p95 latency:
PYTHONPATH=. python3 -m scripts.canary_verify --url "https://canary---<SERVICE_HOST>" --probes 10 --max-p95-ms 1500
# 3. Shift traffic incrementally (10% -> 50% -> 100%), rolling back immediately on non-zero exit.
```

> **Note:** Real-pixel Playwright screenshot diffs (`playwright_golden.spec.mjs`), multi-OS matrix runs, and live Cloud Run canary traffic shifts require CI/CD runners and a live GCP project. Deterministic DOM/token/layout golden checks, runtime Node widget DOM tests, and mocked network/canary suites execute fully offline.
