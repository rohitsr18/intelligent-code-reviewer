"""Generates SHA-256-checksummed macOS and Windows bootstrap launcher ZIP packages.

Honest packaging note: produces self-contained launcher scripts + license/manifest metadata
without fabricating unsigned native `.dmg` or `.msi` binaries. For Apple Developer ID notarized
`.dmg` and EV-signed `.msi`/`.exe` installers, wire your org's code-signing certs into CI.
Every launcher enforces live server-side CodeClap sign-in and active subscription verification
before starting services (fails closed if signed out, canceled past period end, or expired).
"""

import hashlib
import io
import json
import zipfile
from typing import Dict, Tuple

_VERIFY_SUBSCRIPTION_PY = '''"""Fail-closed CodeClap sign-in and active subscription verifier for local launchers."""

import getpass
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


def _base_url() -> str:
    raw = os.environ.get("CODECLAP_SERVER_URL", "http://127.0.0.1:8080").strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" and host not in ("127.0.0.1", "localhost"):
        sys.stderr.write(
            "ERROR: CODECLAP_SERVER_URL must use https:// outside localhost.\\n"
        )
        raise SystemExit(2)
    return raw


def _request_json(url: str, *, method: str = "GET", payload=None, token: str = ""):
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    base = _base_url()
    token = os.environ.get("CODECLAP_ACCESS_TOKEN", "").strip()
    if not token:
        sys.stdout.write(
            "Sign in or sign up with a valid CodeClap subscription to use CodeClap services.\\n"
        )
        identifier = input("Email or phone: ").strip()
        password = getpass.getpass("Password: ")
        if not identifier or not password:
            sys.stderr.write(
                f"Sign-in required. Visit {base}/site?auth=signin to sign in or sign up with a valid subscription.\\n"
            )
            return 2
        try:
            res = _request_json(
                f"{base}/api/v1/public/auth/device-token",
                method="POST",
                payload={"identifier": identifier, "password": password},
            )
        except urllib.error.HTTPError as exc:
            sys.stderr.write(
                f"Sign-in failed (HTTP {exc.code}). Visit {base}/site to sign in or subscribe.\\n"
            )
            return 2
        except Exception as exc:
            sys.stderr.write(f"Unable to reach CodeClap server ({exc}). Launch blocked.\\n")
            return 2
        token = str(res.get("access_token") or "").strip()
        if not token:
            sys.stderr.write("Server did not issue a valid session token. Launch blocked.\\n")
            return 2

    try:
        ent = _request_json(f"{base}/api/v1/public/account/entitlement", token=token)
    except urllib.error.HTTPError as exc:
        sys.stderr.write(
            f"Access denied (HTTP {exc.code}). Please sign in at {base}/site#signin\\n"
        )
        return 2
    except Exception as exc:
        sys.stderr.write(f"Subscription verification failed ({exc}). Launch blocked.\\n")
        return 2

    if not ent.get("has_active_subscription"):
        msg = ent.get("notification_message") or (
            "Your CodeClap subscription has ended or is inactive."
        )
        sys.stderr.write(f"{msg}\\nSubscribe again at: {base}/site#pricing\\n")
        return 2

    if ent.get("notification_message"):
        sys.stdout.write(f"Notice: {ent['notification_message']}\\n")
    sys.stdout.write("CodeClap account and active subscription verified.\\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build_platform_package(
    *,
    platform: str,
    app_version: str,
    subscription_id: str,
    plan_tier: str,
) -> Tuple[bytes, str, str]:
    """Returns (zip_bytes, filename, sha256_hex) for 'macos' or 'windows'."""
    plat = platform.strip().lower()
    if plat not in ("macos", "windows"):
        raise ValueError("platform must be 'macos' or 'windows'.")

    safe_sub = "".join(ch for ch in subscription_id if ch.isalnum() or ch == "-")[:32]
    filename = f"codeclap-{app_version}-{plat}-bootstrap.zip"

    manifest: Dict[str, object] = {
        "product": "CodeClap",
        "version": app_version,
        "platform": plat,
        "plan_tier": plan_tier,
        "subscription_ref": safe_sub,
        "packaging": "bootstrap_launcher_zip",
        "requires_active_subscription": True,
        "note": (
            "Free to download for macOS and Windows. Requires Python 3.11+, Git, and "
            "signing in or signing up with a valid, payment-confirmed CodeClap subscription "
            "to use full CodeClap services."
        ),
    }

    readme = (
        f"CodeClap {app_version} — {plat.upper()} Bootstrap Package\n"
        f"Plan: {plan_tier}\n"
        f"Subscription Ref: {safe_sub}\n\n"
        "IMPORTANT PACKAGING & SECURITY NOTICE\n"
        "-------------------------------------\n"
        "This ZIP contains clean, auditable launcher scripts (no unsigned binaries).\n"
        "Downloads are free without a subscription. To run full CodeClap services, you must\n"
        "sign in or sign up with a valid, payment-confirmed CodeClap subscription.\n"
        "Prerequisites: Python 3.11+ and Git.\n"
        "If your subscription ends, launching is blocked until you resubscribe.\n"
        "Payments for charged billing periods are non-refundable (except where required by law).\n\n"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        zf.writestr("verify_subscription.py", _VERIFY_SUBSCRIPTION_PY)
        if plat == "macos":
            readme += (
                "macOS Quickstart (Terminal):\n"
                "  1. Unzip this folder next to your cloned CodeClap repository\n"
                "     (or set CODECLAP_REPO_DIR=/path/to/intelligent-code-reviewer).\n"
                "  2. chmod +x run-codeclap.sh\n"
                "  3. ./run-codeclap.sh\n"
            )
            script = (
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
                'echo "CodeClap macOS Bootstrap (' + safe_sub + ')"\n'
                'python3 "${SCRIPT_DIR}/verify_subscription.py"\n'
                'REPO_DIR="${CODECLAP_REPO_DIR:-}"\n'
                'if [ -z "${REPO_DIR}" ]; then\n'
                '  for cand in "$(pwd)" "${SCRIPT_DIR}" "${SCRIPT_DIR}/.." "${SCRIPT_DIR}/../intelligent-code-reviewer"; do\n'
                '    if [ -f "${cand}/requirements.txt" ] && [ -f "${cand}/scripts/pr_review_bot.py" ]; then\n'
                '      REPO_DIR="$(cd "${cand}" && pwd)"\n'
                "      break\n"
                "    fi\n"
                "  done\n"
                "fi\n"
                'if [ -z "${REPO_DIR}" ]; then\n'
                '  echo "ERROR: Could not locate the CodeClap repository. Set CODECLAP_REPO_DIR=/path/to/intelligent-code-reviewer and re-run." >&2\n'
                "  exit 2\n"
                "fi\n"
                'cd "${REPO_DIR}"\n'
                "python3 -m venv .venv\n"
                "source .venv/bin/activate\n"
                "pip install -r requirements.txt\n"
                "export SUBSCRIPTION_ENFORCEMENT_ENABLED=true\n"
                "python scripts/pr_review_bot.py --tier1-only --dry-run-payload\n"
                'echo "Ready! Start server with: SUBSCRIPTION_ENFORCEMENT_ENABLED=true uvicorn app.main:app --host 127.0.0.1 --port 8080"\n'
            )
            zf.writestr("README.txt", readme)
            info = zipfile.ZipInfo("run-codeclap.sh")
            info.external_attr = 0o755 << 16
            zf.writestr(info, script)
        else:
            readme += (
                "Windows Quickstart (PowerShell):\n"
                "  1. Extract this folder next to your cloned CodeClap repository\n"
                "     (or set $env:CODECLAP_REPO_DIR='C:\\path\\to\\intelligent-code-reviewer').\n"
                "  2. powershell -ExecutionPolicy Bypass -File .\\run-codeclap.ps1\n"
            )
            ps_script = (
                "$ErrorActionPreference = 'Stop'\n"
                "$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path\n"
                'Write-Host "CodeClap Windows Bootstrap (' + safe_sub + ')"\n'
                'py -3.11 (Join-Path $ScriptDir "verify_subscription.py")\n'
                "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n"
                "$RepoDir = $env:CODECLAP_REPO_DIR\n"
                "if (-not $RepoDir) {\n"
                "  foreach ($cand in @((Get-Location).Path, $ScriptDir, (Join-Path $ScriptDir '..'), (Join-Path $ScriptDir '..\\intelligent-code-reviewer'))) {\n"
                "    if ((Test-Path (Join-Path $cand 'requirements.txt')) -and (Test-Path (Join-Path $cand 'scripts\\pr_review_bot.py'))) {\n"
                "      $RepoDir = (Resolve-Path $cand).Path; break\n"
                "    }\n"
                "  }\n"
                "}\n"
                "if (-not $RepoDir) { Write-Error 'Could not locate CodeClap repository. Set $env:CODECLAP_REPO_DIR and re-run.'; exit 2 }\n"
                "Set-Location $RepoDir\n"
                "py -3.11 -m venv .venv\n"
                ".\\.venv\\Scripts\\Activate.ps1\n"
                "pip install -r requirements.txt\n"
                "$env:SUBSCRIPTION_ENFORCEMENT_ENABLED = 'true'\n"
                "python scripts\\pr_review_bot.py --tier1-only --dry-run-payload\n"
                "Write-Host \"Ready! Start server with: `$env:SUBSCRIPTION_ENFORCEMENT_ENABLED='true'; uvicorn app.main:app --host 127.0.0.1 --port 8080\"\n"
            )
            zf.writestr("README.txt", readme)
            zf.writestr("run-codeclap.ps1", ps_script)

    raw_bytes = buf.getvalue()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    return raw_bytes, filename, sha256_hex
