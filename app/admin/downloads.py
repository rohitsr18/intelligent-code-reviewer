"""Generates SHA-256-checksummed macOS and Windows bootstrap launcher ZIP packages.

Honest packaging note: produces self-contained launcher scripts + license/manifest metadata
without fabricating unsigned native `.dmg` or `.msi` binaries. For Apple Developer ID notarized
`.dmg` and EV-signed `.msi`/`.exe` installers, wire your org's code-signing certs into CI.
"""

import hashlib
import io
import json
import zipfile
from typing import Dict, Tuple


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
    filename = f"code-sarathi-{app_version}-{plat}-bootstrap.zip"

    manifest: Dict[str, object] = {
        "product": "Code Sarathi",
        "version": app_version,
        "platform": plat,
        "plan_tier": plan_tier,
        "subscription_ref": safe_sub,
        "packaging": "bootstrap_launcher_zip",
        "note": (
            "Bootstrap launcher package containing OS-native scripts. "
            "Requires Python 3.11+ and Git (optional Docker Desktop / OrbStack)."
        ),
    }

    readme = (
        f"Code Sarathi {app_version} — {plat.upper()} Bootstrap Package\n"
        f"Plan: {plan_tier}\n"
        f"Subscription Ref: {safe_sub}\n\n"
        "IMPORTANT PACKAGING & SECURITY NOTICE\n"
        "-------------------------------------\n"
        "This ZIP contains clean, auditable launcher scripts (no unsigned binaries).\n"
        "Prerequisites: Python 3.11+, Git.\n\n"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        if plat == "macos":
            readme += (
                "macOS Quickstart (Terminal):\n"
                "  1. Unzip this folder next to your cloned Code Sarathi repository.\n"
                "  2. chmod +x run-code-sarathi.sh\n"
                "  3. ./run-code-sarathi.sh\n"
            )
            script = (
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'echo "Code Sarathi macOS Bootstrap (' + safe_sub + ')"\n'
                "python3 -m venv .venv\n"
                "source .venv/bin/activate\n"
                "pip install -r requirements.txt\n"
                "python scripts/pr_review_bot.py --tier1-only --dry-run-payload\n"
                'echo "Ready! Start local server with: uvicorn app.main:app --host 127.0.0.1 --port 8080"\n'
            )
            zf.writestr("README.txt", readme)
            info = zipfile.ZipInfo("run-code-sarathi.sh")
            info.external_attr = 0o755 << 16
            zf.writestr(info, script)
        else:
            readme += (
                "Windows Quickstart (PowerShell):\n"
                "  1. Extract this folder next to your cloned Code Sarathi repository.\n"
                "  2. powershell -ExecutionPolicy Bypass -File .\\run-code-sarathi.ps1\n"
            )
            ps_script = (
                "$ErrorActionPreference = 'Stop'\n"
                'Write-Host "Code Sarathi Windows Bootstrap (' + safe_sub + ')"\n'
                "py -3.11 -m venv .venv\n"
                ".\\.venv\\Scripts\\Activate.ps1\n"
                "pip install -r requirements.txt\n"
                "python scripts\\pr_review_bot.py --tier1-only --dry-run-payload\n"
                'Write-Host "Ready! Start local server with: uvicorn app.main:app --host 127.0.0.1 --port 8080"\n'
            )
            zf.writestr("README.txt", readme)
            zf.writestr("run-code-sarathi.ps1", ps_script)

    raw_bytes = buf.getvalue()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    return raw_bytes, filename, sha256_hex
