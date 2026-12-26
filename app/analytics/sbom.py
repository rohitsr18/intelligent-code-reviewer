"""CycloneDX 1.5 and SPDX 2.3 SBOM exporter built from dependency manifests."""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.reviewer.dependency_auditor import DependencyAuditor

_ECOSYSTEM_TO_PURL = {
    "pypi": "pypi",
    "python": "pypi",
    "npm": "npm",
    "go": "golang",
    "cargo": "cargo",
    "maven": "maven",
}


def _make_purl(ecosystem: str, name: str, version: Optional[str]) -> str:
    ptype = _ECOSYSTEM_TO_PURL.get((ecosystem or "").lower(), "generic")
    ver = f"@{version}" if version else ""
    return f"pkg:{ptype}/{name}{ver}"


def generate_sbom(
    *,
    manifest_content: str,
    manifest_filename: str = "requirements.txt",
    project_name: str = "codeclap-app",
    sbom_format: str = "cyclonedx",
) -> Dict[str, Any]:
    """Generates CycloneDX 1.5 or SPDX 2.3 JSON SBOM with deterministic SHA-256 digest."""
    fmt = (sbom_format or "cyclonedx").strip().lower()
    if fmt not in ("cyclonedx", "spdx"):
        raise ValueError("sbom_format must be 'cyclonedx' or 'spdx'.")

    auditor = DependencyAuditor()
    audit_res = auditor.audit_dependencies(manifest_content or "", filename=manifest_filename)
    packages: List[Dict[str, Any]] = []
    seen = set()
    for dep in audit_res.dependencies:
        ver = dep.parsed_version or dep.version_spec or "0.0.0-unspecified"
        key = (dep.ecosystem, dep.name, ver)
        if key in seen:
            continue
        seen.add(key)
        packages.append(
            {
                "name": dep.name,
                "version": ver,
                "ecosystem": dep.ecosystem,
                "license": "NOASSERTION",
                "purl": _make_purl(dep.ecosystem, dep.name, dep.parsed_version),
            }
        )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if fmt == "cyclonedx":
        bom: Dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": now_iso,
                "tools": [
                    {"vendor": "CodeClap", "name": "codeclap-sbom-exporter", "version": "1.0.0"}
                ],
                "component": {"type": "application", "name": project_name[:120]},
            },
            "components": [
                {
                    "type": "library",
                    "name": p["name"],
                    "version": p["version"],
                    "purl": p["purl"],
                    "licenses": (
                        [{"license": {"id": p["license"]}}] if p["license"] != "NOASSERTION" else []
                    ),
                }
                for p in packages
            ],
        }
    else:
        safe_proj = "".join(ch if ch.isalnum() or ch in "-._" else "-" for ch in project_name[:80])
        bom = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{safe_proj}-sbom",
            "documentNamespace": f"urn:codeclap:spdx:{uuid.uuid4()}",
            "creationInfo": {
                "created": now_iso,
                "creators": ["Tool: codeclap-sbom-exporter-1.0.0"],
            },
            "packages": [
                {
                    "name": p["name"],
                    "SPDXID": f"SPDXRef-Package-{idx + 1}",
                    "versionInfo": p["version"],
                    "downloadLocation": "NOASSERTION",
                    "licenseDeclared": p["license"],
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": p["purl"],
                        }
                    ],
                }
                for idx, p in enumerate(packages)
            ],
        }

    canonical = json.dumps(bom, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return {
        "format": fmt,
        "manifest_filename": manifest_filename,
        "components_count": len(packages),
        "sha256": digest,
        "sbom": bom,
    }
