"""Deterministic IaC & Cloud Misconfiguration Scanner (Terraform, Kubernetes, Dockerfile).

Covers high-signal AWS, GCP, Azure, Kubernetes, and container hardening risks with exact
line numbers and zero external binary dependencies.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Pattern, Tuple

_MAX_SCAN_BYTES = 500_000


@dataclass(frozen=True)
class _IaCRule:
    rule_id: str
    platform: str  # aws | gcp | azure | kubernetes | docker | multi
    severity: str  # critical | high | medium | low
    title: str
    message: str
    remediation: str
    pattern: Pattern[str]
    file_kinds: Tuple[str, ...]
    check_block_window: int = 0


_IAC_RULES: Tuple[_IaCRule, ...] = (
    # AWS
    _IaCRule(
        "IAC-AWS-001",
        "aws",
        "critical",
        "Public S3 Bucket ACL",
        "S3 bucket grants public-read or public-read-write access.",
        'Use `acl = "private"` and enable `aws_s3_bucket_public_access_block`.',
        re.compile(r'acl\s*=\s*"public-read(?:-write)?"', re.I),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-AWS-002",
        "aws",
        "critical",
        "Wildcard IAM Policy",
        "IAM policy allows `*` actions on `*` resources.",
        "Restrict IAM `Action` and `Resource` to least-privilege ARNs.",
        re.compile(r'Action"?\s*[:=]\s*\[?\s*"\*"', re.I),
        ("terraform", "json", "yaml"),
    ),
    _IaCRule(
        "IAC-AWS-003",
        "aws",
        "high",
        "Unrestricted Ingress CIDR 0.0.0.0/0",
        "Security group / firewall opens ingress traffic to the entire internet.",
        "Restrict `cidr_blocks` to trusted office/VPN/load-balancer ranges.",
        re.compile(r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"', re.I),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-AWS-004",
        "aws",
        "high",
        "Unencrypted Storage Resource",
        "EBS/RDS/S3 encryption is explicitly disabled.",
        "Set `encrypted = true` / `storage_encrypted = true` with a KMS key.",
        re.compile(r"\b(?:storage_encrypted|encrypted)\s*=\s*false\b", re.I),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-AWS-005",
        "aws",
        "high",
        "Publicly Accessible RDS Instance",
        "RDS database is exposed directly to the public internet.",
        "Set `publicly_accessible = false` and place RDS inside private subnets.",
        re.compile(r"\bpublicly_accessible\s*=\s*true\b", re.I),
        ("terraform",),
    ),
    # GCP
    _IaCRule(
        "IAC-GCP-001",
        "gcp",
        "critical",
        "Public GCP IAM Binding",
        "IAM member `allUsers` or `allAuthenticatedUsers` grants broad public access.",
        "Remove `allUsers`/`allAuthenticatedUsers` and use scoped IAM principals or IAP.",
        re.compile(r'"all(?:Authenticated)?Users"', re.I),
        ("terraform", "yaml", "json"),
    ),
    _IaCRule(
        "IAC-GCP-002",
        "gcp",
        "high",
        "Unrestricted GCP Firewall Source Range",
        "GCP firewall rule accepts ingress from `0.0.0.0/0`.",
        "Restrict `source_ranges` to Google LB/IAP ranges (`35.235.240.0/20`) or internal CIDRs.",
        re.compile(r'source_ranges\s*=\s*\[[^\]]*"0\.0\.0\.0/0"', re.I),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-GCP-003",
        "gcp",
        "high",
        "Cloud SQL Missing SSL Requirement",
        "Cloud SQL instance disables SSL/TLS enforcement.",
        'Set `require_ssl = true` or `ssl_mode = "ENCRYPTED_ONLY"`.',
        re.compile(r"\brequire_ssl\s*=\s*false\b", re.I),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-GCP-004",
        "gcp",
        "medium",
        "Uniform Bucket-Level Access Disabled",
        "GCS bucket disables uniform bucket-level access.",
        "Set `uniform_bucket_level_access = true` for consistent IAM-only permissions.",
        re.compile(r"\buniform_bucket_level_access\s*=\s*false\b", re.I),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-GCP-005",
        "gcp",
        "high",
        "Cloud Run Public Invoker",
        "Cloud Run IAM grants `roles/run.invoker` broadly to public principals.",
        "Gate production services behind Cloud IAP (`--no-allow-unauthenticated`) and explicit service accounts.",
        re.compile(
            r'role\s*=\s*"roles/run\.invoker"[\s\S]{0,160}"all(?:Users|AuthenticatedUsers)"', re.I
        ),
        ("terraform",),
    ),
    # Azure
    _IaCRule(
        "IAC-AZ-001",
        "azure",
        "critical",
        "Azure Storage HTTPS Enforcement Disabled",
        "Storage account allows unencrypted HTTP traffic.",
        "Set `enable_https_traffic_only = true` (or `https_traffic_only_enabled = true`).",
        re.compile(
            r"\b(?:enable_https_traffic_only|https_traffic_only_enabled)\s*=\s*false\b", re.I
        ),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-AZ-002",
        "azure",
        "critical",
        "Public Azure Blob Container",
        "Azure storage container exposes blobs or container metadata publicly.",
        'Set `container_access_type = "private"`.',
        re.compile(r'container_access_type\s*=\s*"(?:blob|container)"', re.I),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-AZ-003",
        "azure",
        "high",
        "Azure Key Vault Purge Protection Disabled",
        "Key Vault allows permanent destruction without purge protection.",
        "Set `purge_protection_enabled = true` and enable soft delete.",
        re.compile(r"\bpurge_protection_enabled\s*=\s*false\b", re.I),
        ("terraform",),
    ),
    _IaCRule(
        "IAC-AZ-004",
        "azure",
        "high",
        "Azure Weak Minimum TLS Version",
        "Resource permits TLS 1.0 or 1.1.",
        'Set `min_tls_version = "TLS1_2"` or higher.',
        re.compile(r'min_tls_version\s*=\s*"TLS1_[01]"', re.I),
        ("terraform",),
    ),
    # Kubernetes
    _IaCRule(
        "IAC-K8S-001",
        "kubernetes",
        "critical",
        "Privileged Kubernetes Container",
        "Container runs with `privileged: true`, granting near-host root access.",
        "Set `securityContext.privileged: false` and drop unneeded capabilities.",
        re.compile(r"^\s*privileged\s*:\s*true\b", re.I),
        ("yaml",),
    ),
    _IaCRule(
        "IAC-K8S-002",
        "kubernetes",
        "high",
        "Host Namespace Sharing Enabled",
        "Pod shares host network, PID, or IPC namespace.",
        "Remove or set `hostNetwork`, `hostPID`, and `hostIPC` to `false`.",
        re.compile(r"^\s*host(?:Network|PID|IPC)\s*:\s*true\b", re.I),
        ("yaml",),
    ),
    _IaCRule(
        "IAC-K8S-003",
        "kubernetes",
        "high",
        "Container Runs As Root",
        "Container explicitly runs as UID 0 or disables `runAsNonRoot`.",
        "Set `runAsNonRoot: true` and a non-zero `runAsUser` (e.g., `10001`).",
        re.compile(r"^\s*(?:runAsNonRoot\s*:\s*false|runAsUser\s*:\s*0)\b", re.I),
        ("yaml",),
    ),
    _IaCRule(
        "IAC-K8S-004",
        "kubernetes",
        "medium",
        "Mutable Container Image Tag",
        "Container image uses `:latest` or omits an explicit immutable tag/digest.",
        "Pin an explicit version tag or `@sha256:` immutable digest.",
        re.compile(r"^\s*(?:-\s+)?image\s*:\s*\S+:latest\b", re.I),
        ("yaml",),
    ),
    _IaCRule(
        "IAC-K8S-005",
        "kubernetes",
        "medium",
        "Privilege Escalation Allowed",
        "Container permits privilege escalation via setuid/setgid binaries.",
        "Set `securityContext.allowPrivilegeEscalation: false`.",
        re.compile(r"^\s*allowPrivilegeEscalation\s*:\s*true\b", re.I),
        ("yaml",),
    ),
    _IaCRule(
        "IAC-K8S-006",
        "kubernetes",
        "medium",
        "Read-Only Root Filesystem Disabled",
        "Container root filesystem is writable at runtime.",
        "Set `securityContext.readOnlyRootFilesystem: true` and mount `emptyDir` for temp paths.",
        re.compile(r"^\s*readOnlyRootFilesystem\s*:\s*false\b", re.I),
        ("yaml",),
    ),
    # Dockerfile
    _IaCRule(
        "IAC-DOC-001",
        "docker",
        "high",
        "Dockerfile Runs As Root",
        "Container explicitly sets `USER root` or `USER 0`.",
        "Switch to a dedicated non-root user (e.g., `USER 10001`).",
        re.compile(r"^\s*USER\s+(?:root|0)\b", re.I),
        ("dockerfile",),
    ),
    _IaCRule(
        "IAC-DOC-002",
        "docker",
        "high",
        "Remote Script Piped to Shell",
        "Dockerfile pipes `curl`/`wget` output directly into a shell.",
        "Download, verify SHA-256 checksum, then execute explicitly.",
        re.compile(r"\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:sh|bash|zsh)\b", re.I),
        ("dockerfile",),
    ),
    _IaCRule(
        "IAC-DOC-003",
        "docker",
        "medium",
        "Floating Base Image Tag",
        "Base image uses `:latest` tag instead of a pinned digest/version.",
        "Pin to an explicit release tag and `@sha256:` digest.",
        re.compile(r"^\s*FROM\s+\S+:latest\b", re.I),
        ("dockerfile",),
    ),
    _IaCRule(
        "IAC-DOC-004",
        "docker",
        "medium",
        "Remote ADD Instruction",
        "`ADD` with a remote URL skips checksum verification and complicates caching.",
        "Use `COPY` for local files or `curl` with explicit SHA-256 check.",
        re.compile(r"^\s*ADD\s+https?://", re.I),
        ("dockerfile",),
    ),
)

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _detect_iac_kind(filename: Optional[str], content: str) -> str:
    fn = (filename or "").strip().lower()
    if fn.endswith((".tf", ".tfvars", ".hcl")):
        return "terraform"
    if fn.endswith("dockerfile") or fn.startswith("dockerfile"):
        return "dockerfile"
    if fn.endswith((".yaml", ".yml")):
        return "yaml"
    if fn.endswith(".json"):
        return "json"
    sample = content[:2000]
    if re.search(r"^\s*(?:resource|provider|module|variable)\s+\"", sample, re.M):
        return "terraform"
    if re.search(r"^\s*FROM\s+\S+", sample, re.M):
        return "dockerfile"
    if re.search(r"^\s*apiVersion\s*:", sample, re.M):
        return "yaml"
    return "unknown"


def scan_iac_content(content: str, *, filename: Optional[str] = None) -> Dict[str, Any]:
    """Scans Terraform, Kubernetes YAML, JSON IAM, or Dockerfile text for cloud misconfigs."""
    bounded = (content or "")[:_MAX_SCAN_BYTES]
    kind = _detect_iac_kind(filename, bounded)
    lines = bounded.splitlines()
    findings: List[Dict[str, Any]] = []

    applicable = [r for r in _IAC_RULES if kind == "unknown" or kind in r.file_kinds]
    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        for rule in applicable:
            if rule.rule_id == "IAC-GCP-005":
                continue
            if rule.pattern.search(raw_line):
                findings.append(
                    {
                        "rule_id": rule.rule_id,
                        "platform": rule.platform,
                        "severity": rule.severity,
                        "title": rule.title,
                        "message": rule.message,
                        "remediation": rule.remediation,
                        "file": filename or "<inline>",
                        "line": lineno,
                        "snippet": stripped[:180],
                    }
                )

    # Structural Terraform check: flag roles/run.invoker ONLY when bound to public principals
    if kind in ("terraform", "unknown"):
        invoker_rule = next((r for r in applicable if r.rule_id == "IAC-GCP-005"), None)
        if invoker_rule is not None:
            for block_m in re.finditer(
                r'resource\s+"google_cloud_run(?:_v2)?_service_iam_(?:member|binding)"\s+"[^"]+"\s*\{([^}]*)\}',
                bounded,
                re.I,
            ):
                body = block_m.group(1)
                if re.search(r'role\s*=\s*"roles/run\.invoker"', body, re.I) and re.search(
                    r'"all(?:Users|AuthenticatedUsers)"', body, re.I
                ):
                    lineno = bounded[: block_m.start()].count("\n") + 1
                    findings.append(
                        {
                            "rule_id": invoker_rule.rule_id,
                            "platform": invoker_rule.platform,
                            "severity": invoker_rule.severity,
                            "title": invoker_rule.title,
                            "message": invoker_rule.message,
                            "remediation": invoker_rule.remediation,
                            "file": filename or "<inline>",
                            "line": lineno,
                            "snippet": body.strip().splitlines()[0][:180] if body.strip() else "",
                        }
                    )

    # Structural Dockerfile check: warn when no USER directive exists
    if kind == "dockerfile" and not any(
        re.match(r"^\s*USER\s+", ln, re.I) for ln in lines if not ln.strip().startswith("#")
    ):
        findings.append(
            {
                "rule_id": "IAC-DOC-005",
                "platform": "docker",
                "severity": "medium",
                "title": "Missing Non-Root USER Directive",
                "message": "Dockerfile does not declare a non-root `USER`; defaults to root.",
                "remediation": "Create a dedicated UID/GID (e.g., 10001) and end with `USER appuser`.",
                "file": filename or "Dockerfile",
                "line": 1,
                "snippet": lines[0].strip()[:180] if lines else "",
            }
        )

    findings.sort(key=lambda f: (-_SEVERITY_ORDER.get(f["severity"], 0), f["line"], f["rule_id"]))
    by_sev: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_plat: Dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_plat[f["platform"]] = by_plat.get(f["platform"], 0) + 1

    return {
        "file": filename or "<inline>",
        "iac_kind": kind,
        "rules_evaluated": len(applicable),
        "total_findings": len(findings),
        "counts_by_severity": by_sev,
        "counts_by_platform": by_plat,
        "findings": findings[:200],
    }


def scan_iac_files(files: List[Dict[str, str]]) -> Dict[str, Any]:
    """Scans multiple IaC/cloud files (up to 50) and returns aggregated cloud misconfig summary."""
    all_findings: List[Dict[str, Any]] = []
    by_sev: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_plat: Dict[str, int] = {}
    for item in files[:50]:
        res = scan_iac_content(
            str(item.get("content") or ""),
            filename=str(item.get("path") or item.get("filename") or "<inline>")[:256],
        )
        all_findings.extend(res["findings"])
        for sev, cnt in res["counts_by_severity"].items():
            by_sev[sev] = by_sev.get(sev, 0) + cnt
        for plat, cnt in res["counts_by_platform"].items():
            by_plat[plat] = by_plat.get(plat, 0) + cnt

    all_findings.sort(key=lambda f: (-_SEVERITY_ORDER.get(f["severity"], 0), f["file"], f["line"]))
    return {
        "files_scanned": min(len(files), 50),
        "total_findings": len(all_findings),
        "counts_by_severity": by_sev,
        "counts_by_platform": by_plat,
        "blocking": by_sev["critical"] > 0 or by_sev["high"] > 0,
        "findings": all_findings[:300],
    }
