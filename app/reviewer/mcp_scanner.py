"""MCP & Agentic Security Scanner — AI-native security gate.

Detects prompt-injection vectors in tool outputs/descriptions, overly permissive MCP tool
scopes, auth/IAP bypasses, unrestricted filesystem/shell execution tools, SSRF in agent
tools, and missing human-in-the-loop confirmation on destructive agent actions.
"""

import re
from typing import List, Optional, Tuple

from pydantic import BaseModel, Field

from app.reviewer.diff_utils import split_lines_lf
from app.reviewer.models import FindingCategory, FindingSeverity, ReviewFinding
from app.security.sanitizer import redact_snippet

_MCP_RULES: Tuple[Tuple[str, FindingSeverity, re.Pattern, str, str], ...] = (
    (
        "MCP-SCOPE-001",
        FindingSeverity.CRITICAL,
        re.compile(
            r"""(?i)(?:allowed_tools|tool_scopes|scopes|permissions)\s*[:=]\s*(?:\[\s*["']\*["']\s*\]|["'](?:\*|tools:\*|fs:\*|shell:\*)["'])"""
        ),
        "Overly Permissive Wildcard MCP Tool Scope",
        "Replace wildcard tool scopes with an explicit least-privilege allowlist.",
    ),
    (
        "MCP-SCOPE-002",
        FindingSeverity.HIGH,
        re.compile(
            r"""(?i)\b(?:allow_all_tools|auto_approve_tools|skip_tool_confirmation)\s*[:=]\s*(?:True|true)\b"""
        ),
        "Unrestricted Agent Tool Auto-Approval Enabled",
        "Require explicit human confirmation or RBAC approval for mutating agent tools.",
    ),
    (
        "MCP-AUTH-001",
        FindingSeverity.CRITICAL,
        re.compile(
            r"""(?i)\b(?:IAP_ENABLED\s*[:=]\s*["']?false|ENABLE_MOCK_AUTH\s*[:=]\s*["']?true|INTERNAL_AUTH_MODE\s*[:=]\s*["']?none)\b"""
        ),
        "Auth / IAP Bypass Configuration in Agent or Service",
        "Fail closed with IAP_ENABLED=true, ENABLE_MOCK_AUTH=false, and INTERNAL_AUTH_MODE=oidc.",
    ),
    (
        "MCP-AUTH-002",
        FindingSeverity.HIGH,
        re.compile(r"""(?i)(?:mcp\.run\(|uvicorn\.run\().*(?:0\.0\.0\.0)"""),
        "Potentially Unauthenticated MCP Server Bound to 0.0.0.0",
        "Bind local MCP servers to 127.0.0.1 or place behind authenticated ingress (IAP/mTLS).",
    ),
    (
        "MCP-INJ-001",
        FindingSeverity.HIGH,
        re.compile(
            r"""(?i)(?:system_prompt|instructions)\s*[:=]\s*(?:f["']|["'][^"']*["']\s*\+).*(?:tool_output|user_input|webpage|fetch|response\.text|readme)"""
        ),
        "Prompt-Injection Vector: Untrusted Content in System Prompt",
        "Isolate untrusted tool/web outputs inside escaped boundary tags via PromptGuard.",
    ),
    (
        "MCP-EXEC-001",
        FindingSeverity.CRITICAL,
        re.compile(
            r"""(?i)(?:subprocess\.(?:run|Popen|call).*shell\s*=\s*True|child_process\.exec\s*\()"""
        ),
        "Unrestricted Shell Execution Exposed in Agent/MCP Path",
        "Disable shell=True, pass argument arrays, and enforce an explicit command allowlist.",
    ),
    (
        "MCP-SSRF-001",
        FindingSeverity.HIGH,
        re.compile(r"""(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)"""),
        "TLS Certificate Verification Disabled in Agent Tool",
        "Re-enable TLS certificate verification to prevent MITM token/tool tampering.",
    ),
    (
        "MCP-FS-001",
        FindingSeverity.HIGH,
        re.compile(r"""(?i)(?:shutil\.rmtree|os\.remove|fs\.unlinkSync|fs\.rmSync)\s*\("""),
        "Destructive Filesystem Operation in Agent/MCP Code",
        "Validate paths against a rooted allowlist (os.path.realpath) and require confirmation.",
    ),
    (
        "MCP-HITL-001",
        FindingSeverity.HIGH,
        re.compile(
            r"""(?i)(?:def\s+(?:delete|transfer|refund|merge|deploy)_[a-z0-9_]*\s*\(|tool_name["']?\s*[:=]\s*["'](?:delete|transfer|refund|merge|deploy))"""
        ),
        "High-Impact Agent Tool — Verify Human-in-the-Loop Gate",
        "Ensure destructive/financial/deploy tools enforce dry_run, RBAC, and human approval.",
    ),
)


class MCPFinding(BaseModel):
    rule_id: str
    severity: FindingSeverity
    title: str
    description: str
    line_start: Optional[int] = None
    suggested_fix: Optional[str] = None


class MCPScanReport(BaseModel):
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    is_safe: bool = True
    findings: List[MCPFinding] = Field(default_factory=list)

    def to_review_findings(self) -> List[ReviewFinding]:
        return [
            ReviewFinding(
                category=FindingCategory.SECURITY,
                severity=f.severity,
                title=f.title,
                description=f.description,
                line_start=f.line_start,
                suggested_fix=f.suggested_fix,
                rule_id=f.rule_id,
            )
            for f in self.findings
        ]


class MCPAgentSecurityScanner:
    """Scans MCP servers, agent tool definitions, and AI orchestration configs."""

    def scan(self, code_or_diff: str, *, filename: Optional[str] = None) -> MCPScanReport:
        del filename
        lines = split_lines_lf(code_or_diff or "")
        findings: List[MCPFinding] = []
        has_hitl_guard = bool(
            re.search(
                r"(?i)\b(?:confirm|dry_run|require_role|human_approval|approval_token)\b",
                code_or_diff or "",
            )
        )

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if stripped.startswith("-") and not stripped.startswith("---"):
                continue
            if stripped.startswith("+") and not stripped.startswith("+++"):
                stripped = stripped[1:].strip()
            if stripped.startswith(("#", "//", "/*", "*")):
                continue

            for rule_id, severity, pat, title, fix in _MCP_RULES:
                if rule_id == "MCP-HITL-001" and has_hitl_guard:
                    continue
                if pat.search(stripped):
                    safe_snip = redact_snippet(stripped[:120]) or stripped[:120]
                    findings.append(
                        MCPFinding(
                            rule_id=rule_id,
                            severity=severity,
                            title=redact_snippet(title) or title,
                            description=f"AI/MCP security risk detected: `{safe_snip}`.",
                            line_start=idx,
                            suggested_fix=fix,
                        )
                    )

        crit_c = sum(1 for f in findings if f.severity == FindingSeverity.CRITICAL)
        high_c = sum(1 for f in findings if f.severity == FindingSeverity.HIGH)
        return MCPScanReport(
            total_findings=len(findings),
            critical_count=crit_c,
            high_count=high_c,
            is_safe=(crit_c == 0 and high_c == 0),
            findings=findings[:40],
        )
