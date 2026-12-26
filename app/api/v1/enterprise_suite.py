"""Enterprise platform API routes: IaC/cloud, gates, coverage, complexity, docstrings,
SBOM, Bitbucket/Azure webhooks, suggestions, PR chat, Jira scope, batch auto-fix,
full-repo scan, customizable prompts, dashboards, remediation tracking, and CSV/PDF reports.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from app.analytics.dashboards import (
    EngineeringDashboardStore,
    RemediationCreateRequest,
    RemediationFinding,
    RemediationStatusUpdate,
    ReviewMetricEvent,
    get_dashboard_store,
)
from app.analytics.report_export import export_audit_csv, export_audit_pdf
from app.analytics.sbom import generate_sbom
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser, Role
from app.autofix.batch_fixer import build_batch_autofix_plan
from app.core.config import get_settings
from app.core.rate_limiter import check_api_rate_limit
from app.integrations.azure_devops_client import verify_azure_devops_webhook_token
from app.integrations.bitbucket_client import verify_bitbucket_webhook_signature
from app.integrations.jira_scope import evaluate_jira_scope
from app.integrations.pr_chat import answer_pr_question
from app.integrations.suggestions import format_committable_suggestion
from app.reviewer.complexity_and_smells import (
    analyze_complexity_and_smells,
    generate_bulk_docstrings,
)
from app.reviewer.iac_scanner import scan_iac_files
from app.reviewer.prompt_profiles import (
    PromptProfile,
    PromptProfileCreate,
    PromptProfileStore,
    get_prompt_profile_store,
)
from app.reviewer.quality_gates import evaluate_coverage_report, evaluate_quality_gate
from app.reviewer.repo_analyzer import analyze_repository

router = APIRouter(tags=["Enterprise Platform Suite"])


class FilePayload(BaseModel):
    path: str = Field(..., min_length=1, max_length=256)
    content: str = Field(..., max_length=300_000)


class IaCScanRequest(BaseModel):
    files: List[FilePayload] = Field(..., min_length=1, max_length=50)


class CoverageCheckRequest(BaseModel):
    report_content: str = Field(..., min_length=1, max_length=2_000_000)
    report_format: str = Field(default="auto", pattern=r"^(auto|cobertura|lcov|pytest_json)$")
    changed_lines_by_file: Optional[Dict[str, List[int]]] = None
    min_total_pct: float = Field(default=80.0, ge=0.0, le=100.0)
    min_diff_pct: float = Field(default=80.0, ge=0.0, le=100.0)


class QualityGateRequest(BaseModel):
    review_score: Optional[int] = Field(default=None, ge=0, le=100)
    critical_findings: int = Field(default=0, ge=0)
    high_findings: int = Field(default=0, ge=0)
    secrets_found: int = Field(default=0, ge=0)
    iac_blocking: bool = False
    license_violations: int = Field(default=0, ge=0)
    total_coverage_pct: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    diff_coverage_pct: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    policy: Optional[Dict[str, Any]] = None


class ComplexityRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=500_000)
    language: str = Field(default="python", max_length=32)
    max_cyclomatic: int = Field(default=10, ge=1, le=200)
    max_nesting: int = Field(default=4, ge=1, le=20)
    max_params: int = Field(default=6, ge=1, le=50)
    max_function_lines: int = Field(default=60, ge=5, le=2000)
    custom_rules: Optional[List[Dict[str, str]]] = Field(default=None, max_length=100)


class DocstringRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=500_000)
    language: str = Field(default="python", max_length=32)
    include_private: bool = False


class SBOMRequest(BaseModel):
    manifest_content: str = Field(..., min_length=1, max_length=500_000)
    manifest_filename: str = Field(default="requirements.txt", max_length=128)
    project_name: str = Field(default="codeclap-app", max_length=120)
    sbom_format: str = Field(default="cyclonedx", pattern=r"^(cyclonedx|spdx)$")


class SuggestionRequest(BaseModel):
    provider: str = Field(default="github", pattern=r"^(github|gitlab|bitbucket|azure_devops)$")
    suggested_code: str = Field(..., max_length=20_000)
    explanation: str = Field(default="", max_length=1000)
    lines_above: int = Field(default=0, ge=0, le=50)
    lines_below: int = Field(default=0, ge=0, le=50)


class PRChatRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)
    diff_text: str = Field(default="", max_length=300_000)
    summary: str = Field(default="", max_length=2000)
    file_path: Optional[str] = Field(default=None, max_length=256)
    findings: Optional[List[Dict[str, Any]]] = Field(default=None, max_length=100)


class JiraScopeRequest(BaseModel):
    ticket_key: str = Field(..., min_length=3, max_length=32)
    summary: str = Field(..., min_length=1, max_length=500)
    description: str = Field(default="", max_length=8000)
    acceptance_criteria: Optional[List[str]] = Field(default=None, max_length=50)
    allowed_paths: Optional[List[str]] = Field(default=None, max_length=100)
    changed_files: List[str] = Field(default_factory=list, max_length=200)
    diff_text: str = Field(default="", max_length=300_000)


class MultiFileRequest(BaseModel):
    files: List[FilePayload] = Field(..., min_length=1, max_length=100)


@router.post("/review/scan-iac", dependencies=[Depends(check_api_rate_limit)])
async def scan_iac_endpoint(
    req: IaCScanRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    return scan_iac_files([f.model_dump() for f in req.files])


@router.post("/review/coverage-check", dependencies=[Depends(check_api_rate_limit)])
async def coverage_check_endpoint(
    req: CoverageCheckRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    try:
        return evaluate_coverage_report(
            report_content=req.report_content,
            report_format=req.report_format,
            changed_lines_by_file=req.changed_lines_by_file,
            min_total_pct=req.min_total_pct,
            min_diff_pct=req.min_diff_pct,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/review/quality-gate", dependencies=[Depends(check_api_rate_limit)])
async def quality_gate_endpoint(
    req: QualityGateRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    return evaluate_quality_gate(**req.model_dump())


@router.post("/review/complexity-smells", dependencies=[Depends(check_api_rate_limit)])
async def complexity_smells_endpoint(
    req: ComplexityRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    return analyze_complexity_and_smells(**req.model_dump())


@router.post("/review/generate-docstrings", dependencies=[Depends(check_api_rate_limit)])
async def generate_docstrings_endpoint(
    req: DocstringRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    try:
        return generate_bulk_docstrings(
            req.code, language=req.language, include_private=req.include_private
        )
    except SyntaxError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid Python syntax: {exc.msg}") from exc


@router.post("/review/sbom", dependencies=[Depends(check_api_rate_limit)])
async def sbom_export_endpoint(
    req: SBOMRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    try:
        return generate_sbom(**req.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/review/pr-chat", dependencies=[Depends(check_api_rate_limit)])
async def pr_chat_endpoint(
    req: PRChatRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    return answer_pr_question(**req.model_dump())


@router.post("/review/jira-scope", dependencies=[Depends(check_api_rate_limit)])
async def jira_scope_endpoint(
    req: JiraScopeRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    try:
        return evaluate_jira_scope(**req.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/review/scan-repo", dependencies=[Depends(check_api_rate_limit)])
async def scan_repo_endpoint(
    req: MultiFileRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    return analyze_repository([f.model_dump() for f in req.files])


@router.post("/autofix/batch-plan", dependencies=[Depends(check_api_rate_limit)])
async def batch_autofix_endpoint(
    req: MultiFileRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, Any]:
    return build_batch_autofix_plan([f.model_dump() for f in req.files])


@router.post("/integrations/suggestion", dependencies=[Depends(check_api_rate_limit)])
async def committable_suggestion_endpoint(
    req: SuggestionRequest, user: AuthenticatedUser = Depends(get_current_user)
) -> Dict[str, str]:
    try:
        return format_committable_suggestion(**req.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/integrations/webhooks/bitbucket")
async def bitbucket_webhook(
    request: Request,
    x_hub_signature: Optional[str] = Header(default=None, alias="X-Hub-Signature"),
    x_event_key: Optional[str] = Header(default=None, alias="X-Event-Key"),
) -> Dict[str, Any]:
    settings = get_settings()
    secret = (
        settings.bitbucket_webhook_secret.get_secret_value()
        if settings.bitbucket_webhook_secret
        else ""
    )
    if not settings.bitbucket_integration_enabled or not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Bitbucket integration is disabled or unconfigured.",
        )
    raw = await request.body()
    if not verify_bitbucket_webhook_signature(raw, x_hub_signature, secret):
        raise HTTPException(status_code=401, detail="Invalid Bitbucket webhook signature.")
    return {"provider": "bitbucket", "event": (x_event_key or "")[:64], "status": "accepted"}


@router.post("/integrations/webhooks/azure-devops")
async def azure_devops_webhook(
    request: Request,
    x_azure_token: Optional[str] = Header(default=None, alias="X-Azure-DevOps-Token"),
) -> Dict[str, Any]:
    settings = get_settings()
    secret = (
        settings.azure_devops_webhook_secret.get_secret_value()
        if settings.azure_devops_webhook_secret
        else ""
    )
    if not settings.azure_devops_integration_enabled or not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Azure DevOps integration is disabled or unconfigured.",
        )
    if not verify_azure_devops_webhook_token(x_azure_token, secret):
        raise HTTPException(status_code=401, detail="Invalid Azure DevOps webhook token.")
    return {"provider": "azure_devops", "status": "accepted"}


@router.get("/rules/prompts", dependencies=[Depends(check_api_rate_limit)])
async def list_prompt_profiles(
    org_id: Optional[str] = Query(default=None, max_length=64),
    user: AuthenticatedUser = Depends(get_current_user),
    store: PromptProfileStore = Depends(get_prompt_profile_store),
) -> List[PromptProfile]:
    return store.list_by_org(org_id=org_id)


@router.post(
    "/rules/prompts",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_api_rate_limit)],
)
async def create_prompt_profile(
    req: PromptProfileCreate,
    user: AuthenticatedUser = Depends(get_current_user),
    store: PromptProfileStore = Depends(get_prompt_profile_store),
) -> PromptProfile:
    try:
        return store.create(req, created_by=user.user_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post(
    "/dashboards/events",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_api_rate_limit)],
)
async def record_dashboard_event(
    evt: ReviewMetricEvent,
    user: AuthenticatedUser = Depends(get_current_user),
    store: EngineeringDashboardStore = Depends(get_dashboard_store),
) -> Dict[str, str]:
    store.record_event(evt)
    return {"status": "recorded"}


@router.get("/dashboards/quality", dependencies=[Depends(check_api_rate_limit)])
async def get_quality_dashboard(
    org_id: Optional[str] = Query(default=None, max_length=64),
    repo: Optional[str] = Query(default=None, max_length=160),
    team: Optional[str] = Query(default=None, max_length=64),
    user: AuthenticatedUser = Depends(get_current_user),
    store: EngineeringDashboardStore = Depends(get_dashboard_store),
) -> Dict[str, Any]:
    return store.quality_dashboard(org_id=org_id, repo=repo, team=team)


@router.get("/dashboards/security", dependencies=[Depends(check_api_rate_limit)])
async def get_security_dashboard(
    org_id: Optional[str] = Query(default=None, max_length=64),
    repo: Optional[str] = Query(default=None, max_length=160),
    team: Optional[str] = Query(default=None, max_length=64),
    user: AuthenticatedUser = Depends(get_current_user),
    store: EngineeringDashboardStore = Depends(get_dashboard_store),
) -> Dict[str, Any]:
    return store.security_dashboard(org_id=org_id, repo=repo, team=team)


@router.post(
    "/dashboards/remediation",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_api_rate_limit)],
)
async def create_remediation_finding(
    req: RemediationCreateRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    store: EngineeringDashboardStore = Depends(get_dashboard_store),
) -> RemediationFinding:
    return store.create_finding(req, owner_user_id=user.user_id)


@router.put("/dashboards/remediation/{finding_id}", dependencies=[Depends(check_api_rate_limit)])
async def update_remediation_finding(
    finding_id: str,
    req: RemediationStatusUpdate,
    user: AuthenticatedUser = Depends(get_current_user),
    store: EngineeringDashboardStore = Depends(get_dashboard_store),
) -> RemediationFinding:
    try:
        updated = store.update_finding(
            finding_id,
            req,
            actor_user_id=user.user_id,
            is_admin=(user.role == Role.ADMIN),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(status_code=404, detail="Remediation finding not found.")
    return updated


@router.get("/dashboards/productivity", dependencies=[Depends(check_api_rate_limit)])
async def get_productivity_dashboard(
    org_id: Optional[str] = Query(default=None, max_length=64),
    repo: Optional[str] = Query(default=None, max_length=160),
    team: Optional[str] = Query(default=None, max_length=64),
    user: AuthenticatedUser = Depends(get_current_user),
    store: EngineeringDashboardStore = Depends(get_dashboard_store),
) -> Dict[str, Any]:
    return store.productivity_report(org_id=org_id, repo=repo, team=team)


@router.get("/reports/audit/export", dependencies=[Depends(check_api_rate_limit)])
async def export_audit_report(
    report_format: str = Query(default="csv", alias="format", pattern=r"^(csv|pdf)$"),
    scope: str = Query(default="security", pattern=r"^(security|quality|compliance)$"),
    org_id: Optional[str] = Query(default=None, max_length=64),
    user: AuthenticatedUser = Depends(get_current_user),
    store: EngineeringDashboardStore = Depends(get_dashboard_store),
) -> Response:
    findings = store.list_findings(org_id=org_id)
    qual = store.quality_dashboard(org_id=org_id)
    prod = store.productivity_report(org_id=org_id)

    if report_format == "csv":
        if scope == "quality":
            rows = qual["by_repo"]
            cols = ["repo", "reviews", "avg_score"]
        else:
            rows = [f.model_dump(mode="json") for f in findings]
            cols = [
                "finding_id",
                "org_id",
                "repo",
                "team",
                "category",
                "severity",
                "rule_id",
                "title",
                "status",
                "assignee",
                "created_at",
                "resolved_at",
            ]
        data, sha = export_audit_csv(rows, cols)
        return Response(
            content=data,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="codeclap-{scope}-audit.csv"',
                "X-Content-SHA256": sha,
                "Cache-Control": "no-store",
            },
        )

    lines = [
        f"Scope: {scope.upper()} | Org: {org_id or 'ALL'}",
        f"Reviews Analyzed: {qual['reviews_analyzed']} | Avg Score: {qual['avg_score']}",
        f"Avg Coverage: {qual['avg_coverage_pct']}% | Code Smells: {qual['total_code_smells']} | Complex Fns: {qual['total_complex_functions']}",
        f"PR Cycle Time Avg: {prod['pr_cycle_time_avg_hours']}h | SLA Attainment: {prod['sla_attainment_pct']}%",
        "",
        f"Tracked Security & Policy Findings ({len(findings)}):",
    ]
    for f in findings[:120]:
        lines.append(f"- [{f.severity.upper()}] {f.rule_id} ({f.status}) {f.repo}: {f.title}")
    data, sha = export_audit_pdf(
        title=f"CodeClap {scope.title()} Audit Report",
        subtitle="Advisory security, quality, and compliance snapshot — generated server-side",
        lines=lines,
    )
    return Response(
        content=data,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="codeclap-{scope}-audit.pdf"',
            "X-Content-SHA256": sha,
            "Cache-Control": "no-store",
        },
    )
