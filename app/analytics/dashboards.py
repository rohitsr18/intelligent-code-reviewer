"""Thread-safe org/repo/team Quality, Security Remediation & Developer Productivity Dashboards."""

import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from pydantic import BaseModel, Field

_MAX_EVENTS = 5000
_MAX_FINDINGS = 5000
_VALID_LIFECYCLE = frozenset({"open", "triaged", "in_progress", "resolved", "accepted_risk"})


class ReviewMetricEvent(BaseModel):
    org_id: str = Field(default="default", min_length=1, max_length=64)
    repo: str = Field(..., min_length=1, max_length=160)
    team: str = Field(default="platform", min_length=1, max_length=64)
    score: int = Field(..., ge=0, le=100)
    code_smells: int = Field(default=0, ge=0)
    complex_functions: int = Field(default=0, ge=0)
    coverage_pct: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    pr_cycle_hours: Optional[float] = Field(default=None, ge=0.0, le=10_000.0)
    sla_target_hours: float = Field(default=24.0, gt=0.0, le=720.0)
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RemediationCreateRequest(BaseModel):
    org_id: str = Field(default="default", min_length=1, max_length=64)
    repo: str = Field(..., min_length=1, max_length=160)
    team: str = Field(default="platform", min_length=1, max_length=64)
    category: str = Field(default="sast", pattern=r"^(sast|iac|secret|sca|mcp|quality)$")
    severity: str = Field(default="high", pattern=r"^(critical|high|medium|low)$")
    rule_id: str = Field(..., min_length=1, max_length=64)
    title: str = Field(..., min_length=1, max_length=160)
    file_path: Optional[str] = Field(default=None, max_length=256)
    line: Optional[int] = Field(default=None, ge=1)


class RemediationStatusUpdate(BaseModel):
    status: str = Field(..., pattern=r"^(open|triaged|in_progress|resolved|accepted_risk)$")
    assignee: Optional[str] = Field(default=None, max_length=120)
    note: Optional[str] = Field(default=None, max_length=400)


class RemediationFinding(BaseModel):
    finding_id: str
    org_id: str
    repo: str
    team: str
    category: str
    severity: str
    rule_id: str
    title: str
    file_path: Optional[str] = None
    line: Optional[int] = None
    status: str = "open"
    assignee: Optional[str] = None
    note: Optional[str] = None
    owner_user_id: str
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime] = None


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


class EngineeringDashboardStore:
    """Bounded thread-safe analytics store for quality, security remediation, and SLA dashboards."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: Deque[ReviewMetricEvent] = deque(maxlen=_MAX_EVENTS)
        self._findings: Dict[str, RemediationFinding] = {}

    def record_event(self, evt: ReviewMetricEvent) -> None:
        with self._lock:
            self._events.append(evt)

    def create_finding(
        self, req: RemediationCreateRequest, *, owner_user_id: str
    ) -> RemediationFinding:
        now = datetime.now(timezone.utc)
        fid = f"rem-{uuid.uuid4().hex[:10]}"
        rec = RemediationFinding(
            finding_id=fid,
            org_id=req.org_id,
            repo=req.repo,
            team=req.team,
            category=req.category,
            severity=req.severity,
            rule_id=req.rule_id,
            title=req.title,
            file_path=req.file_path,
            line=req.line,
            owner_user_id=owner_user_id,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            if len(self._findings) >= _MAX_FINDINGS:
                oldest = next(iter(self._findings))
                self._findings.pop(oldest, None)
            self._findings[fid] = rec
        return rec

    def update_finding(
        self,
        finding_id: str,
        update: RemediationStatusUpdate,
        *,
        actor_user_id: str,
        is_admin: bool = False,
    ) -> Optional[RemediationFinding]:
        if update.status not in _VALID_LIFECYCLE:
            raise ValueError("Invalid remediation lifecycle status.")
        now = datetime.now(timezone.utc)
        with self._lock:
            existing = self._findings.get(finding_id)
            if existing is None:
                return None
            if not is_admin and existing.owner_user_id != actor_user_id:
                raise PermissionError("You do not have permission to modify this finding.")
            resolved_at = now if update.status in ("resolved", "accepted_risk") else None
            updated = existing.model_copy(
                update={
                    "status": update.status,
                    "assignee": (
                        update.assignee if update.assignee is not None else existing.assignee
                    ),
                    "note": update.note if update.note is not None else existing.note,
                    "updated_at": now,
                    "resolved_at": resolved_at,
                }
            )
            self._findings[finding_id] = updated
            return updated

    def list_findings(
        self,
        *,
        org_id: Optional[str] = None,
        repo: Optional[str] = None,
        team: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[RemediationFinding]:
        with self._lock:
            items = list(self._findings.values())
        if org_id:
            items = [f for f in items if f.org_id == org_id]
        if repo:
            items = [f for f in items if f.repo == repo]
        if team:
            items = [f for f in items if f.team == team]
        if status:
            items = [f for f in items if f.status == status]
        return sorted(items, key=lambda f: f.updated_at, reverse=True)

    def quality_dashboard(
        self,
        *,
        org_id: Optional[str] = None,
        repo: Optional[str] = None,
        team: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            events = list(self._events)
        if org_id:
            events = [e for e in events if e.org_id == org_id]
        if repo:
            events = [e for e in events if e.repo == repo]
        if team:
            events = [e for e in events if e.team == team]

        scores = [float(e.score) for e in events]
        covs = [e.coverage_pct for e in events if e.coverage_pct is not None]
        by_repo: Dict[str, List[int]] = {}
        by_team: Dict[str, List[int]] = {}
        for e in events:
            by_repo.setdefault(e.repo, []).append(e.score)
            by_team.setdefault(e.team, []).append(e.score)

        return {
            "scope": {"org_id": org_id, "repo": repo, "team": team},
            "reviews_analyzed": len(events),
            "avg_score": round(sum(scores) / len(scores), 2) if scores else 0.0,
            "avg_coverage_pct": round(sum(covs) / len(covs), 2) if covs else None,
            "total_code_smells": sum(e.code_smells for e in events),
            "total_complex_functions": sum(e.complex_functions for e in events),
            "by_repo": [
                {"repo": k, "reviews": len(v), "avg_score": round(sum(v) / len(v), 2)}
                for k, v in sorted(by_repo.items())
            ],
            "by_team": [
                {"team": k, "reviews": len(v), "avg_score": round(sum(v) / len(v), 2)}
                for k, v in sorted(by_team.items())
            ],
        }

    def security_dashboard(
        self,
        *,
        org_id: Optional[str] = None,
        repo: Optional[str] = None,
        team: Optional[str] = None,
    ) -> Dict[str, Any]:
        findings = self.list_findings(org_id=org_id, repo=repo, team=team)
        by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        by_cat: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        resolution_hours: List[float] = []

        for f in findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1
            by_status[f.status] = by_status.get(f.status, 0) + 1
            if f.resolved_at is not None:
                delta_h = max(0.0, (f.resolved_at - f.created_at).total_seconds() / 3600.0)
                resolution_hours.append(delta_h)

        return {
            "scope": {"org_id": org_id, "repo": repo, "team": team},
            "total_findings": len(findings),
            "open_findings": sum(by_status.get(st, 0) for st in ("open", "triaged", "in_progress")),
            "resolved_findings": by_status.get("resolved", 0),
            "accepted_risk_findings": by_status.get("accepted_risk", 0),
            "mttr_hours": (
                round(sum(resolution_hours) / len(resolution_hours), 2)
                if resolution_hours
                else None
            ),
            "by_severity": by_sev,
            "by_category": by_cat,
            "by_status": by_status,
            "findings": [f.model_dump(mode="json") for f in findings[:200]],
        }

    def productivity_report(
        self,
        *,
        org_id: Optional[str] = None,
        repo: Optional[str] = None,
        team: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            events = list(self._events)
        if org_id:
            events = [e for e in events if e.org_id == org_id]
        if repo:
            events = [e for e in events if e.repo == repo]
        if team:
            events = [e for e in events if e.team == team]

        cycles = [float(e.pr_cycle_hours) for e in events if e.pr_cycle_hours is not None]
        sla_total = sum(1 for e in events if e.pr_cycle_hours is not None)
        sla_met = sum(
            1
            for e in events
            if e.pr_cycle_hours is not None and e.pr_cycle_hours <= e.sla_target_hours
        )
        return {
            "scope": {"org_id": org_id, "repo": repo, "team": team},
            "total_prs_reviewed": len(events),
            "pr_cycle_time_avg_hours": round(sum(cycles) / len(cycles), 2) if cycles else None,
            "pr_cycle_time_p50_hours": _percentile(cycles, 50.0) if cycles else None,
            "pr_cycle_time_p95_hours": _percentile(cycles, 95.0) if cycles else None,
            "sla_met_count": sla_met,
            "sla_evaluated_count": sla_total,
            "sla_attainment_pct": round((sla_met / sla_total) * 100.0, 2) if sla_total else None,
        }

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self._findings.clear()


_dashboard_store: Optional[EngineeringDashboardStore] = None
_dashboard_lock = threading.Lock()


def get_dashboard_store() -> EngineeringDashboardStore:
    global _dashboard_store
    if _dashboard_store is None:
        with _dashboard_lock:
            if _dashboard_store is None:
                _dashboard_store = EngineeringDashboardStore()
    return _dashboard_store
