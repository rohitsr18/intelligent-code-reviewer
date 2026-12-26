"""Customizable team/repo review prompt profiles protected by PromptGuard."""

import threading
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from pydantic import BaseModel, Field

from app.security.prompt_guard import PromptGuard

_MAX_PROFILES = 200
_prompt_guard = PromptGuard()


class PromptProfileCreate(BaseModel):
    org_id: str = Field(
        default="default", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$"
    )
    name: str = Field(..., min_length=1, max_length=80)
    instructions: str = Field(..., min_length=10, max_length=4000)
    focus_areas: List[str] = Field(default_factory=list, max_length=12)


class PromptProfile(BaseModel):
    profile_id: str
    org_id: str
    name: str
    instructions: str
    focus_areas: List[str] = Field(default_factory=list)
    created_by: str
    created_at: datetime


class PromptProfileStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._profiles: Dict[str, PromptProfile] = {}

    def create(self, req: PromptProfileCreate, *, created_by: str) -> PromptProfile:
        inspection = _prompt_guard.inspect_and_wrap(req.instructions, language="text")
        if inspection.risk_score >= 0.7 or not inspection.is_safe:
            raise ValueError(
                "Prompt profile rejected by PromptGuard due to prompt-injection patterns."
            )
        pid = f"prm-{uuid.uuid4().hex[:10]}"
        safe_focus = [str(f).strip()[:40] for f in req.focus_areas if str(f).strip()][:12]
        profile = PromptProfile(
            profile_id=pid,
            org_id=req.org_id,
            name=req.name.strip(),
            instructions=req.instructions.strip(),
            focus_areas=safe_focus,
            created_by=created_by,
            created_at=datetime.now(timezone.utc),
        )
        with self._lock:
            if len(self._profiles) >= _MAX_PROFILES:
                oldest = next(iter(self._profiles))
                self._profiles.pop(oldest, None)
            self._profiles[pid] = profile
        return profile

    def list_by_org(self, org_id: Optional[str] = None) -> List[PromptProfile]:
        with self._lock:
            items = list(self._profiles.values())
        if org_id:
            items = [p for p in items if p.org_id == org_id]
        return sorted(items, key=lambda p: p.created_at, reverse=True)

    def reset(self) -> None:
        with self._lock:
            self._profiles.clear()


_store: Optional[PromptProfileStore] = None
_store_lock = threading.Lock()


def get_prompt_profile_store() -> PromptProfileStore:
    global _store
    if _store is None:
        with _store_lock:
            if _store is None:
                _store = PromptProfileStore()
    return _store
