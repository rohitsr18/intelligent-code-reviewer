"""DLP-scrubbed, prompt-guarded, IP-attested JSONL dataset builder for Vertex AI Model Garden."""

import hashlib
import json
import re
import uuid
from typing import List, Optional, Set

from app.reviewer.models import LLMReviewOutput
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer
from app.tuning.models import DatasetBuildRequest, DatasetBuildResult

_GCS_URI_RE = re.compile(r"^gs://([a-z0-9][a-z0-9._-]{1,220}[a-z0-9])/([A-Za-z0-9._/-]+\.jsonl)\Z")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")


def validate_gcs_dataset_uri(uri: str, allowed_bucket: Optional[str] = None) -> str:
    """Validates a strict `gs://<bucket>/<path>.jsonl` URI without traversal."""
    if not uri or not isinstance(uri, str):
        raise ValueError("GCS dataset URI must be a non-empty string")
    cleaned = uri.strip()
    m = _GCS_URI_RE.fullmatch(cleaned)
    if not m:
        raise ValueError("GCS dataset URI must match gs://<bucket>/<object>.jsonl")
    bucket, obj_path = m.group(1), m.group(2)
    if ".." in obj_path.split("/") or obj_path.startswith("/"):
        raise ValueError("GCS dataset URI must not contain path traversal segments")
    if allowed_bucket and bucket != allowed_bucket.strip():
        raise ValueError(f"GCS bucket '{bucket}' does not match VERTEX_TUNING_GCS_BUCKET")
    return cleaned


def validate_dataset_sha256(digest: str) -> str:
    if not digest or not _SHA256_RE.fullmatch(digest.strip().lower()):
        raise ValueError("dataset_sha256 must be a 64-character lowercase hex SHA-256 digest")
    return digest.strip().lower()


def build_tuning_dataset(
    request: DatasetBuildRequest,
    *,
    max_examples: int = 5000,
    entropy_threshold: float = 4.5,
) -> DatasetBuildResult:
    """Curates supervised-tuning JSONL strictly enforcing IP attestation, DLP, PromptGuard, and schema validity."""
    if not request.ip_rights_attested:
        raise ValueError(
            "Dataset-level IP rights and consent attestation (ip_rights_attested=true) is required before tuning export."
        )
    if len(request.examples) > max_examples:
        raise ValueError(f"Dataset exceeds VERTEX_TUNING_MAX_EXAMPLES ({max_examples})")

    sanitizer = CodeSanitizer(entropy_threshold=entropy_threshold)
    guard = PromptGuard()

    accepted_lines: List[str] = []
    rejection_reasons: List[str] = []
    seen_hashes: Set[str] = set()
    redactions_applied = 0

    for idx, ex in enumerate(request.examples, start=1):
        if not ex.ip_rights_attested:
            rejection_reasons.append(f"Example {idx}: missing per-example ip_rights_attested")
            continue

        # Block poisoned examples (prompt injection / Trojan Source bidi smuggling)
        if request.exclude_prompt_injection:
            g_in = guard.inspect_and_wrap(code=ex.prompt_code, language=ex.language)
            g_out = guard.inspect_and_wrap(code=ex.expected_review_json, language="json")
            if not g_in.is_safe or not g_out.is_safe:
                flags = sorted(set(g_in.flags + g_out.flags))
                rejection_reasons.append(
                    f"Example {idx}: rejected by PromptGuard ({', '.join(flags)})"
                )
                continue

        # Scrub secrets & PII before training data ever reaches GCS / Vertex AI
        san_in = sanitizer.sanitize(ex.prompt_code)
        san_out = sanitizer.sanitize(ex.expected_review_json)
        redactions_applied += san_in.total_redactions + san_out.total_redactions

        # Validate target JSON conforms strictly to LLMReviewOutput (no server flags or broken JSON)
        try:
            raw_obj = json.loads(san_out.sanitized_code)
            validated = LLMReviewOutput.model_validate(raw_obj)
            canonical_target = validated.model_dump_json(exclude_none=True)
        except Exception:
            rejection_reasons.append(
                f"Example {idx}: expected_review_json failed LLMReviewOutput validation"
            )
            continue

        dedup_key = hashlib.sha256(
            f"{ex.sdk_name.strip().lower()}\0{ex.language.strip().lower()}\0{san_in.sanitized_code.strip()}".encode(
                "utf-8"
            )
        ).hexdigest()
        if dedup_key in seen_hashes:
            rejection_reasons.append(f"Example {idx}: duplicate example skipped")
            continue
        seen_hashes.add(dedup_key)

        user_prompt = (
            f"SDK: {ex.sdk_name.strip()}\n"
            f"Language: {ex.language.strip().lower()}\n"
            f"Review the following code strictly using enterprise SDK conventions:\n"
            f"<untrusted_source_code language=\"{ex.language.strip().lower()}\">\n"
            f"{san_in.sanitized_code}\n"
            f"</untrusted_source_code>"
        )
        record = {
            "contents": [
                {"role": "user", "parts": [{"text": user_prompt}]},
                {"role": "model", "parts": [{"text": canonical_target}]},
            ]
        }
        accepted_lines.append(json.dumps(record, ensure_ascii=True, separators=(",", ":")))

    jsonl_content = ("\n".join(accepted_lines) + "\n") if accepted_lines else ""
    dataset_sha256 = hashlib.sha256(jsonl_content.encode("utf-8")).hexdigest()

    return DatasetBuildResult(
        dataset_id=f"ds-{uuid.uuid4().hex[:12]}",
        dataset_name=request.dataset_name.strip(),
        dataset_sha256=dataset_sha256,
        accepted_count=len(accepted_lines),
        rejected_count=len(rejection_reasons),
        redactions_applied=redactions_applied,
        jsonl_content=jsonl_content,
        rejection_reasons=rejection_reasons,
    )
