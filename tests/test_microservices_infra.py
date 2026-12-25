"""Infrastructure tests for Branch 49: Dockerfile, docker-compose.yml, Terraform, and CD matrix."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVICES = (
    "gateway",
    "security-dlp",
    "static-analysis",
    "review-orchestrator",
    "storage-privacy",
    "analytics-rules",
    "integrations",
    "autofix",
    "tuning-adapters",
)


def test_dockerfile_supports_all_microservices_and_monolith():
    df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG APP_MODULE=app.main:app" in df
    assert "COPY --chown=root:root services/ /app/services/" in df
    assert 'uvicorn \\"${APP_MODULE:-app.main:app}\\"' in df
    assert "http://127.0.0.1:{port}/health/live" in df


def test_docker_compose_enforces_isolation_and_single_public_port():
    dc = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for svc in SERVICES:
        assert f"\n  {svc}:" in dc, f"Missing service {svc} in docker-compose.yml"
    assert "read_only: true" in dc
    assert "no-new-privileges:true" in dc
    assert "ALL" in dc
    assert "INTERNAL_AUTH_MODE: shared_secret" in dc
    assert dc.count("ports:") == 1
    assert '"127.0.0.1:8080:8080"' in dc


def test_terraform_microservices_least_privilege_iam_and_internal_ingress():
    tf = (REPO_ROOT / "terraform" / "microservices.tf").read_text(encoding="utf-8")
    vars_tf = (REPO_ROOT / "terraform" / "variables.tf").read_text(encoding="utf-8")
    assert 'variable "deploy_microservices"' in vars_tf
    for svc in SERVICES:
        assert f"{svc} =" in tf, f"Missing {svc} in terraform/microservices.tf"
    assert "INGRESS_TRAFFIC_INTERNAL_ONLY" in tf
    assert "roles/editor" not in tf
    assert "roles/owner" not in tf
    assert 'value = "oidc"' in tf
    assert "gateway_invokers" in tf
    assert "orchestrator_invokers" in tf
    assert "storage_to_analytics" in tf
    assert "autofix_to_storage" in tf


def test_cd_microservices_matrix_workflow():
    wf = (REPO_ROOT / ".github" / "workflows" / "cd-microservices.yml").read_text(encoding="utf-8")
    assert "fail-fast: false" in wf
    assert "INTERNAL_AUTH_MODE=oidc" in wf
    assert "@sha256:[0-9a-f]{64}$" in wf
    for svc in SERVICES:
        assert f"- service: {svc}" in wf, f"Missing matrix entry for {svc}"
