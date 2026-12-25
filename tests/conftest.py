import os

# Must be set before importing app.main so Settings() initializes strictly in test mode
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("ENABLE_MOCK_AUTH", "true")
os.environ.setdefault("RATE_LIMIT_PER_MINUTE", "1000")
os.environ.setdefault("ADMIN_EMAILS", '["admin@company.com"]')

import pytest
from httpx import ASGITransport, AsyncClient

from app.auth.iap import reset_jwk_cache
from app.core.rate_limiter import rate_limiter
from app.main import app
from app.reviewer.engine import _global_review_cache
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer


@pytest.fixture(autouse=True)
def _reset_security_state():
    """Keep tests isolated from shared rate-limiter, JWK, and review caches."""
    rate_limiter.reset()
    reset_jwk_cache()
    _global_review_cache.clear()
    yield
    rate_limiter.reset()
    _global_review_cache.clear()


@pytest.fixture
def sanitizer() -> CodeSanitizer:
    return CodeSanitizer()


@pytest.fixture
def prompt_guard() -> PromptGuard:
    return PromptGuard()


@pytest.fixture
async def async_client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
