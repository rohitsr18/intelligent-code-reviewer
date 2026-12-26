import pytest

from app.core.config import Settings, get_settings


def test_default_settings(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("ENABLE_MOCK_AUTH", raising=False)
    monkeypatch.delenv("RATE_LIMIT_PER_MINUTE", raising=False)
    settings = Settings(_env_file=None)
    assert settings.app_name == "24/7 Intelligent Code Reviewer"
    assert settings.port == 8080
    assert settings.secret_scanning_enabled is True
    assert settings.pii_redaction_enabled is True
    assert settings.prompt_injection_defense_enabled is True
    assert settings.entropy_threshold == 4.5
    assert settings.enable_mock_auth is False
    assert settings.allowed_cors_origins == []
    assert settings.allow_api_key_in_prod is False


def test_get_settings_caching():
    s1 = get_settings()
    s2 = get_settings()
    assert s1 is s2


def test_gemini_api_key_is_secret_str():
    s = Settings(gemini_api_key="super-secret-value")
    assert "super-secret-value" not in repr(s)
    assert "super-secret-value" not in str(s.gemini_api_key)
    assert s.gemini_api_key.get_secret_value() == "super-secret-value"


def test_production_security_validation_fails_closed(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("ENABLE_MOCK_AUTH", raising=False)
    insecure = Settings(
        _env_file=None,
        environment="production",
        iap_enabled=False,
        iap_audience="",
        enable_mock_auth=True,
        allowed_cors_origins=["*"],
        secret_scanning_enabled=False,
        prompt_injection_defense_enabled=False,
        debug=True,
        gemini_api_key="leak-me",
        allow_api_key_in_prod=False,
    )
    with pytest.raises(RuntimeError) as exc:
        insecure.validate_production_security()
    msg = str(exc.value)
    assert "IAP_ENABLED" in msg
    assert "IAP_AUDIENCE" in msg
    assert "ENABLE_MOCK_AUTH" in msg
    assert "ALLOWED_CORS_ORIGINS" in msg
    assert "SECRET_SCANNING_ENABLED" in msg
    assert "PROMPT_INJECTION_DEFENSE_ENABLED" in msg
    assert "debug" in msg
    assert "GEMINI_API_KEY" in msg


def test_production_security_validation_passes_when_hardened(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("ENABLE_MOCK_AUTH", raising=False)
    monkeypatch.delenv("ADMIN_EMAILS", raising=False)
    hardened = Settings(
        _env_file=None,
        environment="production",
        iap_enabled=True,
        iap_audience="/projects/123/global/backendServices/456",
        enable_mock_auth=False,
        allowed_cors_origins=["https://reviewer.example.org"],
        secret_scanning_enabled=True,
        prompt_injection_defense_enabled=True,
        debug=False,
        gemini_api_key=None,
        analytics_pseudonym_key="test-hmac-pepper-secret",
    )
    hardened.validate_production_security()
