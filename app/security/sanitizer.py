import math
import re
from typing import Dict, List, Optional, Tuple
from app.security.models import (
    RedactedSecret,
    SanitizationResult,
    SecuritySeverity,
)


def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon entropy (bits per char) to detect high-randomness tokens."""
    if not text:
        return 0.0
    length = len(text)
    counts: Dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _luhn_check(digits: str) -> bool:
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_NON_SECRET_PLACEHOLDER_PREFIXES = (
    "<REDACTED",
    "os.environ",
    "os.getenv",
    "process.env",
    "${",
    "{{",
    "$",
    "env(",
    "YOUR_",
    "REPLACE_",
    "CHANGE_ME",
    "CHANGEME",
    "DUMMY",
    "PLACEHOLDER",
)

_NON_SECRET_LITERALS = {
    "none",
    "null",
    "true",
    "false",
    "undefined",
    "empty",
    "unset",
    "required",
    "optional",
    "string",
}

_SAFE_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "test.com"}


def _is_placeholder(val: str) -> bool:
    stripped = val.strip()
    if not stripped:
        return True
    if "<REDACTED" in stripped:
        return True
    if stripped.lower() in _NON_SECRET_LITERALS:
        return True
    upper = stripped.upper()
    if any(stripped.startswith(p) or upper.startswith(p.upper()) for p in _NON_SECRET_PLACEHOLDER_PREFIXES):
        return True
    return False


class CodeSanitizer:
    """Best-effort pre-LLM secret and PII redaction engine.

    Uses 25+ provider-specific signatures, URI/header/assignment rules, dual
    general + hex Shannon entropy scanning, and structured PII detectors while
    preserving accurate original line numbers across multiline redactions.
    """

    def __init__(
        self,
        entropy_threshold: float = 4.5,
        hex_entropy_threshold: float = 3.4,
        scan_secrets: bool = True,
        scan_pii: bool = True,
    ) -> None:
        self.entropy_threshold = entropy_threshold
        self.hex_entropy_threshold = hex_entropy_threshold
        self.scan_secrets = scan_secrets
        self.scan_pii = scan_pii

        self._secret_patterns: List[Tuple[str, re.Pattern, SecuritySeverity]] = [
            (
                "PRIVATE_KEY",
                re.compile(
                    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
                    r"(?:[\s\S]+?)"
                    r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
                    re.MULTILINE,
                ),
                SecuritySeverity.CRITICAL,
            ),
            (
                "AGE_SECRET_KEY",
                re.compile(r"(?<![A-Za-z0-9])(AGE-SECRET-KEY-1[0-9A-Z]{58})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "AWS_ACCESS_KEY",
                re.compile(r"(?<![A-Za-z0-9])(AKIA[0-9A-Z]{16})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "AWS_SESSION_KEY",
                re.compile(r"(?<![A-Za-z0-9])(ASIA[0-9A-Z]{16})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "GCP_API_KEY",
                re.compile(r"(?<![A-Za-z0-9])(AIza[0-9A-Za-z_-]{32,40})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "GCP_OAUTH_TOKEN",
                re.compile(r"(?<![A-Za-z0-9])(ya29\.[0-9A-Za-z_-]{20,})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "GITHUB_TOKEN",
                re.compile(
                    r"(?<![A-Za-z0-9])(gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,})(?![A-Za-z0-9])"
                ),
                SecuritySeverity.CRITICAL,
            ),
            (
                "OPENAI_API_KEY",
                re.compile(r"(?<![A-Za-z0-9])(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "ANTHROPIC_API_KEY",
                re.compile(r"(?<![A-Za-z0-9])(sk-ant-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "STRIPE_KEY",
                re.compile(r"(?<![A-Za-z0-9])((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}|whsec_[0-9A-Za-z]{20,})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "SENDGRID_KEY",
                re.compile(r"(?<![A-Za-z0-9])(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "TWILIO_API_KEY",
                re.compile(r"(?<![A-Za-z0-9])((?:SK|AC)[0-9a-fA-F]{32})(?![A-Za-z0-9])"),
                SecuritySeverity.HIGH,
            ),
            (
                "SLACK_TOKEN",
                re.compile(r"(?<![A-Za-z0-9])(xox[baprs]-[0-9A-Za-z-]{10,64})(?![A-Za-z0-9])"),
                SecuritySeverity.HIGH,
            ),
            (
                "SLACK_WEBHOOK",
                re.compile(
                    r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)"
                ),
                SecuritySeverity.HIGH,
            ),
            (
                "DISCORD_WEBHOOK",
                re.compile(
                    r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+)"
                ),
                SecuritySeverity.HIGH,
            ),
            (
                "NPM_TOKEN",
                re.compile(r"(?<![A-Za-z0-9])(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "PYPI_TOKEN",
                re.compile(r"(?<![A-Za-z0-9])(pypi-[A-Za-z0-9_-]{40,})(?![A-Za-z0-9])"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "HUGGINGFACE_TOKEN",
                re.compile(r"(?<![A-Za-z0-9])(hf_[A-Za-z0-9]{30,})(?![A-Za-z0-9])"),
                SecuritySeverity.HIGH,
            ),
            (
                "AZURE_STORAGE_KEY",
                re.compile(r"(AccountKey=[A-Za-z0-9+/=]{40,})"),
                SecuritySeverity.CRITICAL,
            ),
            (
                "AZURE_SAS_TOKEN",
                re.compile(r"([?&]sig=[A-Za-z0-9%+/=]{20,})"),
                SecuritySeverity.HIGH,
            ),
            (
                "JWT_TOKEN",
                re.compile(
                    r"(?<![A-Za-z0-9])(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9_-]{10,})(?![A-Za-z0-9])"
                ),
                SecuritySeverity.HIGH,
            ),
        ]

        # Authorization headers (Bearer / Basic / Token)
        self._auth_header_pattern = re.compile(
            r"""(?i)((?:authorization|proxy-authorization)["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+)([A-Za-z0-9._~+/=-]{8,})"""
        )

        # Credentials embedded inside connection URIs (handles passwords with '@' and empty usernames)
        self._db_uri_pattern = re.compile(
            r"""((?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|oracle|s?ftp|https?)://[^/\s:@]*:)([^\s/]+)(@[a-zA-Z0-9_.\-\[\]:]+)""",
            re.IGNORECASE,
        )

        _key_names = (
            r"(?:password|passwd|pass|pwd|secret|api_key|apikey|access_key|auth_key|"
            r"private_key|signing_key|encryption_key|client_secret|token|credential|dsn|conn_str)"
        )
        # Quoted assignments (handles Python/JS/JSON/YAML/Go/etc.)
        self._quoted_assignment_pattern = re.compile(
            rf"""(?i)(["']?(?:[a-zA-Z0-9_]*{_key_names}[a-zA-Z0-9_]*)["']?\s*[:=]\s*["'])([^"'\n\r]{{4,}})(["'])""",
            re.MULTILINE,
        )
        # Unquoted assignments (.env, Dockerfile ENV, YAML, shell export)
        self._unquoted_assignment_pattern = re.compile(
            rf"""(?im)^(\s*(?:export\s+|ENV\s+)?[a-zA-Z0-9_]*{_key_names}[a-zA-Z0-9_]*\s*[:=]\s*)(?!["'])([^\s#;"'<>]{{6,}})"""
        )

        self._email_pattern = re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        )
        self._ipv4_pattern = re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        )
        self._ipv6_pattern = re.compile(
            r"(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![A-Za-z0-9:])|"
            r"(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}(?![A-Za-z0-9:])"
        )
        self._ssn_pattern = re.compile(
            r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"
        )
        self._cc_pattern = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
        self._phone_pattern = re.compile(
            r"(?<!\w)\+(?:[1-9]\d{0,2})[-.\s]?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}(?!\w)"
        )
        # Quoted literals including triple-quotes and template backticks
        self._literal_pattern = re.compile(
            r"""(\"\"\"|'''|\"|'|`)((?!\1)[^\r\n]{16,})\1"""
        )
        self._hex_pattern = re.compile(r"^[0-9a-fA-F]{32,}$")

    def _sub_with_orig_lines(
        self,
        text: str,
        line_map: List[int],
        pattern: re.Pattern,
        repl_fn,
    ) -> Tuple[str, List[int]]:
        """Applies regex substitution while maintaining an exact line -> original_line mapping."""
        if not text:
            return text, line_map

        out_parts: List[str] = []
        new_line_map: List[int] = []
        last_idx = 0
        cur_line = 0  # 0-based index into line_map

        for match in pattern.finditer(text):
            prefix = text[last_idx : match.start()]
            out_parts.append(prefix)
            prefix_nls = prefix.count("\n")
            for _ in range(prefix_nls):
                new_line_map.append(line_map[min(cur_line, len(line_map) - 1)])
                cur_line += 1

            orig_line = line_map[min(cur_line, len(line_map) - 1)] if line_map else 1
            matched_text = match.group(0)
            replacement = repl_fn(match, orig_line)
            out_parts.append(replacement)

            rep_nls = replacement.count("\n")
            for offset in range(rep_nls):
                new_line_map.append(
                    line_map[min(cur_line + offset, len(line_map) - 1)]
                )

            cur_line += matched_text.count("\n")
            last_idx = match.end()

        tail = text[last_idx:]
        out_parts.append(tail)
        tail_nls = tail.count("\n")
        for _ in range(tail_nls + 1):
            new_line_map.append(line_map[min(cur_line, len(line_map) - 1)])
            cur_line += 1

        return "".join(out_parts), new_line_map or line_map

    def sanitize(self, code: str) -> SanitizationResult:
        if not code:
            return SanitizationResult(
                original_line_count=0,
                sanitized_code="",
                redactions=[],
                has_secrets=False,
                has_pii=False,
            )

        original_lines = code.splitlines()
        original_line_count = len(original_lines)
        line_map = list(range(1, code.count("\n") + 2))
        sanitized = code
        redactions: List[RedactedSecret] = []
        has_secrets = False
        has_pii = False
        redaction_counter = 0

        def next_token(kind: str, label: str) -> str:
            nonlocal redaction_counter
            redaction_counter += 1
            return f"<{kind}:{label}:{redaction_counter}>"

        if self.scan_secrets:
            # 1. Provider-specific named secret signatures
            for secret_type, pattern, severity in self._secret_patterns:

                def _replace_named(match: re.Match, orig_line: int, st=secret_type, sv=severity) -> str:
                    nonlocal has_secrets
                    if "<REDACTED" in match.group(0):
                        return match.group(0)
                    has_secrets = True
                    token = next_token("REDACTED_SECRET", st)
                    redactions.append(
                        RedactedSecret(
                            secret_type=st,
                            severity=sv,
                            redaction_token=token,
                            line_number=orig_line,
                        )
                    )
                    return token

                sanitized, line_map = self._sub_with_orig_lines(
                    sanitized, line_map, pattern, _replace_named
                )

            # 2. Authorization headers
            def _replace_auth_hdr(match: re.Match, orig_line: int) -> str:
                nonlocal has_secrets
                if "<REDACTED" in match.group(2):
                    return match.group(0)
                has_secrets = True
                token = next_token("REDACTED_SECRET", "AUTH_HEADER")
                redactions.append(
                    RedactedSecret(
                        secret_type="AUTH_HEADER",
                        severity=SecuritySeverity.CRITICAL,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return f"{match.group(1)}{token}"

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._auth_header_pattern, _replace_auth_hdr
            )

            # 3. Passwords inside DB/service connection URIs
            def _replace_db_pwd(match: re.Match, orig_line: int) -> str:
                nonlocal has_secrets, redaction_counter
                if "<REDACTED" in match.group(2):
                    return match.group(0)
                redaction_counter += 1
                has_secrets = True
                token = f"<REDACTED_DB_PWD:{redaction_counter}>"
                redactions.append(
                    RedactedSecret(
                        secret_type="DATABASE_URI_PASSWORD",
                        severity=SecuritySeverity.CRITICAL,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return f"{match.group(1)}{token}{match.group(3)}"

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._db_uri_pattern, _replace_db_pwd
            )

            # 4. Quoted credential variable assignments
            def _replace_quoted_assign(match: re.Match, orig_line: int) -> str:
                nonlocal has_secrets, redaction_counter
                prefix, val, suffix = match.group(1), match.group(2), match.group(3)
                if _is_placeholder(val):
                    return match.group(0)
                redaction_counter += 1
                has_secrets = True
                token = f"<REDACTED_CREDENTIAL:{redaction_counter}>"
                redactions.append(
                    RedactedSecret(
                        secret_type="ASSIGNED_CREDENTIAL",
                        severity=SecuritySeverity.HIGH,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return f"{prefix}{token}{suffix}"

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._quoted_assignment_pattern, _replace_quoted_assign
            )

            # 5. Unquoted .env / YAML / Dockerfile / shell assignments
            def _replace_unquoted_assign(match: re.Match, orig_line: int) -> str:
                nonlocal has_secrets, redaction_counter
                prefix, val = match.group(1), match.group(2)
                if _is_placeholder(val):
                    return match.group(0)
                redaction_counter += 1
                has_secrets = True
                token = f"<REDACTED_CREDENTIAL:{redaction_counter}>"
                redactions.append(
                    RedactedSecret(
                        secret_type="ASSIGNED_CREDENTIAL",
                        severity=SecuritySeverity.HIGH,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return f"{prefix}{token}"

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._unquoted_assignment_pattern, _replace_unquoted_assign
            )

            # 6. Dual Shannon entropy scan (general + hex) for opaque secrets
            def _replace_entropy(match: re.Match, orig_line: int) -> str:
                nonlocal has_secrets
                quote, candidate = match.group(1), match.group(2)
                if _is_placeholder(candidate) or " " in candidate:
                    return match.group(0)
                if candidate.startswith(("http://", "https://")) and "?" not in candidate:
                    return match.group(0)

                is_hex = bool(self._hex_pattern.match(candidate))
                entropy = calculate_shannon_entropy(candidate)
                threshold = self.hex_entropy_threshold if is_hex else self.entropy_threshold
                if entropy >= threshold:
                    has_secrets = True
                    token = next_token("REDACTED_SECRET", "HIGH_ENTROPY_TOKEN")
                    redactions.append(
                        RedactedSecret(
                            secret_type="HIGH_ENTROPY_TOKEN",
                            severity=SecuritySeverity.HIGH,
                            redaction_token=token,
                            line_number=orig_line,
                        )
                    )
                    return f"{quote}{token}{quote}"
                return match.group(0)

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._literal_pattern, _replace_entropy
            )

        if self.scan_pii:
            # Exact email domain allowlist (prevents myexample.com bypass)
            def _replace_email(match: re.Match, orig_line: int) -> str:
                nonlocal has_pii
                email = match.group(0)
                domain = email.rsplit("@", 1)[-1].lower()
                if domain in _SAFE_EMAIL_DOMAINS:
                    return email
                has_pii = True
                token = next_token("REDACTED_PII", "EMAIL")
                redactions.append(
                    RedactedSecret(
                        secret_type="PII_EMAIL",
                        severity=SecuritySeverity.MEDIUM,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return token

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._email_pattern, _replace_email
            )

            def _replace_ssn(match: re.Match, orig_line: int) -> str:
                nonlocal has_pii
                has_pii = True
                token = next_token("REDACTED_PII", "SSN")
                redactions.append(
                    RedactedSecret(
                        secret_type="PII_SSN",
                        severity=SecuritySeverity.CRITICAL,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return token

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._ssn_pattern, _replace_ssn
            )

            def _replace_cc(match: re.Match, orig_line: int) -> str:
                nonlocal has_pii
                raw = match.group(0)
                digits = re.sub(r"[ -]", "", raw)
                if not (13 <= len(digits) <= 19) or not _luhn_check(digits):
                    return raw
                has_pii = True
                token = next_token("REDACTED_PII", "CREDIT_CARD")
                redactions.append(
                    RedactedSecret(
                        secret_type="PII_CREDIT_CARD",
                        severity=SecuritySeverity.CRITICAL,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return token

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._cc_pattern, _replace_cc
            )

            def _replace_phone(match: re.Match, orig_line: int) -> str:
                nonlocal has_pii
                has_pii = True
                token = next_token("REDACTED_PII", "PHONE")
                redactions.append(
                    RedactedSecret(
                        secret_type="PII_PHONE",
                        severity=SecuritySeverity.MEDIUM,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return token

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._phone_pattern, _replace_phone
            )

            def _replace_ip(match: re.Match, orig_line: int) -> str:
                nonlocal has_pii
                ip = match.group(0)
                if ip.startswith("127.") or ip in ("0.0.0.0", "255.255.255.255", "1.1.1.1", "8.8.8.8"):
                    return ip
                has_pii = True
                token = next_token("REDACTED_PII", "IP")
                redactions.append(
                    RedactedSecret(
                        secret_type="PII_IP_ADDRESS",
                        severity=SecuritySeverity.LOW,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return token

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._ipv4_pattern, _replace_ip
            )

            def _replace_ipv6(match: re.Match, orig_line: int) -> str:
                nonlocal has_pii
                ip = match.group(0)
                if ip in ("::1", "::"):
                    return ip
                has_pii = True
                token = next_token("REDACTED_PII", "IP")
                redactions.append(
                    RedactedSecret(
                        secret_type="PII_IPV6_ADDRESS",
                        severity=SecuritySeverity.LOW,
                        redaction_token=token,
                        line_number=orig_line,
                    )
                )
                return token

            sanitized, line_map = self._sub_with_orig_lines(
                sanitized, line_map, self._ipv6_pattern, _replace_ipv6
            )

        return SanitizationResult(
            original_line_count=original_line_count,
            sanitized_code=sanitized,
            redactions=redactions,
            has_secrets=has_secrets,
            has_pii=has_pii,
        )

    def sanitize_metadata(self, value: Optional[str]) -> Optional[str]:
        """Sanitizes optional metadata fields (context, filename, repo_name, branch)."""
        if value is None or not value:
            return value
        return self.sanitize(value).sanitized_code


def redact_snippet(text: Optional[str]) -> Optional[str]:
    """Convenience helper to guarantee emitted snippets never expose raw secrets/PII."""
    if not text:
        return text
    return CodeSanitizer().sanitize(text).sanitized_code
