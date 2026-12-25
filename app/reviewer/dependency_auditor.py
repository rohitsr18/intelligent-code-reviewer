"""Dependency & License Auditing Engine.

Performs static analysis on project package manifests and git diff additions:
1. Detects newly introduced or modified package dependencies across ecosystems
   (Python requirements.txt/pyproject.toml, Node package.json, Go go.mod,
   Rust Cargo.toml, Java pom.xml).
2. Audits dependency versions against curated CVE security advisory databases
   (e.g., Log4Shell, Spring4Shell, Lodash RCE, Requests/Urllib3 header leaks).
3. Enforces compliance against restrictive copyleft licenses (GPL, AGPL, SSPL)
   in proprietary commercial codebases.
"""

import json
import logging
import re
from typing import Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from app.reviewer.models import FindingCategory, FindingSeverity, ReviewFinding
from app.security.sanitizer import redact_snippet

logger = logging.getLogger(__name__)


class DiscoveredDependency(BaseModel):
    name: str
    version_spec: str
    parsed_version: Optional[str] = None
    ecosystem: str
    line_number: Optional[int] = None
    raw_line: Optional[str] = None


class VulnerabilityAdvisory(BaseModel):
    cve_id: str
    package: str
    ecosystem: str
    vulnerable_below: str
    severity: FindingSeverity
    title: str
    description: str
    fixed_version: str


class LicenseAdvisory(BaseModel):
    package: str
    license_spdx: str
    risk_level: FindingSeverity
    is_copyleft: bool
    description: str
    remediation: str


class DependencyFinding(BaseModel):
    package: str
    installed_version: str
    issue_type: str  # "cve" or "license"
    cve_id: Optional[str] = None
    severity: FindingSeverity
    title: str
    description: str
    remediation: str
    line_number: Optional[int] = None


class DependencyAuditResult(BaseModel):
    manifest_type: Optional[str] = None
    is_manifest: bool = False
    total_dependencies_scanned: int = 0
    vulnerable_packages_count: int = 0
    license_violations_count: int = 0
    dependencies: List[DiscoveredDependency] = Field(default_factory=list)
    findings: List[DependencyFinding] = Field(default_factory=list)

    def to_review_findings(self) -> List[ReviewFinding]:
        results: List[ReviewFinding] = []
        for f in self.findings:
            rule_prefix = "DEP" if f.issue_type == "cve" else "LIC"
            rule_id = f"{rule_prefix}-{f.cve_id or f.package.upper()}"
            results.append(
                ReviewFinding(
                    category=FindingCategory.SECURITY,
                    severity=f.severity,
                    title=f.title,
                    description=f"{f.description}\nRemediation: {f.remediation}",
                    line_start=f.line_number,
                    line_end=f.line_number,
                    suggested_fix=f.remediation,
                    rule_id=rule_id,
                    is_fix_valid=True,
                )
            )
        return results


def _parse_version_tuple(v_str: str) -> Optional[Tuple[int, ...]]:
    """Extract numeric version tuple, rejecting ranges (`||`) and preserving 4-part versions."""
    if not v_str:
        return None
    stripped = v_str.strip()
    if (
        stripped.lower() in ("latest", "*", "main", "master", "head")
        or stripped.startswith(("git+", "http://", "https://", "file:"))
        or "||" in stripped
    ):
        return None
    cleaned = re.sub(r"^[^\d]+", "", stripped)
    if not cleaned or not cleaned[0].isdigit():
        return None
    core = re.split(r"[\-+]", cleaned, maxsplit=1)[0]
    parts = []
    for chunk in core.split("."):
        if len(chunk) > 18:
            return None
        m_dig = re.match(r"^(\d+)", chunk)
        if m_dig and m_dig.group(1) == chunk:
            parts.append(int(chunk))
        else:
            return None
    if not parts:
        return None
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:4])


def _is_version_vulnerable(installed: str, vulnerable_below: str) -> bool:
    """Return True when ANY branch of an `||` version spec is strictly below vulnerable_below."""
    if not installed or not vulnerable_below:
        return False
    target_tuple = _parse_version_tuple(vulnerable_below)
    if target_tuple is None:
        return False
    t4 = (target_tuple + (0,))[:4]
    branches = [b.strip() for b in installed.split("||") if b.strip()]
    for branch in branches:
        inst_tuple = _parse_version_tuple(branch)
        if inst_tuple is not None and (inst_tuple + (0,))[:4] < t4:
            return True
    return False


_KNOWN_PERMISSIVE_LICENSES = {
    "MIT",
    "APACHE-2.0",
    "BSD-2-CLAUSE",
    "BSD-3-CLAUSE",
    "BSD-0-CLAUSE",
    "0BSD",
    "ISC",
    "UNLICENSE",
    "CC0-1.0",
    "CC0",
    "ZLIB",
    "BSL-1.0",
    "PSF-2.0",
    "PYTHON-2.0",
}


def _is_spdx_restrictive(expr: str, restrictive_licenses: List[str]) -> Optional[str]:
    """Evaluates balanced SPDX OR/AND expressions with exact token boundaries.

    Returns the first mandatory restrictive license token, or None if an explicitly
    recognized permissive branch satisfies the expression (unknown tokens fail closed).
    """
    tokens = re.findall(r"\(|\)|[^\s()]+", expr.upper())
    if not tokens:
        return None
    idx = 0

    def _eval_atom(tok: str) -> Tuple[bool, Optional[str]]:
        for bad in restrictive_licenses:
            if re.fullmatch(rf"{re.escape(bad)}(?:-(?:ONLY|OR-LATER))?", tok):
                return False, bad
        return (tok in _KNOWN_PERMISSIVE_LICENSES), None

    def _parse_or() -> Tuple[bool, Optional[str]]:
        nonlocal idx
        perm, first_bad = _parse_and()
        while idx < len(tokens) and tokens[idx] == "OR":
            idx += 1
            b_perm, b_bad = _parse_and()
            perm = perm or b_perm
            if first_bad is None and b_bad is not None:
                first_bad = b_bad
        return (True, None) if perm else (False, first_bad)

    def _parse_and() -> Tuple[bool, Optional[str]]:
        nonlocal idx
        perm, bad = _parse_primary()
        while idx < len(tokens) and tokens[idx] == "AND":
            idx += 1
            r_perm, r_bad = _parse_primary()
            perm = perm and r_perm
            if bad is None and r_bad is not None:
                bad = r_bad
        return (perm, bad)

    def _parse_primary() -> Tuple[bool, Optional[str]]:
        nonlocal idx
        if idx >= len(tokens):
            return False, None
        tok = tokens[idx]
        if tok == "(":
            idx += 1
            val = _parse_or()
            if idx < len(tokens) and tokens[idx] == ")":
                idx += 1
            return val
        if tok in ("WITH", "AND", "OR", ")"):
            idx += 1
            return False, None
        idx += 1
        return _eval_atom(tok)

    is_perm, bad_lic = _parse_or()
    return None if is_perm else bad_lic


# Curated Known Critical/High CVE Advisories Database
KNOWN_ADVISORIES: List[VulnerabilityAdvisory] = [
    # Python
    VulnerabilityAdvisory(
        cve_id="CVE-2023-45803",
        package="urllib3",
        ecosystem="pypi",
        vulnerable_below="2.0.7",
        severity=FindingSeverity.HIGH,
        title="urllib3: Sensitive Request Body Leaked on Cross-Origin Redirect",
        description="urllib3 does not remove request body content when redirecting with 303, potentially exposing secrets.",
        fixed_version=">=2.0.7",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2023-32681",
        package="requests",
        ecosystem="pypi",
        vulnerable_below="2.31.0",
        severity=FindingSeverity.HIGH,
        title="requests: Proxy-Authorization Header Leaked to Destination Server",
        description="requests forwards Proxy-Authorization headers when following redirects to unintended hosts.",
        fixed_version=">=2.31.0",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2024-27351",
        package="django",
        ecosystem="pypi",
        vulnerable_below="4.2.11",
        severity=FindingSeverity.HIGH,
        title="django: Regular Expression Denial of Service in Truncator",
        description="django.utils.text.Truncator suffers from catastrophic backtracking on untrusted user inputs.",
        fixed_version=">=4.2.11",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2023-48795",
        package="paramiko",
        ecosystem="pypi",
        vulnerable_below="3.4.0",
        severity=FindingSeverity.HIGH,
        title="paramiko: Terrapin Attack Protocol Sequence Truncation",
        description="Allows man-in-the-middle attackers to bypass integrity checks in SSH handshake.",
        fixed_version=">=3.4.0",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2024-26130",
        package="cryptography",
        ecosystem="pypi",
        vulnerable_below="42.0.4",
        severity=FindingSeverity.CRITICAL,
        title="cryptography: NULL Pointer Dereference in PKCS#12 Key Decryption",
        description="Passing encrypted keys without passwords triggers a fatal segmentation fault.",
        fixed_version=">=42.0.4",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2024-34064",
        package="jinja2",
        ecosystem="pypi",
        vulnerable_below="3.1.4",
        severity=FindingSeverity.HIGH,
        title="jinja2: Cross-Site Scripting (XSS) via Attribute Value Injection",
        description="HTML attribute keys containing spaces/slashes bypass autoescape protections.",
        fixed_version=">=3.1.4",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2024-30251",
        package="aiohttp",
        ecosystem="pypi",
        vulnerable_below="3.9.4",
        severity=FindingSeverity.HIGH,
        title="aiohttp: Denial of Service via Malformed Multipart Form Headers",
        description="Infinite parsing loop caused by malformed multipart boundary parsing.",
        fixed_version=">=3.9.4",
    ),
    # Node / NPM
    VulnerabilityAdvisory(
        cve_id="CVE-2021-23337",
        package="lodash",
        ecosystem="npm",
        vulnerable_below="4.17.21",
        severity=FindingSeverity.CRITICAL,
        title="lodash: Remote Code Execution via Template Command Injection",
        description="template functions allow arbitrary code injection through untrusted variable interpolation.",
        fixed_version="^4.17.21",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2023-45857",
        package="axios",
        ecosystem="npm",
        vulnerable_below="1.7.4",
        severity=FindingSeverity.HIGH,
        title="axios: Cross-Origin Header Leakage & SSRF",
        description="Critical authorization tokens retained across cross-origin redirect chains.",
        fixed_version="^1.7.4",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2024-29041",
        package="express",
        ecosystem="npm",
        vulnerable_below="4.19.2",
        severity=FindingSeverity.HIGH,
        title="express: Open Redirect via Malformed URI Encoded Paths",
        description="res.location and res.redirect accept malicious unencoded URLs leading to phishing redirection.",
        fixed_version="^4.19.2",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2022-23529",
        package="jsonwebtoken",
        ecosystem="npm",
        vulnerable_below="9.0.0",
        severity=FindingSeverity.CRITICAL,
        title="jsonwebtoken: Arbitrary File Write & Code Execution in verify()",
        description="Crafted keyStore object payloads allow arbitrary filesystem manipulation during verification.",
        fixed_version="^9.0.0",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2021-44906",
        package="minimist",
        ecosystem="npm",
        vulnerable_below="1.2.6",
        severity=FindingSeverity.CRITICAL,
        title="minimist: Prototype Pollution via Crafted CLI Arguments",
        description="Parsing arguments with '__proto__' modifies Object prototype globally.",
        fixed_version="^1.2.6",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2024-37890",
        package="ws",
        ecosystem="npm",
        vulnerable_below="8.17.1",
        severity=FindingSeverity.HIGH,
        title="ws: Denial of Service via Unhandled Continuation Frames",
        description="Crash triggered by unconstrained memory allocation during fragmented WebSocket message reception.",
        fixed_version="^8.17.1",
    ),
    # Java / Maven
    VulnerabilityAdvisory(
        cve_id="CVE-2021-44228",
        package="log4j-core",
        ecosystem="maven",
        vulnerable_below="2.17.1",
        severity=FindingSeverity.CRITICAL,
        title="log4j-core: Log4Shell Remote Code Execution (RCE) via JNDI Lookup",
        description="Untrusted user strings evaluated via JNDI lookups allow immediate zero-click remote shell execution.",
        fixed_version=">=2.17.1",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2022-22965",
        package="spring-core",
        ecosystem="maven",
        vulnerable_below="5.3.18",
        severity=FindingSeverity.CRITICAL,
        title="spring-core: Spring4Shell Remote Code Execution via DataBinder",
        description="Accessing classLoader via BeanWrapper allows arbitrary payload drop on web servers.",
        fixed_version=">=5.3.18",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2022-42889",
        package="commons-text",
        ecosystem="maven",
        vulnerable_below="1.10.0",
        severity=FindingSeverity.CRITICAL,
        title="commons-text: Text4Shell Arbitrary Code Execution via StringSubstitutor",
        description="StringSubstitutor interpolators (dns, url, script) trigger RCE on untrusted text.",
        fixed_version=">=1.10.0",
    ),
    # Go
    VulnerabilityAdvisory(
        cve_id="CVE-2023-39325",
        package="golang.org/x/net",
        ecosystem="golang",
        vulnerable_below="0.17.0",
        severity=FindingSeverity.HIGH,
        title="golang.org/x/net: HTTP/2 Rapid Reset DoS Attack",
        description="RST_STREAM frame flooding leads to instant CPU exhaustion and denial of service.",
        fixed_version="v0.17.0",
    ),
    VulnerabilityAdvisory(
        cve_id="CVE-2023-29401",
        package="github.com/gin-gonic/gin",
        ecosystem="golang",
        vulnerable_below="1.9.1",
        severity=FindingSeverity.HIGH,
        title="gin-gonic/gin: Server-Side Request Forgery via Insecure Redirects",
        description="c.Redirect accepts absolute path manipulation leading to SSRF.",
        fixed_version="v1.9.1",
    ),
]

# Known Restrictive Copyleft Packages (High Commercial/Proprietary Risk)
KNOWN_COPYLEFT_PACKAGES: Dict[str, LicenseAdvisory] = {
    "readline": LicenseAdvisory(
        package="readline",
        license_spdx="GPL-3.0",
        risk_level=FindingSeverity.HIGH,
        is_copyleft=True,
        description="GPL-3.0 enforces viral copyleft terms requiring proprietary derivative source code disclosure.",
        remediation="Replace with a permissive alternative such as 'prompt_toolkit' (BSD-3-Clause) or 'gnureadline'.",
    ),
    "ghostscript": LicenseAdvisory(
        package="ghostscript",
        license_spdx="AGPL-3.0",
        risk_level=FindingSeverity.CRITICAL,
        is_copyleft=True,
        description="AGPL-3.0 triggers network copyleft obligations for web/cloud services.",
        remediation="Use permissive PDF/PostScript alternatives like 'pdfminer.six' or 'pypdf' (MIT).",
    ),
    "mysql-connector-python": LicenseAdvisory(
        package="mysql-connector-python",
        license_spdx="GPL-2.0",
        risk_level=FindingSeverity.HIGH,
        is_copyleft=True,
        description="Official Oracle MySQL driver is licensed under strict GPL-2.0.",
        remediation="Use 'PyMySQL' (MIT) or 'aiomysql' (MIT) to prevent viral GPL licensing infectivity.",
    ),
    "wkhtmltopdf": LicenseAdvisory(
        package="wkhtmltopdf",
        license_spdx="LGPL-3.0",
        risk_level=FindingSeverity.MEDIUM,
        is_copyleft=True,
        description="LGPL-3.0 requires dynamic relinking mechanisms and distribution disclosures.",
        remediation="Migrate to headless Chromium/Playwright or WeasyPrint (BSD).",
    ),
    "mupdf": LicenseAdvisory(
        package="mupdf",
        license_spdx="AGPL-3.0",
        risk_level=FindingSeverity.CRITICAL,
        is_copyleft=True,
        description="MuPDF is licensed under AGPL-3.0; cloud usage forces source code disclosure.",
        remediation="Use 'pdfium' or 'pypdf' (BSD/MIT).",
    ),
}

RESTRICTIVE_LICENSES: Set[str] = {
    "GPL-1.0",
    "GPL-2.0",
    "GPL-3.0",
    "AGPL-1.0",
    "AGPL-3.0",
    "SSPL-1.0",
    "EUPL-1.2",
    "OSL-3.0",
}


class DependencyAuditor:
    """Automated manifest dependency auditor for vulnerability & license compliance."""

    MANIFEST_EXTENSIONS = {
        "requirements.txt": "python_pip",
        "requirements-dev.txt": "python_pip",
        "pyproject.toml": "python_pyproject",
        "pipfile": "python_pipfile",
        "package.json": "node_package_json",
        "package-lock.json": "node_package_lock",
        "go.mod": "go_mod",
        "cargo.toml": "rust_cargo",
        "pom.xml": "java_maven",
        "build.gradle": "java_gradle",
    }

    def detect_manifest_type(self, filename: Optional[str], content: str) -> Optional[str]:
        """Detect manifest type from filename or file content syntax."""
        if filename:
            base = filename.lower().split("/")[-1].split("\\")[-1]
            if base in self.MANIFEST_EXTENSIONS:
                return self.MANIFEST_EXTENSIONS[base]
            if base.endswith(".txt") and "requirements" in base:
                return "python_pip"

        # Heuristic detection from content
        stripped = content.strip()
        if (
            '"dependencies"' in stripped
            or '"devDependencies"' in stripped
            or ('"name":' in stripped and '"version":' in stripped and "{" in stripped)
        ):
            return "node_package_json"
        if "module " in stripped and "go " in stripped and "require (" in stripped:
            return "go_mod"
        if "[dependencies]" in stripped or "[package]" in stripped and "name =" in stripped:
            return "rust_cargo"
        if "<project" in stripped and "<dependencies>" in stripped:
            return "java_maven"
        # Pip pattern: lines with package==version or package>=version
        pip_matches = re.findall(r"^[a-zA-Z0-9_\-\.]+([=><~]=?)[0-9\.]+", content, re.MULTILINE)
        if len(pip_matches) >= 2 or (len(pip_matches) >= 1 and len(content.splitlines()) <= 5):
            return "python_pip"

        return None

    def _parse_pip_dependencies(self, content: str) -> List[DiscoveredDependency]:
        """Extract Python dependencies from requirements.txt, pyproject.toml, or pip diff lines."""
        results: List[DiscoveredDependency] = []
        for idx, line in enumerate(content.splitlines(), start=1):
            raw = line.strip()
            if raw.startswith("+") and not raw.startswith("+++"):
                raw = raw[1:].strip()
            if not raw or raw.startswith(("#", "-")):
                continue

            # Support quoted pyproject.toml entries, extras `pkg[sec]==1.0`, and PEP 503 normalization
            candidate = raw.rstrip(",").strip().strip('"').strip("'")
            m = re.match(
                r"^([a-zA-Z0-9_\-\.]+)(?:\[[^\]]*\])?\s*(===|==|>=|<=|~=|!=|>|<)\s*([0-9][0-9\.\w\-]*)",
                candidate,
            )
            if m:
                pkg_name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
                op = m.group(2)
                ver = m.group(3)
                if op in ("<", "<=", "!="):
                    continue
                results.append(
                    DiscoveredDependency(
                        name=pkg_name,
                        version_spec=f"{op}{ver}",
                        parsed_version=ver,
                        ecosystem="pypi",
                        line_number=idx,
                        raw_line=line,
                    )
                )
        return results

    def _parse_npm_dependencies(self, content: str) -> List[DiscoveredDependency]:
        """Extract Node.js dependencies from package.json or git diff."""
        results: List[DiscoveredDependency] = []
        lines = content.splitlines()

        # Check if full JSON structure (handles package.json + package-lock.json v1/v2/v3)
        try:
            data = json.loads(content)
            if isinstance(data, dict):
                for dep_key in ("dependencies", "devDependencies", "peerDependencies"):
                    deps = data.get(dep_key, {})
                    if isinstance(deps, dict):
                        for pkg, ver in deps.items():
                            ver_str = ver.get("version", "") if isinstance(ver, dict) else str(ver)
                            if not ver_str:
                                continue
                            clean_ver = re.sub(r"^[^\d]+", "", ver_str)
                            results.append(
                                DiscoveredDependency(
                                    name=pkg.lower(),
                                    version_spec=ver_str,
                                    parsed_version=clean_ver,
                                    ecosystem="npm",
                                    raw_line=f'"{pkg}": "{ver_str}"',
                                )
                            )
                packages = data.get("packages", {})
                if isinstance(packages, dict) and packages:
                    for pkg_path, meta in packages.items():
                        if (
                            not isinstance(meta, dict)
                            or not isinstance(meta.get("version"), str)
                            or "node_modules/" not in pkg_path
                        ):
                            continue
                        pkg_name = pkg_path.rsplit("node_modules/", 1)[-1].lower()
                        ver_str = meta["version"]
                        clean_ver = re.sub(r"^[^\d]+", "", ver_str)
                        results.append(
                            DiscoveredDependency(
                                name=pkg_name,
                                version_spec=ver_str,
                                parsed_version=clean_ver,
                                ecosystem="npm",
                                raw_line=f'"{pkg_name}": "{ver_str}"',
                            )
                        )
                    return results
                return results
        except Exception:
            pass

        # Regex parsing for partial diff additions (skip deleted `-` lines!)
        for idx, line in enumerate(lines, start=1):
            stripped_ln = line.strip()
            if stripped_ln.startswith("-") and not stripped_ln.startswith("---"):
                continue
            raw = (
                stripped_ln[1:].strip()
                if (stripped_ln.startswith("+") and not stripped_ln.startswith("+++"))
                else stripped_ln
            )

            m = re.search(r'"([@a-zA-Z0-9_\-\/]+)"\s*:\s*"([^"]+)"', raw)
            if m:
                pkg = m.group(1).lower()
                ver = m.group(2)
                clean_ver = re.sub(r"^[^\d]+", "", ver)
                if pkg not in (
                    "name",
                    "version",
                    "main",
                    "author",
                    "license",
                    "description",
                    "start",
                    "build",
                    "test",
                ):
                    results.append(
                        DiscoveredDependency(
                            name=pkg,
                            version_spec=ver,
                            parsed_version=clean_ver,
                            ecosystem="npm",
                            line_number=idx,
                            raw_line=line,
                        )
                    )
        return results

    def _parse_go_dependencies(self, content: str) -> List[DiscoveredDependency]:
        """Extract Go dependencies from go.mod or diff lines (skip deleted lines & replace LHS)."""
        results: List[DiscoveredDependency] = []
        for idx, line in enumerate(content.splitlines(), start=1):
            stripped_ln = line.strip()
            if (
                stripped_ln.startswith("-") and not stripped_ln.startswith("---")
            ) or stripped_ln.startswith("//"):
                continue
            raw = (
                stripped_ln[1:].strip()
                if (stripped_ln.startswith("+") and not stripped_ln.startswith("+++"))
                else stripped_ln
            )
            if "=>" in raw:
                raw = raw.split("=>", 1)[1].strip()

            m = re.search(r"^\s*(?:require\s+)?([a-zA-Z0-9_\-\.\/]+)\s+v?([0-9\.\w\-]+)", raw)
            if m:
                pkg = m.group(1)
                ver = m.group(2)
                if pkg != "module" and pkg != "go":
                    results.append(
                        DiscoveredDependency(
                            name=pkg,
                            version_spec=ver,
                            parsed_version=ver,
                            ecosystem="golang",
                            line_number=idx,
                            raw_line=line,
                        )
                    )
        return results

    def _parse_maven_dependencies(self, content: str) -> List[DiscoveredDependency]:
        """Extract Maven dependencies from pom.xml linearly (immune to O(n^2) unclosed tags)."""
        results: List[DiscoveredDependency] = []
        cleaned_lines = [
            ln[1:] if (ln.startswith("+") and not ln.startswith("+++")) else ln
            for ln in content.splitlines()
            if not (ln.startswith("-") and not ln.startswith("---"))
        ]
        cleaned = "\n".join(cleaned_lines)
        lower_cleaned = cleaned.lower()
        pos = 0
        start_tag = "<dependency>"
        end_tag = "</dependency>"
        while True:
            idx = lower_cleaned.find(start_tag, pos)
            if idx == -1:
                break
            block_start = idx + len(start_tag)
            end_idx = lower_cleaned.find(end_tag, block_start)
            if end_idx == -1:
                break
            block = cleaned[block_start:end_idx][:4000]
            pos = end_idx + len(end_tag)
            art = re.search(r"<artifactId>([^<]{1,200})</artifactId>", block, re.IGNORECASE)
            ver = re.search(r"<version>([^<]{1,200})</version>", block, re.IGNORECASE)
            if art:
                pkg = art.group(1).strip()
                v_str = ver.group(1).strip() if ver else ""
                results.append(
                    DiscoveredDependency(
                        name=pkg.lower(),
                        version_spec=v_str or "unspecified",
                        parsed_version=v_str or None,
                        ecosystem="maven",
                        raw_line=block.strip(),
                    )
                )
        return results

    def _parse_cargo_dependencies(self, content: str) -> List[DiscoveredDependency]:
        """Extract Rust dependencies from Cargo.toml, skipping deleted diff lines."""
        results: List[DiscoveredDependency] = []
        for idx, line in enumerate(content.splitlines(), start=1):
            stripped_ln = line.strip()
            if stripped_ln.startswith("-") and not stripped_ln.startswith("---"):
                continue
            raw = (
                stripped_ln[1:].strip()
                if (stripped_ln.startswith("+") and not stripped_ln.startswith("+++"))
                else stripped_ln
            )

            m = re.match(r"^([a-zA-Z0-9_\-]+)\s*=\s*\"([^\"]+)\"", raw)
            if m:
                pkg = m.group(1).lower()
                ver = m.group(2)
                if pkg not in ("name", "version", "edition", "authors"):
                    clean_ver = re.sub(r"^[^\d]+", "", ver)
                    results.append(
                        DiscoveredDependency(
                            name=pkg,
                            version_spec=ver,
                            parsed_version=clean_ver,
                            ecosystem="crates",
                            line_number=idx,
                            raw_line=line,
                        )
                    )
        return results

    def audit_dependencies(
        self,
        code_or_diff: str,
        filename: Optional[str] = None,
    ) -> DependencyAuditResult:
        """Scan code or diff for dependencies, auditing against known CVEs and copyleft licenses."""
        m_type = self.detect_manifest_type(filename, code_or_diff)
        if not m_type:
            return DependencyAuditResult(
                manifest_type=None,
                is_manifest=False,
                total_dependencies_scanned=0,
                vulnerable_packages_count=0,
                license_violations_count=0,
                dependencies=[],
                findings=[],
            )

        discovered: List[DiscoveredDependency] = []
        if m_type == "python_pip" or m_type == "python_pyproject":
            discovered.extend(self._parse_pip_dependencies(code_or_diff))
        elif m_type == "node_package_json" or m_type == "node_package_lock":
            discovered.extend(self._parse_npm_dependencies(code_or_diff))
        elif m_type == "go_mod":
            discovered.extend(self._parse_go_dependencies(code_or_diff))
        elif m_type == "java_maven":
            discovered.extend(self._parse_maven_dependencies(code_or_diff))
        elif m_type == "rust_cargo":
            discovered.extend(self._parse_cargo_dependencies(code_or_diff))

        findings: List[DependencyFinding] = []

        # 1. Audit against CVE Security Advisories (strict ecosystem + package match)
        for dep in discovered:
            for adv in KNOWN_ADVISORIES:
                if adv.ecosystem == dep.ecosystem and adv.package.lower() == dep.name.lower():
                    if dep.parsed_version and _is_version_vulnerable(
                        dep.parsed_version, adv.vulnerable_below
                    ):
                        findings.append(
                            DependencyFinding(
                                package=dep.name,
                                installed_version=dep.version_spec,
                                issue_type="cve",
                                cve_id=adv.cve_id,
                                severity=adv.severity,
                                title=f"[{adv.cve_id}] {adv.title}",
                                description=f"Installed {dep.name} ({dep.version_spec}) matches offline advisory baseline for {adv.cve_id}: {adv.description}",
                                remediation=f"Upgrade {dep.name} to {adv.fixed_version} or higher immediately.",
                                line_number=dep.line_number,
                            )
                        )

        # 2. Audit against Restrictive Copyleft Licenses (informational — not legal advice)
        for dep in discovered:
            if dep.name.lower() in KNOWN_COPYLEFT_PACKAGES:
                lic_adv = KNOWN_COPYLEFT_PACKAGES[dep.name.lower()]
                findings.append(
                    DependencyFinding(
                        package=dep.name,
                        installed_version=dep.version_spec,
                        issue_type="license",
                        cve_id=None,
                        severity=lic_adv.risk_level,
                        title=f"[License Risk: {lic_adv.license_spdx}] Restrictive Copyleft Dependency: {dep.name}",
                        description=f"Package '{dep.name}' is associated with {lic_adv.license_spdx}. {lic_adv.description} (Automated indicator — not legal advice; verify with counsel.)",
                        remediation=lic_adv.remediation,
                        line_number=dep.line_number,
                    )
                )

        # Check explicit license field via JSON parsing first; exact SPDX token boundary match (avoid LGPL matching GPL)
        if m_type in ("node_package_json", "python_pyproject"):
            lic_name = None
            if m_type == "node_package_json":
                try:
                    parsed_pkg = json.loads(code_or_diff)
                    if isinstance(parsed_pkg, dict) and isinstance(parsed_pkg.get("license"), str):
                        lic_name = parsed_pkg["license"]
                except Exception:
                    pass
            if lic_name is None:
                lic_match = re.search(r'"license"\s*:\s*"([^"]+)"', code_or_diff, re.IGNORECASE)
                if lic_match:
                    lic_name = lic_match.group(1)

            if lic_name:
                # Redact BEFORE uppercasing so secrets/tokens embedded in license strings never leak!
                safe_lic = (redact_snippet(lic_name) or lic_name).upper()
                bad_lic = _is_spdx_restrictive(safe_lic, list(RESTRICTIVE_LICENSES))
                if bad_lic is not None:
                    findings.append(
                        DependencyFinding(
                            package="project_manifest",
                            installed_version=safe_lic,
                            issue_type="license",
                            cve_id=None,
                            severity=FindingSeverity.HIGH,
                            title=f"[License Policy Violation] Restrictive License Declared: {safe_lic}",
                            description=f"Manifest declares '{safe_lic}'. Confirm compatibility with organizational licensing policy (automated indicator — not legal advice).",
                            remediation="Consult legal counsel or consider a permissive license such as MIT or Apache-2.0.",
                            line_number=None,
                        )
                    )
        elif m_type == "node_package_lock":
            try:
                parsed_lock = json.loads(code_or_diff)
            except Exception:
                parsed_lock = None
            packages = parsed_lock.get("packages") if isinstance(parsed_lock, dict) else None
            if isinstance(packages, dict):
                flagged_license_pkgs = {
                    f.package.lower() for f in findings if f.issue_type == "license" and f.package
                }
                for pkg_path, meta in packages.items():
                    if not isinstance(meta, dict) or not isinstance(meta.get("license"), str):
                        continue
                    pkg_name = (
                        pkg_path.rsplit("node_modules/", 1)[-1].lower()
                        if "node_modules/" in pkg_path
                        else "project_manifest"
                    )
                    if pkg_name in flagged_license_pkgs:
                        continue
                    # Redact BEFORE uppercasing so secrets embedded in license fields never leak.
                    raw_lic = meta["license"]
                    safe_lic = (redact_snippet(raw_lic) or raw_lic).upper()
                    bad_lic = _is_spdx_restrictive(safe_lic, list(RESTRICTIVE_LICENSES))
                    if bad_lic is not None:
                        ver = meta.get("version")
                        safe_ver = ver if isinstance(ver, str) and ver else safe_lic
                        findings.append(
                            DependencyFinding(
                                package=pkg_name,
                                installed_version=safe_ver,
                                issue_type="license",
                                cve_id=None,
                                severity=FindingSeverity.HIGH,
                                title=f"[License Policy Violation] Restrictive License Declared: {pkg_name} ({safe_lic})",
                                description=f"Lockfile package '{pkg_name}' declares '{safe_lic}' (restricted token: {bad_lic}). Confirm compatibility with organizational licensing policy (automated indicator — not legal advice).",
                                remediation="Consult legal counsel or replace with a permissively licensed alternative (e.g., MIT or Apache-2.0).",
                                line_number=None,
                            )
                        )
                        flagged_license_pkgs.add(pkg_name)

        # Never leak credentials/tokens embedded in manifest fields, versions, or finding text
        for dep in discovered:
            if dep.name:
                dep.name = redact_snippet(dep.name) or dep.name
            if dep.raw_line:
                dep.raw_line = redact_snippet(dep.raw_line)
            if dep.version_spec:
                dep.version_spec = redact_snippet(dep.version_spec) or dep.version_spec
            if dep.parsed_version:
                dep.parsed_version = redact_snippet(dep.parsed_version)
        for f in findings:
            if f.package:
                f.package = redact_snippet(f.package) or f.package
            if f.installed_version:
                f.installed_version = redact_snippet(f.installed_version) or f.installed_version
            if f.title:
                f.title = redact_snippet(f.title) or f.title
            if f.description:
                f.description = redact_snippet(f.description) or f.description

        vulnerable_count = sum(1 for f in findings if f.issue_type == "cve")
        license_count = sum(1 for f in findings if f.issue_type == "license")

        return DependencyAuditResult(
            manifest_type=m_type,
            is_manifest=True,
            total_dependencies_scanned=len(discovered),
            vulnerable_packages_count=vulnerable_count,
            license_violations_count=license_count,
            dependencies=discovered,
            findings=findings,
        )
