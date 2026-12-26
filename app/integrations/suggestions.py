"""One-click committable suggestion formatters across GitHub, GitLab, Bitbucket & Azure DevOps."""

from typing import Dict


def format_committable_suggestion(
    *,
    provider: str,
    suggested_code: str,
    explanation: str = "",
    lines_below: int = 0,
    lines_above: int = 0,
) -> Dict[str, str]:
    """Builds provider-native one-click apply suggestion markdown blocks safely."""
    prov = (provider or "github").strip().lower()
    # Neutralize embedded triple-backticks so suggestion blocks cannot break out
    safe_code = (suggested_code or "").replace("```", "`\u200b``")
    note = (explanation or "").strip()
    prefix = f"{note}\n\n" if note else ""

    if prov == "gitlab":
        above = max(0, min(int(lines_above), 50))
        below = max(0, min(int(lines_below), 50))
        block = f"```suggestion:-{above}+{below}\n{safe_code}\n```"
    elif prov in ("github", "bitbucket", "azure_devops"):
        block = f"```suggestion\n{safe_code}\n```"
    else:
        raise ValueError("provider must be 'github', 'gitlab', 'bitbucket', or 'azure_devops'.")

    return {
        "provider": prov,
        "one_click_supported": "true" if prov in ("github", "gitlab", "bitbucket") else "preview",
        "markdown": f"{prefix}{block}",
    }
