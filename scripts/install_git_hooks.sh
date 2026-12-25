#!/usr/bin/env bash
# Installs local Git hooks to automatically review outgoing commits before pushing.
set -euo pipefail

HOOK_FILE="$(git rev-parse --git-path hooks/pre-push)"
mkdir -p "$(dirname "${HOOK_FILE}")"

if [ -f "${HOOK_FILE}" ]; then
    BACKUP="${HOOK_FILE}.bak.$(date +%Y%m%d%H%M%S)"
    cp "${HOOK_FILE}" "${BACKUP}"
    echo "ℹ️ Backed up existing pre-push hook to ${BACKUP}"
fi

echo "Installing pre-push Code Sarathi hook..."

cat << 'EOF' > "${HOOK_FILE}"
#!/usr/bin/env bash
# Code Sarathi Pre-Push Hook (scans outgoing unpushed commits)
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
echo "🔍 Running Code Sarathi pre-push security & quality scan..."

if ! command -v python3 >/dev/null 2>&1; then
    echo "❌ Error: python3 is required to run the Code Sarathi pre-push security scan." >&2
    exit 1
fi

if [ ! -f "${REPO_ROOT}/scripts/pr_review_bot.py" ]; then
    echo "❌ Error: ${REPO_ROOT}/scripts/pr_review_bot.py not found." >&2
    exit 1
fi

PYTHONPATH="${REPO_ROOT}" python3 -m scripts.pr_review_bot --mode=pre-push
EOF

chmod +x "${HOOK_FILE}"
echo "✅ Installed pre-push hook at ${HOOK_FILE}."
echo "   Outgoing commits will be scanned for secrets and critical defects before git push."
