#!/usr/bin/env bash
# Installs local Git hooks to automatically review outgoing commits before pushing.
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
HOOK_FILE="${REPO_ROOT}/.git/hooks/pre-push"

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

echo "🔍 Running Code Sarathi pre-push security & quality scan..."

if command -v python3 >/dev/null 2>&1 && [ -f "scripts/pr_review_bot.py" ]; then
    python3 scripts/pr_review_bot.py --mode=pre-push
fi
EOF

chmod +x "${HOOK_FILE}"
echo "✅ Installed pre-push hook at .git/hooks/pre-push."
echo "   Outgoing commits will be scanned for secrets and critical defects before git push."
