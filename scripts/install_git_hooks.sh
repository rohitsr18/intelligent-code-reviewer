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

if [ -x "${REPO_ROOT}/.venv/bin/python" ]; then
    PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
else
    echo "❌ Error: python3 is required to run the Code Sarathi pre-push security scan." >&2
    exit 1
fi

if [ ! -f "${REPO_ROOT}/scripts/pr_review_bot.py" ]; then
    echo "❌ Error: ${REPO_ROOT}/scripts/pr_review_bot.py not found." >&2
    exit 1
fi

ZERO_SHA="0000000000000000000000000000000000000000"
SCANNED=0
while read -r _local_ref local_sha _remote_ref remote_sha; do
    # Skip branch deletions where local SHA is all zeros
    if [ "${local_sha}" = "${ZERO_SHA}" ]; then
        continue
    fi
    SCANNED=1
    if [ -n "${remote_sha}" ] && [ "${remote_sha}" != "${ZERO_SHA}" ]; then
        PYTHONPATH="${REPO_ROOT}" "${PYTHON_BIN}" -m scripts.pr_review_bot --mode=pr --base-ref="${remote_sha}"
    else
        PYTHONPATH="${REPO_ROOT}" "${PYTHON_BIN}" -m scripts.pr_review_bot --mode=pre-push
    fi
done

if [ "${SCANNED}" -eq 0 ] && [ -t 0 ]; then
    PYTHONPATH="${REPO_ROOT}" "${PYTHON_BIN}" -m scripts.pr_review_bot --mode=pre-push
fi
EOF

chmod +x "${HOOK_FILE}"
echo "✅ Installed pre-push hook at ${HOOK_FILE}."
echo "   Outgoing commits will be scanned for secrets and critical defects before git push."
