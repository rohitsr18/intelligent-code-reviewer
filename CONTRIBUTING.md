# Contributing to Code Sarathi

Thank you for contributing! Please follow these guidelines to keep the codebase secure, maintainable, and well-tested.

## Development Workflow

1. Create a focused feature, bug, security, infra, docs, or test branch from `main` (for example, `bug/fix-parser-edge-case`).
2. Keep changes minimal, readable, and strictly scoped to the branch topic.
3. Never commit real credentials, `.env` files, Terraform state, or synthetic secret literals that resemble live provider keys (construct test tokens dynamically in tests).
4. Add unit or regression tests for every bug fix, security fix, or new behavior.

## Local Checks Before Opening a Pull Request

```bash
# Python tests & coverage gate
pytest --cov=app --cov-report=term-missing --cov-fail-under=90

# Formatting, linting, and static types (when installed)
ruff check app tests scripts
black --check app tests scripts
mypy app

# Frontend JS & shell hook checks
node --check app/static/app.js
bash -n scripts/install_git_hooks.sh
PYTHONPATH=. python3 -m scripts.pr_review_bot --help >/dev/null
```

## Security Issues

Do **not** open a public issue for security vulnerabilities. Follow [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
