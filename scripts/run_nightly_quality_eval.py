#!/usr/bin/env python3
"""CLI entrypoint for scheduled nightly F1 and Recall evaluation (after 12:00 AM)."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.evals.nightly_scores import evaluate_quality_scores  # noqa: E402


def main() -> int:
    snapshot = evaluate_quality_scores()
    print(json.dumps(snapshot, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
