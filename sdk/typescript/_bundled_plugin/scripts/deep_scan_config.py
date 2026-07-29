"""Resolve bounded Deep Scan orchestration defaults."""

from __future__ import annotations

import argparse
import json

DEFAULT_SUBAGENTS = 3
DEFAULT_STOP_AFTER_NO_NEW = 6
DEFAULT_MAX_DISCOVERY_RUNS = 60
MAX_AUTOMATIC_WORKERS = 6


def resolve_deep_scan_config(available_parallelism: int) -> dict[str, int]:
    if isinstance(available_parallelism, bool) or available_parallelism < 1:
        raise SystemExit("Available parallelism must be a positive integer.")
    return {
        "workers": min(max(available_parallelism // 2, 1), MAX_AUTOMATIC_WORKERS),
        "subagents": DEFAULT_SUBAGENTS,
        "stopAfterNoNew": DEFAULT_STOP_AFTER_NO_NEW,
        "maxDiscoveryRuns": DEFAULT_MAX_DISCOVERY_RUNS,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--available-parallelism", type=int, required=True)
    args = parser.parse_args()
    print(
        json.dumps(
            resolve_deep_scan_config(args.available_parallelism),
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
