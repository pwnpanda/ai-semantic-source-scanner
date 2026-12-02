"""Launch bounded worker processes for item-based model stages."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ai_codescan.llm_retry import reset_retry_gate

DEFAULT_LLM_WORKERS = 2
_MAX_LLM_WORKERS = 8


def configured_worker_count(environment: Mapping[str, str] | None = None) -> int:
    """Return the bounded model worker count from the environment."""
    values = environment if environment is not None else os.environ
    raw = values.get("AI_CODESCAN_LLM_WORKERS", str(DEFAULT_LLM_WORKERS))
    try:
        count = int(raw)
    except ValueError as exc:
        raise ValueError(f"AI_CODESCAN_LLM_WORKERS must be an integer, got {raw!r}") from exc
    if not 1 <= count <= _MAX_LLM_WORKERS:
        raise ValueError(
            f"AI_CODESCAN_LLM_WORKERS must be between 1 and {_MAX_LLM_WORKERS}, got {count}"
        )
    return count


def _run_worker(script: Path, environment: Mapping[str, str], index: int, count: int) -> int:
    worker_environment = dict(environment)
    worker_environment["AI_CODESCAN_WORKER_INDEX"] = str(index)
    worker_environment["AI_CODESCAN_WORKER_COUNT"] = str(count)
    worker_environment.setdefault("AI_CODESCAN_PYTHON", sys.executable)
    result = subprocess.run(  # noqa: S603 - fixed shell script and explicit argv
        ["bash", str(script)],  # noqa: S607 - bash resolves through the trusted host PATH
        env=worker_environment,
        check=False,
    )
    return result.returncode


def run_skill_workers(
    script: Path,
    *,
    environment: Mapping[str, str],
    worker_count: int | None = None,
) -> None:
    """Run a skill loop with bounded workers and fail after every worker exits."""
    count = worker_count if worker_count is not None else configured_worker_count(environment)
    if not 1 <= count <= _MAX_LLM_WORKERS:
        raise ValueError(f"worker_count must be between 1 and {_MAX_LLM_WORKERS}, got {count}")
    if retry_state := environment.get("AI_CODESCAN_RETRY_STATE"):
        reset_retry_gate(Path(retry_state))
    with ThreadPoolExecutor(max_workers=count, thread_name_prefix="aics-llm") as executor:
        futures = [
            executor.submit(_run_worker, script, environment, index, count)
            for index in range(count)
        ]
        failures = [index for index, future in enumerate(futures) if future.result() != 0]
    if failures:
        failed = ", ".join(str(index) for index in failures)
        raise RuntimeError(f"model skill workers failed: {failed}")
