import os
from pathlib import Path

import pytest

from ai_codescan.llm_workers import configured_worker_count, run_skill_workers


def _write_script(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body, encoding="utf-8")
    path.chmod(0o755)


def test_skill_workers_receive_distinct_indexes(tmp_path: Path) -> None:
    script = tmp_path / "worker.sh"
    _write_script(
        script,
        'printf "%s/%s\\n" "$AI_CODESCAN_WORKER_INDEX" '
        '"$AI_CODESCAN_WORKER_COUNT" > '
        '"$OUTPUT_DIR/worker-$AI_CODESCAN_WORKER_INDEX"\n',
    )
    environment = dict(os.environ)
    environment["OUTPUT_DIR"] = str(tmp_path)

    run_skill_workers(script, environment=environment, worker_count=2)

    assert (tmp_path / "worker-0").read_text(encoding="utf-8") == "0/2\n"
    assert (tmp_path / "worker-1").read_text(encoding="utf-8") == "1/2\n"


def test_skill_workers_report_failed_indexes(tmp_path: Path) -> None:
    script = tmp_path / "worker.sh"
    _write_script(script, '[[ "$AI_CODESCAN_WORKER_INDEX" != "1" ]]\n')

    with pytest.raises(RuntimeError, match="workers failed: 1"):
        run_skill_workers(script, environment=os.environ, worker_count=2)


def test_skill_workers_reset_retry_state(tmp_path: Path) -> None:
    script = tmp_path / "worker.sh"
    _write_script(script, '[[ ! -e "$AI_CODESCAN_RETRY_STATE.serialized" ]]\n')
    retry_state = tmp_path / "retry"
    retry_state.write_text("1\n", encoding="utf-8")
    (tmp_path / "retry.serialized").touch()
    environment = dict(os.environ)
    environment["AI_CODESCAN_RETRY_STATE"] = str(retry_state)

    run_skill_workers(script, environment=environment, worker_count=2)

    assert not retry_state.exists()


@pytest.mark.parametrize("value", ["0", "9", "many"])
def test_configured_worker_count_rejects_invalid_values(value: str) -> None:
    with pytest.raises(ValueError, match="AI_CODESCAN_LLM_WORKERS"):
        configured_worker_count({"AI_CODESCAN_LLM_WORKERS": value})
