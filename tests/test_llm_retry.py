import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from ai_codescan.llm_retry import (
    invoke_with_retry_gate,
    record_retry_delay,
    reset_retry_gate,
    retry_is_serialized,
    wait_for_retry_gate,
)


def test_retry_gate_accepts_an_immediate_deadline(tmp_path: Path) -> None:
    state_path = tmp_path / "retry-gate"

    record_retry_delay(state_path, 0)
    wait_for_retry_gate(state_path)

    assert float(state_path.read_text(encoding="utf-8")) > 0
    assert retry_is_serialized(state_path)


def test_retry_gate_ignores_a_corrupt_old_deadline(tmp_path: Path) -> None:
    state_path = tmp_path / "retry-gate"
    state_path.write_text("not-a-deadline\n", encoding="utf-8")

    wait_for_retry_gate(state_path)
    record_retry_delay(state_path, 0)

    assert float(state_path.read_text(encoding="utf-8")) > 0


def test_retry_gate_rejects_a_negative_delay(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="must not be negative"):
        record_retry_delay(tmp_path / "retry-gate", -1)


def test_retry_gate_reset_restores_parallel_mode(tmp_path: Path) -> None:
    state_path = tmp_path / "retry-gate"
    record_retry_delay(state_path, 0)

    reset_retry_gate(state_path)

    assert not state_path.exists()
    assert not retry_is_serialized(state_path)


def test_retry_gate_serializes_invocations_after_a_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_path = tmp_path / "retry-gate"
    record_retry_delay(state_path, 0)
    guard = threading.Lock()
    active = 0
    max_active = 0

    def fake_run(_command: object, *, check: bool) -> SimpleNamespace:
        nonlocal active, max_active
        assert not check
        with guard:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.05)
        with guard:
            active -= 1
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("ai_codescan.llm_retry.subprocess.run", fake_run)
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(invoke_with_retry_gate, state_path, ["provider"]) for _index in range(2)
        ]
        assert [future.result() for future in futures] == [0, 0]

    assert max_active == 1
