from pathlib import Path

import pytest

from ai_codescan.llm_retry import record_retry_delay, wait_for_retry_gate


def test_retry_gate_accepts_an_immediate_deadline(tmp_path: Path) -> None:
    state_path = tmp_path / "retry-gate"

    record_retry_delay(state_path, 0)
    wait_for_retry_gate(state_path)

    assert float(state_path.read_text(encoding="utf-8")) > 0


def test_retry_gate_ignores_a_corrupt_old_deadline(tmp_path: Path) -> None:
    state_path = tmp_path / "retry-gate"
    state_path.write_text("not-a-deadline\n", encoding="utf-8")

    wait_for_retry_gate(state_path)
    record_retry_delay(state_path, 0)

    assert float(state_path.read_text(encoding="utf-8")) > 0


def test_retry_gate_rejects_a_negative_delay(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="must not be negative"):
        record_retry_delay(tmp_path / "retry-gate", -1)
