"""Coordinate retry backoff across concurrent model workers."""

from __future__ import annotations

import argparse
import fcntl
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO


def _read_deadline(handle: TextIO) -> float:
    handle.seek(0)
    try:
        return float(handle.read().strip() or "0")
    except ValueError:
        return 0.0


def wait_for_retry_gate(state_path: Path) -> None:
    """Wait behind the shared retry deadline while holding the gate lock."""
    state_path.parent.mkdir(parents=True, exist_ok=True)
    with state_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        remaining = _read_deadline(handle) - time.time()
        if remaining > 0:
            time.sleep(remaining)


def record_retry_delay(state_path: Path, delay_seconds: float) -> None:
    """Move the shared retry deadline forward and enable serial requests."""
    if delay_seconds < 0:
        raise ValueError("retry delay must not be negative")
    state_path.parent.mkdir(parents=True, exist_ok=True)
    with state_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        deadline = max(_read_deadline(handle), time.time() + delay_seconds)
        handle.seek(0)
        handle.truncate()
        handle.write(f"{deadline:.6f}\n")
        handle.flush()
    _serialization_path(state_path).touch()


def _serialization_path(state_path: Path) -> Path:
    return state_path.with_name(f"{state_path.name}.serialized")


def _invocation_lock_path(state_path: Path) -> Path:
    return state_path.with_name(f"{state_path.name}.invoke.lock")


def retry_is_serialized(state_path: Path) -> bool:
    """Return true after the first failed provider request in this stage."""
    return _serialization_path(state_path).is_file()


def reset_retry_gate(state_path: Path) -> None:
    """Reset retry delay and serialization state before a model stage."""
    state_path.unlink(missing_ok=True)
    _serialization_path(state_path).unlink(missing_ok=True)
    _invocation_lock_path(state_path).unlink(missing_ok=True)


def invoke_with_retry_gate(state_path: Path, command: Sequence[str]) -> int:
    """Run one provider command and serialize it after an earlier failure."""
    if not command:
        raise ValueError("provider command must not be empty")
    if not retry_is_serialized(state_path):
        wait_for_retry_gate(state_path)
        return subprocess.run(command, check=False).returncode  # noqa: S603
    lock_path = _invocation_lock_path(state_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        wait_for_retry_gate(state_path)
        return subprocess.run(command, check=False).returncode  # noqa: S603


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    wait = subparsers.add_parser("wait")
    wait.add_argument("--state", type=Path, required=True)
    record = subparsers.add_parser("record")
    record.add_argument("--state", type=Path, required=True)
    record.add_argument("--delay", type=float, required=True)
    invoke = subparsers.add_parser("invoke")
    invoke.add_argument("--state", type=Path, required=True)
    invoke.add_argument("argv", nargs=argparse.REMAINDER)
    return parser


def main() -> None:
    """Operate the retry gate for the shell model loops."""
    args = _build_parser().parse_args()
    if args.command == "wait":
        wait_for_retry_gate(args.state)
        return
    if args.command == "record":
        record_retry_delay(args.state, args.delay)
        return
    command = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    raise SystemExit(invoke_with_retry_gate(args.state, command))


if __name__ == "__main__":
    main()
