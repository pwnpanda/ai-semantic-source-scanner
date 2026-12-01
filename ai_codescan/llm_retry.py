"""Coordinate retry backoff across concurrent model workers."""

from __future__ import annotations

import argparse
import fcntl
import time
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
    """Move the shared retry deadline forward without shortening it."""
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


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    wait = subparsers.add_parser("wait")
    wait.add_argument("--state", type=Path, required=True)
    record = subparsers.add_parser("record")
    record.add_argument("--state", type=Path, required=True)
    record.add_argument("--delay", type=float, required=True)
    return parser


def main() -> None:
    """Operate the retry gate for the shell model loops."""
    args = _build_parser().parse_args()
    if args.command == "wait":
        wait_for_retry_gate(args.state)
        return
    record_retry_delay(args.state, args.delay)


if __name__ == "__main__":
    main()
