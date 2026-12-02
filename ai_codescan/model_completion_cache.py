"""Store validated model completions for reuse across scan runs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from ai_codescan.cache_gc import cache_entry_lock, mark_cache_entry_used

_CACHE_VERSION = 2
_MAX_CACHE_AGE_SECONDS = 30 * 24 * 60 * 60
_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9_.-]+$")
_SAFE_KEY = re.compile(r"^[a-f0-9]{64}$")


def _entry_path(cache_root: Path, stage: str, key: str) -> Path:
    if not _SAFE_COMPONENT.fullmatch(stage):
        raise ValueError(f"unsafe model cache stage: {stage!r}")
    if not _SAFE_KEY.fullmatch(key):
        raise ValueError(f"unsafe model cache key: {key!r}")
    return cache_root / stage / key


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_valid_completion(
    entry: Path,
    *,
    stage: str,
    key: str,
    now: float | None = None,
) -> bytes | None:
    if not entry.is_dir() or entry.is_symlink():
        return None
    manifest_path = entry / "manifest.json"
    completion_path = entry / "completion.txt"
    if (
        not manifest_path.is_file()
        or manifest_path.is_symlink()
        or not completion_path.is_file()
        or completion_path.is_symlink()
    ):
        return None
    try:
        manifest: Any = json.loads(manifest_path.read_text(encoding="utf-8"))
        completion = completion_path.read_bytes()
    except (OSError, json.JSONDecodeError):
        return None
    created_at = manifest.get("created_at") if isinstance(manifest, dict) else None
    if isinstance(created_at, bool) or not isinstance(created_at, (int, float)):
        return None
    expected = {
        "created_at": created_at,
        "key": key,
        "sha256": _digest(completion),
        "size": len(completion),
        "stage": stage,
        "version": _CACHE_VERSION,
    }
    current_time = time.time() if now is None else now
    if manifest != expected or current_time - created_at > _MAX_CACHE_AGE_SECONDS:
        return None
    return completion


def restore_completion(
    cache_root: Path,
    *,
    stage: str,
    key: str,
    output_path: Path,
) -> bool:
    """Restore one exact cached completion and reject incomplete entries."""
    entry = _entry_path(cache_root, stage, key)
    with cache_entry_lock(entry):
        completion = _read_valid_completion(entry, stage=stage, key=key)
        if completion is None:
            return False
        mark_cache_entry_used(entry)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=output_path.parent, delete=False) as handle:
            handle.write(completion)
            temporary_path = Path(handle.name)
        temporary_path.replace(output_path)
    return True


def publish_completion(
    cache_root: Path,
    *,
    stage: str,
    key: str,
    input_path: Path,
) -> None:
    """Publish one completion through an atomic directory rename."""
    entry = _entry_path(cache_root, stage, key)
    completion = input_path.read_bytes()
    with cache_entry_lock(entry, exclusive=True):
        if _read_valid_completion(entry, stage=stage, key=key) is not None:
            return
        if entry.exists():
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
        stage_dir = entry.parent
        stage_dir.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix=".pending-", dir=stage_dir))
        try:
            (temporary / "completion.txt").write_bytes(completion)
            manifest = {
                "created_at": time.time(),
                "key": key,
                "sha256": _digest(completion),
                "size": len(completion),
                "stage": stage,
                "version": _CACHE_VERSION,
            }
            (temporary / "manifest.json").write_text(
                json.dumps(manifest, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            os.rename(temporary, entry)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("restore", "publish"):
        child = subparsers.add_parser(command)
        child.add_argument("--root", type=Path, required=True)
        child.add_argument("--stage", required=True)
        child.add_argument("--key", required=True)
        child.add_argument("--path", type=Path, required=True)
    return parser


def main() -> None:
    """Operate the model completion cache for shell skill loops."""
    args = _build_parser().parse_args()
    if args.command == "restore":
        restored = restore_completion(
            args.root,
            stage=args.stage,
            key=args.key,
            output_path=args.path,
        )
        raise SystemExit(0 if restored else 1)
    publish_completion(args.root, stage=args.stage, key=args.key, input_path=args.path)


if __name__ == "__main__":
    main()
