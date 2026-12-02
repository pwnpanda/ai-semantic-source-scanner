"""Bound content-addressed repository caches and protect active entries."""

from __future__ import annotations

import fcntl
import json
import logging
import os
import shutil
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

log = logging.getLogger(__name__)

_DAY_SECONDS = 24 * 60 * 60
_CLEANUP_INTERVAL_SECONDS = _DAY_SECONDS
_CLEANUP_STATE_VERSION = 1


@dataclass(frozen=True, slots=True)
class CachePolicy:
    """Age, size, and directory layout limits for one cache."""

    max_age_seconds: int
    max_bytes: int
    entry_depth: int


@dataclass(frozen=True, slots=True)
class CacheCleanupResult:
    """Summary of one cache cleanup pass."""

    removed_entries: int = 0
    removed_bytes: int = 0
    skipped_active: int = 0
    remaining_bytes: int = 0


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    path: Path
    size: int
    accessed_at: float


_REPOSITORY_POLICIES = {
    "model": CachePolicy(30 * _DAY_SECONDS, 2 * 1024**3, 2),
    "node_dependencies": CachePolicy(30 * _DAY_SECONDS, 5 * 1024**3, 1),
    "project_prep": CachePolicy(30 * _DAY_SECONDS, 2 * 1024**3, 2),
}


def _lock_path(entry: Path) -> Path:
    return entry.parent / f".{entry.name}.aics.lock"


@contextmanager
def cache_entry_lock(entry: Path, *, exclusive: bool = False) -> Iterator[TextIO]:
    """Hold a process-safe lock for one cache entry.

    Args:
        entry: The cache entry directory.
        exclusive: Use a writer lock when true. Use a reader lock when false.

    Yields:
        The open lock file. A writer can downgrade it before a long read.
    """
    lock_path = _lock_path(entry)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as handle:
        operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(handle, operation)
        yield handle


def downgrade_cache_entry_lock(handle: TextIO) -> None:
    """Change an exclusive cache lock to a shared cache lock."""
    fcntl.flock(handle, fcntl.LOCK_SH)


def mark_cache_entry_used(entry: Path) -> None:
    """Record a successful cache read for least-recently-used cleanup."""
    try:
        os.utime(entry, None)
    except OSError as exc:
        log.debug("could not update cache access time for %s: %s", entry, exc)


def _entry_directories(root: Path, depth: int) -> list[Path]:
    if depth < 1 or not root.is_dir() or root.is_symlink():
        return []
    current = [root]
    for _level in range(depth):
        children: list[Path] = []
        for parent in current:
            try:
                candidates = sorted(parent.iterdir())
            except OSError as exc:
                log.warning("could not list cache directory %s: %s", parent, exc)
                continue
            children.extend(
                path
                for path in candidates
                if path.is_dir() and not path.is_symlink() and not path.name.startswith(".")
            )
        current = children
    return current


def _directory_size(entry: Path) -> int:
    size = 0
    try:
        paths = entry.rglob("*")
        for path in paths:
            if path.is_file() and not path.is_symlink():
                size += path.stat().st_size
    except OSError as exc:
        log.warning("could not measure cache entry %s: %s", entry, exc)
    return size


def _cache_entries(root: Path, depth: int) -> list[_CacheEntry]:
    entries: list[_CacheEntry] = []
    for path in _entry_directories(root, depth):
        try:
            accessed_at = path.stat().st_mtime
        except OSError:
            continue
        entries.append(_CacheEntry(path=path, size=_directory_size(path), accessed_at=accessed_at))
    return entries


def _remove_entry(entry: _CacheEntry, root: Path) -> str:
    lock_path = _lock_path(entry.path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "active"
        if not entry.path.exists():
            return "missing"
        if not entry.path.is_dir() or entry.path.is_symlink():
            return "kept"
        if not entry.path.resolve().is_relative_to(root.resolve()):
            return "kept"
        try:
            shutil.rmtree(entry.path)
        except OSError as exc:
            log.warning("could not remove cache entry %s: %s", entry.path, exc)
            return "kept"
    return "removed"


def prune_directory_cache(
    root: Path,
    policy: CachePolicy,
    *,
    now: float | None = None,
) -> CacheCleanupResult:
    """Remove old entries, then remove least-recently-used entries over the size limit."""
    if policy.max_age_seconds < 0 or policy.max_bytes < 0 or policy.entry_depth < 1:
        raise ValueError("cache policy values must not be negative and depth must be positive")
    current_time = time.time() if now is None else now
    remaining = {entry.path: entry for entry in _cache_entries(root, policy.entry_depth)}
    total = sum(entry.size for entry in remaining.values())
    removed_entries = 0
    removed_bytes = 0
    skipped_active: set[Path] = set()

    candidates = sorted(remaining.values(), key=lambda entry: entry.accessed_at)
    old = [
        entry for entry in candidates if current_time - entry.accessed_at > policy.max_age_seconds
    ]
    for entry in old:
        status = _remove_entry(entry, root)
        if status == "active":
            skipped_active.add(entry.path)
            continue
        if status in {"removed", "missing"}:
            remaining.pop(entry.path, None)
            total -= entry.size
        if status == "removed":
            removed_entries += 1
            removed_bytes += entry.size

    for entry in candidates:
        if total <= policy.max_bytes:
            break
        if entry.path not in remaining:
            continue
        status = _remove_entry(entry, root)
        if status == "active":
            skipped_active.add(entry.path)
            continue
        if status in {"removed", "missing"}:
            remaining.pop(entry.path, None)
            total -= entry.size
        if status == "removed":
            removed_entries += 1
            removed_bytes += entry.size
    return CacheCleanupResult(
        removed_entries=removed_entries,
        removed_bytes=removed_bytes,
        skipped_active=len(skipped_active),
        remaining_bytes=max(0, total),
    )


def _cleanup_is_due(state_path: Path, now: float) -> bool:
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return True
    return not (
        isinstance(state, dict)
        and state.get("version") == _CLEANUP_STATE_VERSION
        and isinstance(state.get("completed_at"), (int, float))
        and now - float(state["completed_at"]) < _CLEANUP_INTERVAL_SECONDS
    )


def _write_cleanup_state(state_path: Path, now: float) -> None:
    temporary = state_path.with_suffix(state_path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(
            {"completed_at": now, "version": _CLEANUP_STATE_VERSION},
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    temporary.replace(state_path)


def prune_repository_caches(
    repo_dir: Path,
    *,
    now: float | None = None,
    force: bool = False,
) -> dict[str, CacheCleanupResult]:
    """Apply the fixed cache policies at most once each day."""
    current_time = time.time() if now is None else now
    roots = {
        "model": repo_dir / "model_cache",
        "node_dependencies": repo_dir / "scip" / "node-dependencies",
        "project_prep": repo_dir / "prep-projects",
    }
    state_path = repo_dir / ".cache-gc.json"
    if not force and not _cleanup_is_due(state_path, current_time):
        return {name: CacheCleanupResult() for name in roots}
    results = {
        name: prune_directory_cache(roots[name], policy, now=current_time)
        for name, policy in _REPOSITORY_POLICIES.items()
    }
    repo_dir.mkdir(parents=True, exist_ok=True)
    _write_cleanup_state(state_path, current_time)
    return results
