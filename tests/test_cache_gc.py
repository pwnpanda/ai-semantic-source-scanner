import os
from pathlib import Path

from ai_codescan.cache_gc import (
    CachePolicy,
    cache_entry_lock,
    prune_directory_cache,
    prune_repository_caches,
)


def _entry(root: Path, name: str, *, size: int, accessed_at: float) -> Path:
    entry = root / name
    entry.mkdir(parents=True)
    (entry / "data").write_bytes(b"x" * size)
    os.utime(entry, (accessed_at, accessed_at))
    return entry


def test_cache_cleanup_removes_only_old_entries(tmp_path: Path) -> None:
    root = tmp_path / "cache"
    old = _entry(root, "old", size=10, accessed_at=100)
    fresh = _entry(root, "fresh", size=10, accessed_at=190)

    result = prune_directory_cache(
        root,
        CachePolicy(max_age_seconds=50, max_bytes=100, entry_depth=1),
        now=200,
    )

    assert not old.exists()
    assert fresh.exists()
    assert result.removed_entries == 1
    assert result.remaining_bytes == 10


def test_cache_cleanup_uses_least_recently_used_order_for_size(tmp_path: Path) -> None:
    root = tmp_path / "cache"
    oldest = _entry(root, "oldest", size=10, accessed_at=100)
    middle = _entry(root, "middle", size=10, accessed_at=110)
    newest = _entry(root, "newest", size=10, accessed_at=120)

    result = prune_directory_cache(
        root,
        CachePolicy(max_age_seconds=1_000, max_bytes=10, entry_depth=1),
        now=200,
    )

    assert not oldest.exists()
    assert not middle.exists()
    assert newest.exists()
    assert result.removed_entries == 2
    assert result.remaining_bytes == 10


def test_cache_cleanup_keeps_an_active_entry(tmp_path: Path) -> None:
    root = tmp_path / "cache"
    active = _entry(root, "active", size=10, accessed_at=100)

    with cache_entry_lock(active):
        result = prune_directory_cache(
            root,
            CachePolicy(max_age_seconds=50, max_bytes=0, entry_depth=1),
            now=200,
        )

    assert active.exists()
    assert result.removed_entries == 0
    assert result.skipped_active == 1


def test_repository_cleanup_handles_each_content_cache(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    entries = [
        _entry(repo_dir / "model_cache" / "analysis", "model-key", size=1, accessed_at=1),
        _entry(
            repo_dir / "scip" / "node-dependencies",
            "node-key",
            size=1,
            accessed_at=1,
        ),
        _entry(repo_dir / "prep-projects" / "app", "prep-key", size=1, accessed_at=1),
    ]

    results = prune_repository_caches(repo_dir)

    assert all(not entry.exists() for entry in entries)
    assert all(result.removed_entries == 1 for result in results.values())


def test_repository_cleanup_runs_at_most_once_each_day(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    first = prune_repository_caches(repo_dir, now=100)
    old = _entry(repo_dir / "model_cache" / "analysis", "old", size=1, accessed_at=1)

    skipped = prune_repository_caches(repo_dir, now=200)

    assert all(result.removed_entries == 0 for result in first.values())
    assert all(result.removed_entries == 0 for result in skipped.values())
    assert old.exists()

    prune_repository_caches(repo_dir, now=3_000_000, force=True)
    assert not old.exists()
