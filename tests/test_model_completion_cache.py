import json
import os
import time
from pathlib import Path

import pytest

from ai_codescan.model_completion_cache import (
    _MAX_CACHE_AGE_SECONDS,
    publish_completion,
    restore_completion,
)

_KEY = "a" * 64


def test_completion_cache_restores_a_published_result(tmp_path: Path) -> None:
    cache_root = tmp_path / "cache"
    source = tmp_path / "model-output"
    destination = tmp_path / "restored-output"
    source.write_text("model result\n", encoding="utf-8")

    publish_completion(cache_root, stage="analysis", key=_KEY, input_path=source)

    assert restore_completion(
        cache_root,
        stage="analysis",
        key=_KEY,
        output_path=destination,
    )
    assert destination.read_text(encoding="utf-8") == "model result\n"


def test_completion_cache_rejects_a_modified_result(tmp_path: Path) -> None:
    cache_root = tmp_path / "cache"
    source = tmp_path / "model-output"
    destination = tmp_path / "restored-output"
    source.write_text("model result\n", encoding="utf-8")
    publish_completion(cache_root, stage="analysis", key=_KEY, input_path=source)
    (cache_root / "analysis" / _KEY / "completion.txt").write_text(
        "modified\n",
        encoding="utf-8",
    )

    assert not restore_completion(
        cache_root,
        stage="analysis",
        key=_KEY,
        output_path=destination,
    )
    assert not destination.exists()


def test_completion_cache_rejects_an_incomplete_manifest(tmp_path: Path) -> None:
    entry = tmp_path / "cache" / "analysis" / _KEY
    entry.mkdir(parents=True)
    (entry / "completion.txt").write_text("model result\n", encoding="utf-8")
    (entry / "manifest.json").write_text(json.dumps({"version": 1}), encoding="utf-8")

    assert not restore_completion(
        tmp_path / "cache",
        stage="analysis",
        key=_KEY,
        output_path=tmp_path / "restored-output",
    )


def test_completion_cache_rejects_only_entries_past_the_age_limit(tmp_path: Path) -> None:
    cache_root = tmp_path / "cache"
    source = tmp_path / "model-output"
    destination = tmp_path / "restored-output"
    source.write_text("model result\n", encoding="utf-8")
    publish_completion(cache_root, stage="analysis", key=_KEY, input_path=source)
    manifest_path = cache_root / "analysis" / _KEY / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["created_at"] = time.time() - _MAX_CACHE_AGE_SECONDS - 1
    manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")

    assert not restore_completion(
        cache_root,
        stage="analysis",
        key=_KEY,
        output_path=destination,
    )


def test_completion_cache_updates_access_time_on_restore(tmp_path: Path) -> None:
    cache_root = tmp_path / "cache"
    source = tmp_path / "model-output"
    destination = tmp_path / "restored-output"
    source.write_text("model result\n", encoding="utf-8")
    publish_completion(cache_root, stage="analysis", key=_KEY, input_path=source)
    entry = cache_root / "analysis" / _KEY
    old_time = time.time() - 600
    os.utime(entry, (old_time, old_time))

    assert restore_completion(
        cache_root,
        stage="analysis",
        key=_KEY,
        output_path=destination,
    )
    assert entry.stat().st_mtime > old_time


@pytest.mark.parametrize(("stage", "key"), [("../analysis", _KEY), ("analysis", "short")])
def test_completion_cache_rejects_unsafe_identifiers(
    tmp_path: Path,
    stage: str,
    key: str,
) -> None:
    with pytest.raises(ValueError, match="unsafe model cache"):
        restore_completion(
            tmp_path / "cache",
            stage=stage,
            key=key,
            output_path=tmp_path / "restored-output",
        )
