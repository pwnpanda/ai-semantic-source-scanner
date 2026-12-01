from pathlib import Path

from ai_codescan.prep_project_cache import (
    ProjectPrepArtifacts,
    load_project_prep_artifacts,
    publish_project_prep_artifacts,
)


def test_project_prep_cache_rejects_changed_artifacts(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    source = snapshot / "app.js"
    source.write_text("export const value = 1;\n", encoding="utf-8")
    cache = tmp_path / "cache"
    fingerprint = "f" * 64
    artifacts = ProjectPrepArtifacts(
        records=[{"type": "file", "file": source.as_posix(), "lang": "ts"}],
        scip_lookup={(source.as_posix(), 1, 1): "scip:symbol"},
    )
    publish_project_prep_artifacts(
        cache,
        project_id="app",
        fingerprint=fingerprint,
        snapshot_root=snapshot,
        artifacts=artifacts,
    )

    loaded = load_project_prep_artifacts(
        cache,
        project_id="app",
        fingerprint=fingerprint,
        snapshot_root=snapshot,
    )
    assert loaded == artifacts

    entry = cache / "prep-projects" / "app" / fingerprint
    (entry / "ast.json").write_text("[]\n", encoding="utf-8")
    assert (
        load_project_prep_artifacts(
            cache,
            project_id="app",
            fingerprint=fingerprint,
            snapshot_root=snapshot,
        )
        is None
    )


def test_project_prep_cache_rejects_an_incomplete_entry(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    entry = tmp_path / "cache" / "prep-projects" / "app" / ("f" * 64)
    entry.mkdir(parents=True)
    (entry / "ast.json").write_text("[]\n", encoding="utf-8")

    assert (
        load_project_prep_artifacts(
            tmp_path / "cache",
            project_id="app",
            fingerprint="f" * 64,
            snapshot_root=snapshot,
        )
        is None
    )
