"""Tests for ai_codescan.engines.codeql."""

import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from ai_codescan.engines.codeql import (
    CodeqlResult,
    _write_tag_filtered_suite,
    build_database,
    ensure_query_pack,
    run_queries,
)


def _has_codeql() -> bool:
    return shutil.which("codeql") is not None


@pytest.mark.integration
@pytest.mark.skipif(not _has_codeql(), reason="codeql cli not installed")
def test_build_database_succeeds_for_js_project(tmp_path: Path, fixtures_dir: Path) -> None:
    cache = tmp_path / "cache"
    cache.mkdir()
    db_path = build_database(
        fixtures_dir / "tiny-vuln",
        cache_dir=cache,
        project_id="tiny-vuln",
    )
    assert db_path.is_dir()
    assert (db_path / "codeql-database.yml").is_file()


def test_tag_filtered_suite_uses_javascript_pack(tmp_path: Path) -> None:
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(suite, ["security/cwe/cwe-089"], language="javascript")
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    queries_step = next(step for step in instructions if "queries" in step)
    assert queries_step["from"] == "codeql/javascript-queries"


def test_tag_filtered_suite_uses_python_pack(tmp_path: Path) -> None:
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(suite, ["security/cwe/cwe-089"], language="python")
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    queries_step = next(step for step in instructions if "queries" in step)
    assert queries_step["from"] == "codeql/python-queries"


def test_tag_filtered_suite_uses_java_pack(tmp_path: Path) -> None:
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(suite, ["security/cwe/cwe-089"], language="java")
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    queries_step = next(step for step in instructions if "queries" in step)
    assert queries_step["from"] == "codeql/java-queries"


def test_tag_filtered_suite_uses_go_pack(tmp_path: Path) -> None:
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(suite, ["security/cwe/cwe-089"], language="go")
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    queries_step = next(step for step in instructions if "queries" in step)
    assert queries_step["from"] == "codeql/go-queries"


def test_tag_filtered_suite_uses_ruby_pack(tmp_path: Path) -> None:
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(suite, ["security/cwe/cwe-089"], language="ruby")
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    queries_step = next(step for step in instructions if "queries" in step)
    assert queries_step["from"] == "codeql/ruby-queries"


def test_tag_filtered_suite_uses_csharp_pack(tmp_path: Path) -> None:
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(suite, ["security/cwe/cwe-089"], language="csharp")
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    queries_step = next(step for step in instructions if "queries" in step)
    assert queries_step["from"] == "codeql/csharp-queries"


def test_tag_filtered_suite_uses_swift_pack(tmp_path: Path) -> None:
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(suite, ["security/cwe/cwe-089"], language="swift")
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    queries_step = next(step for step in instructions if "queries" in step)
    assert queries_step["from"] == "codeql/swift-queries"


def test_swift_database_uses_autobuild(tmp_path: Path) -> None:
    commands: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: object) -> None:
        commands.append(command)
        db_path = Path(command[3])
        db_path.mkdir(parents=True)
        (db_path / "codeql-database.yml").touch()

    with (
        patch("ai_codescan.engines.codeql.shutil.which", return_value="/usr/bin/codeql"),
        patch("ai_codescan.engines.codeql._codeql_version", return_value="2.23.0"),
        patch("ai_codescan.engines.codeql.subprocess.run", side_effect=fake_run),
    ):
        build_database(
            tmp_path,
            cache_dir=tmp_path / "cache",
            project_id="swift-app",
            language="swift",
        )

    command = commands[-1]
    assert "--language=swift" in command
    assert "--build-mode=autobuild" in command


def test_database_failure_includes_stderr(tmp_path: Path) -> None:
    error = subprocess.CalledProcessError(
        32,
        ["codeql"],
        stderr=b"xcodebuild could not resolve the workspace",
    )
    with (
        patch("ai_codescan.engines.codeql.shutil.which", return_value="/usr/bin/codeql"),
        patch("ai_codescan.engines.codeql._codeql_version", return_value="2.23.0"),
        patch("ai_codescan.engines.codeql.subprocess.run", side_effect=error),
        pytest.raises(RuntimeError, match="xcodebuild could not resolve the workspace"),
    ):
        build_database(
            tmp_path,
            cache_dir=tmp_path / "cache",
            project_id="swift-app",
            language="swift",
        )


def test_database_reuses_an_exact_extraction(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.js").write_text("export const value = 1;\n", encoding="utf-8")
    commands: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: object) -> None:
        commands.append(command)
        db_path = Path(command[3])
        db_path.mkdir(parents=True)
        (db_path / "codeql-database.yml").touch()

    with (
        patch("ai_codescan.engines.codeql.shutil.which", return_value="/usr/bin/codeql"),
        patch("ai_codescan.engines.codeql._codeql_version", return_value="2.23.0"),
        patch("ai_codescan.engines.codeql.subprocess.run", side_effect=fake_run),
    ):
        first = build_database(project, cache_dir=tmp_path / "cache", project_id="app")
        second = build_database(project, cache_dir=tmp_path / "cache", project_id="app")

    assert first == second
    assert len(commands) == 1


def test_database_rebuilds_after_source_changes(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    source = project / "app.js"
    source.write_text("export const value = 1;\n", encoding="utf-8")
    commands: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: object) -> None:
        commands.append(command)
        db_path = Path(command[3])
        db_path.mkdir(parents=True)
        (db_path / "codeql-database.yml").touch()

    with (
        patch("ai_codescan.engines.codeql.shutil.which", return_value="/usr/bin/codeql"),
        patch("ai_codescan.engines.codeql._codeql_version", return_value="2.23.0"),
        patch("ai_codescan.engines.codeql.subprocess.run", side_effect=fake_run),
    ):
        build_database(project, cache_dir=tmp_path / "cache", project_id="app")
        source.write_text("export const value = 2;\n", encoding="utf-8")
        build_database(project, cache_dir=tmp_path / "cache", project_id="app")

    assert len(commands) == 2


def test_database_rebuilds_after_codeql_version_changes(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.js").write_text("export const value = 1;\n", encoding="utf-8")
    commands: list[list[str]] = []
    versions = iter(("2.22.0", "2.23.0"))

    def fake_run(command: list[str], **_kwargs: object) -> None:
        commands.append(command)
        db_path = Path(command[3])
        db_path.mkdir(parents=True)
        (db_path / "codeql-database.yml").touch()

    with (
        patch("ai_codescan.engines.codeql.shutil.which", return_value="/usr/bin/codeql"),
        patch("ai_codescan.engines.codeql._codeql_version", side_effect=versions),
        patch("ai_codescan.engines.codeql.subprocess.run", side_effect=fake_run),
    ):
        build_database(project, cache_dir=tmp_path / "cache", project_id="app")
        build_database(project, cache_dir=tmp_path / "cache", project_id="app")

    assert len(commands) == 2


def test_go_database_rebuilds_after_toolchain_changes(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.go").write_text("package main\n", encoding="utf-8")
    commands: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: object) -> None:
        commands.append(command)
        db_path = Path(command[3])
        db_path.mkdir(parents=True)
        (db_path / "codeql-database.yml").touch()

    toolchains = iter(
        (
            [{"tool": "go", "version": "go1.24"}],
            [{"tool": "go", "version": "go1.25"}],
        )
    )
    with (
        patch("ai_codescan.engines.codeql.shutil.which", return_value="/usr/bin/codeql"),
        patch("ai_codescan.engines.codeql._codeql_version", return_value="2.23.0"),
        patch("ai_codescan.engines.codeql._toolchain_identity", side_effect=toolchains),
        patch("ai_codescan.engines.codeql.subprocess.run", side_effect=fake_run),
    ):
        build_database(
            project,
            cache_dir=tmp_path / "cache",
            project_id="app",
            language="go",
        )
        build_database(
            project,
            cache_dir=tmp_path / "cache",
            project_id="app",
            language="go",
        )

    assert len(commands) == 2


def test_database_rebuilds_after_extractor_settings_change(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.js").write_text("export const value = 1;\n", encoding="utf-8")
    commands: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: object) -> None:
        commands.append(command)
        db_path = Path(command[3])
        db_path.mkdir(parents=True)
        (db_path / "codeql-database.yml").touch()

    with (
        patch("ai_codescan.engines.codeql.shutil.which", return_value="/usr/bin/codeql"),
        patch("ai_codescan.engines.codeql._codeql_version", return_value="2.23.0"),
        patch("ai_codescan.engines.codeql.subprocess.run", side_effect=fake_run),
    ):
        build_database(project, cache_dir=tmp_path / "cache", project_id="app")
        build_database(
            project,
            cache_dir=tmp_path / "cache",
            project_id="app",
            language="java",
        )

    assert len(commands) == 2
    assert "--language=javascript-typescript" in commands[0]
    assert "--language=java-kotlin" in commands[1]
    assert "--build-mode=none" in commands[1]


def test_database_rebuilds_an_incomplete_cache_entry(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.js").write_text("export const value = 1;\n", encoding="utf-8")
    cache = tmp_path / "cache"
    incomplete_db = cache / "codeql" / "app.db"
    incomplete_db.mkdir(parents=True)
    commands: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: object) -> None:
        commands.append(command)
        db_path = Path(command[3])
        db_path.mkdir(parents=True)
        (db_path / "codeql-database.yml").touch()

    with (
        patch("ai_codescan.engines.codeql.shutil.which", return_value="/usr/bin/codeql"),
        patch("ai_codescan.engines.codeql._codeql_version", return_value="2.23.0"),
        patch("ai_codescan.engines.codeql.subprocess.run", side_effect=fake_run),
    ):
        build_database(project, cache_dir=cache, project_id="app")

    assert len(commands) == 1


def test_tag_filtered_suite_emits_external_cwe_tags(tmp_path: Path) -> None:
    """Queries in the official packs are tagged ``external/cwe/cwe-NNN``.

    Emitting the taxonomy spelling (``security/cwe/...``) matches no query,
    which makes ``codeql database analyze`` exit 70 with an empty SARIF.
    """
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(
        suite,
        ["security/cwe/cwe-089", "security/cwe/cwe-079"],
        language="javascript",
    )
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    include_step = next(step for step in instructions if "include" in step)
    assert include_step["include"]["tags contain"] == [
        "external/cwe/cwe-089",
        "external/cwe/cwe-079",
    ]


def test_tag_filtered_suite_passes_through_non_cwe_tags(tmp_path: Path) -> None:
    suite = tmp_path / "filter.qls"
    _write_tag_filtered_suite(suite, ["security", "correctness"], language="javascript")
    instructions = yaml.safe_load(suite.read_text(encoding="utf-8"))
    include_step = next(step for step in instructions if "include" in step)
    assert include_step["include"]["tags contain"] == ["security", "correctness"]


def test_tag_filtered_suite_rejects_unknown_language(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unsupported codeql language"):
        _write_tag_filtered_suite(tmp_path / "f.qls", ["x"], language="cobol")


# ---------------------------------------------------------------------------
# ensure_query_pack: pack download with retry + timeout
# ---------------------------------------------------------------------------


def test_ensure_query_pack_rejects_unknown_language() -> None:
    with pytest.raises(ValueError, match="unsupported codeql language"):
        ensure_query_pack("cobol")


def test_ensure_query_pack_noop_when_codeql_missing() -> None:
    """Without ``codeql`` on PATH the helper silently returns — the
    caller surfaces a clearer error elsewhere."""
    with patch("ai_codescan.engines.codeql.shutil.which", return_value=None):
        ensure_query_pack("python")  # must not raise


def test_ensure_query_pack_succeeds_on_first_attempt() -> None:
    """Happy path: a single subprocess.run call, no retries."""
    with (
        patch(
            "ai_codescan.engines.codeql.shutil.which",
            return_value="/usr/local/bin/codeql",
        ),
        patch("ai_codescan.engines.codeql.subprocess.run") as mock_run,
    ):
        ensure_query_pack("python")
    assert mock_run.call_count == 1
    call_argv = mock_run.call_args.args[0]
    assert call_argv == ["codeql", "pack", "download", "codeql/python-queries"]


def test_ensure_query_pack_retries_on_failure_then_succeeds() -> None:
    """A transient CalledProcessError on the first attempt is retried."""
    with (
        patch(
            "ai_codescan.engines.codeql.shutil.which",
            return_value="/usr/local/bin/codeql",
        ),
        patch("ai_codescan.engines.codeql.subprocess.run") as mock_run,
    ):
        mock_run.side_effect = [
            subprocess.CalledProcessError(1, ["codeql"], stderr=b"transient"),
            None,  # second attempt succeeds
        ]
        ensure_query_pack("ruby")
    assert mock_run.call_count == 2


def test_ensure_query_pack_raises_after_exhausting_retries() -> None:
    """All attempts fail → final RuntimeError surfaces with pack name."""
    with (
        patch(
            "ai_codescan.engines.codeql.shutil.which",
            return_value="/usr/local/bin/codeql",
        ),
        patch("ai_codescan.engines.codeql.subprocess.run") as mock_run,
    ):
        mock_run.side_effect = subprocess.TimeoutExpired(["codeql"], timeout=1)
        with pytest.raises(RuntimeError, match=r"codeql/java-queries"):
            ensure_query_pack("java")
    # 1 initial attempt + 2 retries.
    assert mock_run.call_count == 3


def _seed_query_cache_database(tmp_path: Path) -> tuple[Path, Path]:
    cache = tmp_path / "cache"
    codeql_dir = cache / "codeql"
    db_path = codeql_dir / "app.db"
    db_path.mkdir(parents=True)
    (db_path / "codeql-database.yml").touch()
    (codeql_dir / "app.db.aics.json").write_text(
        json.dumps({"fingerprint": "database-key", "version": 1}) + "\n",
        encoding="utf-8",
    )
    return cache, db_path


def _fake_analyze(commands: list[list[str]], command: list[str], **_kwargs: object) -> None:
    commands.append(command)
    output = Path(command[command.index("--output") + 1])
    output.write_text(
        json.dumps({"version": "2.1.0", "runs": []}) + "\n",
        encoding="utf-8",
    )


def test_sarif_cache_reuses_only_exact_query_inputs(tmp_path: Path) -> None:
    cache, db_path = _seed_query_cache_database(tmp_path)
    extension_pack = tmp_path / "extension"
    extension_pack.mkdir()
    extension_file = extension_pack / "models.yml"
    extension_file.write_text("extensions: []\n", encoding="utf-8")
    commands: list[list[str]] = []
    query_identity = ["query-pack-one"]

    with (
        patch("ai_codescan.engines.codeql._ensure_codeql_on_path"),
        patch("ai_codescan.engines.codeql.ensure_query_pack"),
        patch("ai_codescan.engines.codeql._codeql_version", return_value="2.23.0"),
        patch(
            "ai_codescan.engines.codeql._resolved_queries_identity",
            side_effect=lambda _suite: query_identity[0],
        ),
        patch(
            "ai_codescan.engines.codeql._run_codeql_command",
            side_effect=lambda command, **kwargs: _fake_analyze(commands, command, **kwargs),
        ),
    ):
        for _attempt in range(2):
            run_queries(
                db_path,
                cache_dir=cache,
                project_id="app",
                codeql_tags=["security/cwe/cwe-089"],
                extension_packs=[extension_pack],
            )
        assert len(commands) == 1

        run_queries(
            db_path,
            cache_dir=cache,
            project_id="app",
            codeql_tags=["security/cwe/cwe-079"],
            extension_packs=[extension_pack],
        )
        assert len(commands) == 2

        extension_file.write_text("extensions:\n  - addsTo: {}\n", encoding="utf-8")
        run_queries(
            db_path,
            cache_dir=cache,
            project_id="app",
            codeql_tags=["security/cwe/cwe-079"],
            extension_packs=[extension_pack],
        )
        assert len(commands) == 3

        query_identity[0] = "query-pack-two"
        result = run_queries(
            db_path,
            cache_dir=cache,
            project_id="app",
            codeql_tags=["security/cwe/cwe-079"],
            extension_packs=[extension_pack],
        )
        assert len(commands) == 4

        result.sarif_path.write_text("partial", encoding="utf-8")
        run_queries(
            db_path,
            cache_dir=cache,
            project_id="app",
            codeql_tags=["security/cwe/cwe-079"],
            extension_packs=[extension_pack],
        )
        assert len(commands) == 5


@pytest.mark.integration
@pytest.mark.skipif(not _has_codeql(), reason="codeql cli not installed")
def test_run_queries_emits_sarif(tmp_path: Path, fixtures_dir: Path) -> None:
    cache = tmp_path / "cache"
    cache.mkdir()
    db_path = build_database(
        fixtures_dir / "tiny-vuln",
        cache_dir=cache,
        project_id="tiny-vuln",
    )
    result = run_queries(
        db_path,
        cache_dir=cache,
        project_id="tiny-vuln",
        codeql_tags=["security/cwe/cwe-089"],
    )
    assert isinstance(result, CodeqlResult)
    assert result.sarif_path.is_file()
    assert result.sarif_path.stat().st_size > 0


# ---------------------------------------------------------------------------
# Real CodeQL integration tests for the other supported languages
# ---------------------------------------------------------------------------
#
# Each fixture-based test runs the full ``codeql database create`` +
# ``codeql database analyze`` flow against a tiny-* fixture. They are
# gated on the CodeQL CLI being installed (the language pack is fetched
# on first run if missing) plus any host-toolchain prerequisites the
# extractor needs:
#
#   - Java / C#: ``--build-mode=none`` — no host toolchain required.
#   - Ruby: bare-source extraction — no host toolchain required.
#   - Go: autobuild needs the ``go`` toolchain on PATH.


def _has_go_toolchain() -> bool:
    return shutil.which("go") is not None


@pytest.mark.integration
@pytest.mark.skipif(not _has_codeql(), reason="codeql cli not installed")
def test_codeql_runs_against_tiny_spring_java(tmp_path: Path, fixtures_dir: Path) -> None:
    """Build + analyze tiny-spring with the Java extractor (build-mode=none)."""
    try:
        ensure_query_pack("java")
    except RuntimeError as exc:
        pytest.skip(f"codeql/java-queries pack unavailable: {exc}")
    cache = tmp_path / "cache"
    cache.mkdir()
    db_path = build_database(
        fixtures_dir / "tiny-spring",
        cache_dir=cache,
        project_id="tiny-spring",
        language="java",
    )
    assert db_path.is_dir()
    result = run_queries(
        db_path,
        cache_dir=cache,
        project_id="tiny-spring",
        codeql_tags=["security/cwe/cwe-089"],
        language="java",
    )
    assert result.sarif_path.is_file()
    assert result.sarif_path.stat().st_size > 0


@pytest.mark.integration
@pytest.mark.skipif(not _has_codeql(), reason="codeql cli not installed")
@pytest.mark.skipif(not _has_go_toolchain(), reason="go toolchain not installed")
def test_codeql_runs_against_tiny_gin_go(tmp_path: Path, fixtures_dir: Path) -> None:
    """Build + analyze tiny-gin with the Go extractor (autobuild)."""
    try:
        ensure_query_pack("go")
    except RuntimeError as exc:
        pytest.skip(f"codeql/go-queries pack unavailable: {exc}")
    cache = tmp_path / "cache"
    cache.mkdir()
    db_path = build_database(
        fixtures_dir / "tiny-gin",
        cache_dir=cache,
        project_id="tiny-gin",
        language="go",
    )
    assert db_path.is_dir()
    result = run_queries(
        db_path,
        cache_dir=cache,
        project_id="tiny-gin",
        codeql_tags=["security/cwe/cwe-089"],
        language="go",
    )
    assert result.sarif_path.is_file()
    assert result.sarif_path.stat().st_size > 0


@pytest.mark.integration
@pytest.mark.skipif(not _has_codeql(), reason="codeql cli not installed")
def test_codeql_runs_against_tiny_sinatra_ruby(tmp_path: Path, fixtures_dir: Path) -> None:
    """Build + analyze tiny-sinatra with the Ruby extractor (bare-source)."""
    try:
        ensure_query_pack("ruby")
    except RuntimeError as exc:
        pytest.skip(f"codeql/ruby-queries pack unavailable: {exc}")
    cache = tmp_path / "cache"
    cache.mkdir()
    db_path = build_database(
        fixtures_dir / "tiny-sinatra",
        cache_dir=cache,
        project_id="tiny-sinatra",
        language="ruby",
    )
    assert db_path.is_dir()
    result = run_queries(
        db_path,
        cache_dir=cache,
        project_id="tiny-sinatra",
        codeql_tags=["security/cwe/cwe-089"],
        language="ruby",
    )
    assert result.sarif_path.is_file()
    assert result.sarif_path.stat().st_size > 0


@pytest.mark.integration
@pytest.mark.skipif(not _has_codeql(), reason="codeql cli not installed")
def test_codeql_runs_against_tiny_aspnet_csharp(tmp_path: Path, fixtures_dir: Path) -> None:
    """Build + analyze tiny-aspnet with the C# extractor (build-mode=none)."""
    try:
        ensure_query_pack("csharp")
    except RuntimeError as exc:
        pytest.skip(f"codeql/csharp-queries pack unavailable: {exc}")
    cache = tmp_path / "cache"
    cache.mkdir()
    db_path = build_database(
        fixtures_dir / "tiny-aspnet",
        cache_dir=cache,
        project_id="tiny-aspnet",
        language="csharp",
    )
    assert db_path.is_dir()
    result = run_queries(
        db_path,
        cache_dir=cache,
        project_id="tiny-aspnet",
        codeql_tags=["security/cwe/cwe-089"],
        language="csharp",
    )
    assert result.sarif_path.is_file()
    assert result.sarif_path.stat().st_size > 0
