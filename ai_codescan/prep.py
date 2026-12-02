"""End-to-end ``prep`` orchestration."""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import suppress
from dataclasses import dataclass, replace
from itertools import chain
from pathlib import Path

import duckdb

from ai_codescan.artifact_id import project_artifact_id
from ai_codescan.ast.runner import AstJob, run_jobs
from ai_codescan.cache_state import build_scan_fingerprint, scan_stage_is_current, set_scan_stage
from ai_codescan.codeql_extensions import render_codeql_yaml_extensions
from ai_codescan.config import compute_repo_id
from ai_codescan.engines.codeql import build_database, run_queries
from ai_codescan.entrypoints.detectors import Entrypoint, detect_entrypoints
from ai_codescan.entrypoints.ingest import ingest_entrypoints
from ai_codescan.entrypoints.render import render_entrypoints_md
from ai_codescan.index.duckdb_ingest import ingest as duckdb_ingest
from ai_codescan.index.duckdb_ingest import resolve_repository_xrefs
from ai_codescan.index.duckdb_schema import apply_schema
from ai_codescan.index.scip import (
    ScipDependenciesUnavailableError,
    ScipWorkspace,
    build_scip_index,
    isolated_node_dependency_workspace,
)
from ai_codescan.ingest.sarif import ingest_sarif
from ai_codescan.manifest import IGNORED_SOURCE_DIRS
from ai_codescan.prep_project_cache import (
    ProjectPrepArtifacts,
    build_prep_implementation_fingerprint,
    build_project_prep_fingerprint,
    load_project_prep_artifacts,
    publish_project_prep_artifacts,
)
from ai_codescan.repo_lock import repo_scan_lock
from ai_codescan.repo_md import render_repo_md
from ai_codescan.sidecars import emit_sidecars
from ai_codescan.snapshot import SnapshotResult, take_snapshot
from ai_codescan.stack_detect import Project, ProjectKind, detect_projects
from ai_codescan.taxonomy.loader import BugClass
from ai_codescan.third_party import scip_pb2

log = logging.getLogger(__name__)

_SCIP_SINGLE_LINE_RANGE_LENGTH = 3
_SCIP_MULTI_LINE_RANGE_LENGTH = 4
_SCIP_JAVA_KOTLIN_VERSION = (2, 2)

_ANDROID_GRADLE_PLUGIN_IDS = ("com.android.application", "com.android.library")
_GRADLE_CONFIGURATION_NAMES = (
    "build.gradle",
    "build.gradle.kts",
    "gradle.properties",
    "libs.versions.toml",
    "settings.gradle",
    "settings.gradle.kts",
)
_KOTLIN_VERSION_PATTERNS = (
    re.compile(
        r"(?:kotlin\([\"'][^\"']+[\"']\)|"
        r"id\([\"']org\.jetbrains\.kotlin[^\"']*[\"']\))"
        r"\s*version\s*[\"'](?P<major>\d+)\.(?P<minor>\d+)"
    ),
    re.compile(
        r"(?im)^\s*(?:ext\.)?kotlin(?:Version|_version|\.version)?\b[^\n]*?"
        r"[\"']?(?P<major>\d+)\.(?P<minor>\d+)"
    ),
    re.compile(
        r"org\.jetbrains\.kotlin:kotlin-gradle-plugin:"
        r"(?P<major>\d+)\.(?P<minor>\d+)"
    ),
)

_PYTHON_SKIP_PARTS = IGNORED_SOURCE_DIRS | {"env"}

_JAVA_SKIP_PARTS = IGNORED_SOURCE_DIRS

_GO_SKIP_PARTS = IGNORED_SOURCE_DIRS

_RUBY_SKIP_PARTS = IGNORED_SOURCE_DIRS | {"tmp", "log"}

# ``local/`` and ``blib/`` hold Carton-vendored CPAN deps and MakeMaker build
# output respectively — third-party or generated code, not the project's own.
_PERL_SKIP_PARTS = IGNORED_SOURCE_DIRS | {"local", "blib", "_build"}

_PHP_SKIP_PARTS = IGNORED_SOURCE_DIRS | {
    "storage",  # Laravel storage/
}
_PHP_SKIP_SUBPATHS = frozenset({("wp-content", "uploads"), ("wp-content", "cache")})

_CSHARP_SKIP_PARTS = IGNORED_SOURCE_DIRS | {
    "bin",  # .NET build output
    "obj",  # .NET intermediate output
    ".vs",
}

_IOS_SKIP_PARTS = IGNORED_SOURCE_DIRS | {"DerivedData", "Pods", "build"}

_CONFIG_SKIP_PARTS = IGNORED_SOURCE_DIRS

_SOURCE_INDEX_TABLES = (
    "storage_taint",
    "storage_reads",
    "storage_writes",
    "storage_locations",
    "flow_metadata",
    "flows",
    "taint_sources",
    "taint_sinks",
    "entrypoints",
    "xrefs",
    "symbols",
    "files",
    "candidate_scores",
)

_PREP_INCOMPLETE_MARKER = ".prep-incomplete"


@dataclass(frozen=True, slots=True)
class _ProjectIndexPlan:
    project: Project
    jobs: list[AstJob]
    artifact_id: str
    fingerprint: str


def _has_skipped_part(path: Path, *, base: Path, skipped: frozenset[str]) -> bool:
    return any(part in skipped for part in path.relative_to(base).parts)


def _has_skipped_subpath(
    path: Path,
    *,
    base: Path,
    skipped: frozenset[tuple[str, ...]],
) -> bool:
    parts = path.relative_to(base).parts
    return any(
        tuple(parts[index : index + len(candidate)]) == candidate
        for candidate in skipped
        for index in range(len(parts) - len(candidate) + 1)
    )


def _source_files(
    base: Path,
    *,
    suffixes: set[str],
    skipped: frozenset[str],
) -> list[Path]:
    return [
        path
        for path in base.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and path.suffix in suffixes
        and not _has_skipped_part(path, base=base, skipped=skipped)
    ]


def _clear_source_index(conn: duckdb.DuckDBPyConnection) -> None:
    """Clear derived source state before rebuilding a changed snapshot."""
    for table in _SOURCE_INDEX_TABLES:
        conn.execute(f"DELETE FROM {table}")  # noqa: S608 - names are a fixed internal tuple


def _files_for_project(
    snapshot_root: Path, project: Project
) -> tuple[
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
    list[Path],
]:
    """Return per-language file lists under ``project.base_path``.

    Order follows the language-specific assignments below.
    Kotlin shares JVM tooling with Java, so a JAVA-kind project that also
    contains ``.kt`` / ``.kts`` files emits both a ``java`` and a
    ``kotlin`` AST job. Bash scripts emit their own AST job whenever the
    project carries ``.sh`` / ``.bash`` files (CI / glue scripts in
    polyglot repos count too). YAML files emit a ``yaml`` AST job in every
    project so application and deployment configuration stays visible beside
    the primary source language.
    """
    base = snapshot_root / project.base_path
    ts = _source_files(
        base,
        suffixes={".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"},
        skipped=IGNORED_SOURCE_DIRS,
    )
    html = _source_files(base, suffixes={".html", ".htm"}, skipped=_CONFIG_SKIP_PARTS)
    python = _source_files(base, suffixes={".py", ".pyi"}, skipped=_PYTHON_SKIP_PARTS)
    java = _source_files(base, suffixes={".java"}, skipped=_JAVA_SKIP_PARTS)
    kotlin = _source_files(base, suffixes={".kt", ".kts"}, skipped=_JAVA_SKIP_PARTS)
    go = _source_files(base, suffixes={".go"}, skipped=_GO_SKIP_PARTS)
    ruby = _source_files(base, suffixes={".rb", ".rake"}, skipped=_RUBY_SKIP_PARTS)
    php = [
        path
        for path in _source_files(base, suffixes={".php", ".phtml"}, skipped=_PHP_SKIP_PARTS)
        if not _has_skipped_subpath(path, base=base, skipped=_PHP_SKIP_SUBPATHS)
    ]
    csharp = _source_files(base, suffixes={".cs"}, skipped=_CSHARP_SKIP_PARTS)
    swift = (
        _source_files(base, suffixes={".swift"}, skipped=_IOS_SKIP_PARTS)
        if project.kind is ProjectKind.IOS
        else []
    )
    objective_c = (
        _source_files(base, suffixes={".m", ".mm", ".pch"}, skipped=_IOS_SKIP_PARTS)
        if project.kind is ProjectKind.IOS
        else []
    )
    if objective_c:
        objective_c.extend(_source_files(base, suffixes={".h"}, skipped=_IOS_SKIP_PARTS))
    bash = _source_files(base, suffixes={".sh", ".bash"}, skipped=IGNORED_SOURCE_DIRS)
    perl = _source_files(base, suffixes={".pl", ".pm", ".psgi", ".t"}, skipped=_PERL_SKIP_PARTS)
    yaml_files = _source_files(base, suffixes={".yml", ".yaml"}, skipped=_CONFIG_SKIP_PARTS)
    return (
        ts,
        html,
        python,
        java,
        go,
        ruby,
        php,
        csharp,
        kotlin,
        swift,
        objective_c,
        bash,
        perl,
        yaml_files,
    )


def _ast_jobs_for_project(snapshot_root: Path, project: Project) -> list[AstJob]:
    base = snapshot_root / project.base_path
    (
        ts_files,
        html_files,
        py_files,
        java_files,
        go_files,
        ruby_files,
        php_files,
        csharp_files,
        kotlin_files,
        swift_files,
        objective_c_files,
        bash_files,
        perl_files,
        yaml_files,
    ) = _files_for_project(snapshot_root, project)
    jobs: list[AstJob] = []
    if ts_files:
        tsconfig = base / "tsconfig.json"
        jobs.append(
            AstJob(
                kind="ts",
                project_root=base,
                files=ts_files,
                tsconfig=tsconfig if tsconfig.is_file() else None,
            )
        )
    inputs = (
        ("html", html_files, True),
        ("python", py_files, project.kind is ProjectKind.PYTHON),
        ("java", java_files, project.kind is ProjectKind.JAVA),
        ("go", go_files, project.kind is ProjectKind.GO),
        ("ruby", ruby_files, project.kind is ProjectKind.RUBY),
        ("php", php_files, project.kind is ProjectKind.PHP),
        ("csharp", csharp_files, project.kind is ProjectKind.CSHARP),
        ("kotlin", kotlin_files, project.kind is ProjectKind.JAVA),
        ("swift", swift_files, project.kind is ProjectKind.IOS),
        ("objective-c", objective_c_files, project.kind is ProjectKind.IOS),
        ("bash", bash_files, True),
        ("perl", perl_files, True),
        ("yaml", yaml_files, True),
    )
    jobs.extend(
        AstJob(kind=kind, project_root=base, files=files)
        for kind, files, supported in inputs
        if files and supported
    )
    return jobs


def _deduplicate_ast_jobs(
    jobs: list[AstJob],
    indexed_files: set[tuple[str, Path]],
) -> list[AstJob]:
    """Keep each language/file pair in only one project job."""
    unique_jobs: list[AstJob] = []
    for job in jobs:
        unique_files = [path for path in job.files if (job.kind, path) not in indexed_files]
        indexed_files.update((job.kind, path) for path in unique_files)
        if unique_files:
            unique_jobs.append(
                AstJob(
                    kind=job.kind,
                    project_root=job.project_root,
                    files=unique_files,
                    tsconfig=job.tsconfig,
                )
            )
    return unique_jobs


def _scip_language_for_project(project: Project) -> str | None:
    """Return the SCIP indexer language for ``project``, or None to skip."""
    if project.kind is ProjectKind.NODE and "typescript" in project.languages:
        return "javascript"
    if project.kind is ProjectKind.PYTHON and "python" in project.languages:
        return "python"
    if project.kind is ProjectKind.JAVA and (
        "java" in project.languages or "kotlin" in project.languages
    ):
        return "java"
    if project.kind is ProjectKind.GO and "go" in project.languages:
        return "go"
    return None


def _gradle_configuration_files(project_root: Path) -> list[Path]:
    files = {
        path
        for name in _GRADLE_CONFIGURATION_NAMES
        for path in project_root.rglob(name)
        if path.is_file()
    }
    return sorted(files)


def _read_gradle_configuration(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log.debug("cannot read Gradle configuration %s: %s", path, exc)
        return ""


def _is_android_gradle_project(project_root: Path) -> bool:
    for path in _gradle_configuration_files(project_root):
        if path.name not in {"build.gradle", "build.gradle.kts"}:
            continue
        configuration = _read_gradle_configuration(path)
        if any(plugin_id in configuration for plugin_id in _ANDROID_GRADLE_PLUGIN_IDS):
            return True
    return False


def _detected_kotlin_version(project_root: Path) -> tuple[int, int] | None:
    versions: set[tuple[int, int]] = set()
    for path in _gradle_configuration_files(project_root):
        configuration = _read_gradle_configuration(path)
        for pattern in _KOTLIN_VERSION_PATTERNS:
            versions.update(
                (int(match.group("major")), int(match.group("minor")))
                for match in pattern.finditer(configuration)
            )
    return min(versions) if versions else None


def _scip_java_skip_reason(project_root: Path) -> str | None:
    if _is_android_gradle_project(project_root):
        return "Android Gradle application and library modules are not supported"
    kotlin_version = _detected_kotlin_version(project_root)
    if kotlin_version is None or kotlin_version == _SCIP_JAVA_KOTLIN_VERSION:
        return None
    version = ".".join(str(part) for part in kotlin_version)
    return f"Kotlin {version} does not match the Kotlin 2.2 compiler used by scip-java"


def _scip_occurrence_line_range(
    occurrence: scip_pb2.Occurrence,
) -> tuple[int, int] | None:
    typed_range = occurrence.WhichOneof("typed_range")
    if typed_range == "single_line_range":
        line = occurrence.single_line_range.line + 1
        return line, line
    if typed_range == "multi_line_range":
        return (
            occurrence.multi_line_range.start_line + 1,
            occurrence.multi_line_range.end_line + 1,
        )

    legacy_range = occurrence.range
    if len(legacy_range) == _SCIP_SINGLE_LINE_RANGE_LENGTH:
        line = legacy_range[0] + 1
        return line, line
    if len(legacy_range) == _SCIP_MULTI_LINE_RANGE_LENGTH:
        return legacy_range[0] + 1, legacy_range[2] + 1
    return None


def _scip_tool_is_available(language: str) -> bool:
    if language == "java" and os.environ.get("AI_CODESCAN_SCIP_JAVA_INDEX"):
        return True
    tool = {
        "javascript": "scip-typescript",
        "python": "scip-python",
        "java": "scip-java",
        "go": "scip-go",
    }[language]
    return shutil.which(tool) is not None


def _build_scip_lookup(
    snapshot_root: Path,
    projects: list[Project],
    cache_dir: Path,
    dependency_root: Path,
) -> tuple[dict, bool]:
    needs_node_dependencies = any(
        _scip_language_for_project(project) in {"javascript", "java"} for project in projects
    )
    if not needs_node_dependencies:
        return _build_scip_lookup_with_dependencies(
            snapshot_root,
            projects,
            cache_dir,
            dependency_root,
        )
    try:
        with isolated_node_dependency_workspace(
            dependency_root,
            cache_dir=cache_dir,
        ) as installed_dependency_root:
            return _build_scip_lookup_with_dependencies(
                snapshot_root,
                projects,
                cache_dir,
                installed_dependency_root,
            )
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        log.warning("isolated Node dependency install failed: %s", exc)
        lookup, _had_failures = _build_scip_lookup_with_dependencies(
            snapshot_root,
            projects,
            cache_dir,
            dependency_root,
        )
        return lookup, True


def _build_scip_lookup_with_dependencies(
    snapshot_root: Path,
    projects: list[Project],
    cache_dir: Path,
    dependency_root: Path,
) -> tuple[dict, bool]:
    lookup: dict = {}
    had_failures = False
    for project in projects:
        scip_language = _scip_language_for_project(project)
        if scip_language is None:
            continue
        project_root = snapshot_root / project.base_path
        if scip_language == "java" and (reason := _scip_java_skip_reason(project_root)):
            log.warning("scip-java skipped for %s: %s", project.name, reason)
            continue
        if not _scip_tool_is_available(scip_language):
            log.warning("scip index unavailable for %s (%s)", project.name, scip_language)
            continue
        try:
            result = build_scip_index(
                project_root,
                cache_dir=cache_dir,
                project_id=project_artifact_id(project.name, project.base_path),
                language=scip_language,
                workspace=ScipWorkspace(
                    snapshot_root=snapshot_root,
                    project_base_path=project.base_path,
                    dependency_root=dependency_root,
                ),
            )
        except ScipDependenciesUnavailableError as exc:
            log.warning("scip index deferred for %s: %s", project.name, exc)
            had_failures = True
            continue
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            log.warning("scip index failed for %s: %s", project.name, exc)
            had_failures = True
            continue
        for doc in result.iter_documents():
            file = (snapshot_root / project.base_path / doc.relative_path).as_posix()
            for occ in doc.occurrences:
                line_range = _scip_occurrence_line_range(occ)
                if not occ.symbol or line_range is None:
                    continue
                start, end = line_range
                lookup[(file, start, end)] = f"scip:{occ.symbol}"
    return lookup, had_failures


def _codeql_language_for_project(project: Project) -> str | None:  # noqa: PLR0911 - one early-return per language is the clearest expression
    """Return the CodeQL language token for ``project``, or None if unsupported."""
    if project.kind is ProjectKind.NODE and project.languages.intersection(
        {"javascript", "typescript"}
    ):
        return "javascript"
    if project.kind is ProjectKind.PYTHON and "python" in project.languages:
        return "python"
    if project.kind is ProjectKind.JAVA and "java" in project.languages:
        return "java"
    if project.kind is ProjectKind.GO and "go" in project.languages:
        return "go"
    if project.kind is ProjectKind.RUBY and "ruby" in project.languages:
        return "ruby"
    if project.kind is ProjectKind.CSHARP and "csharp" in project.languages:
        return "csharp"
    if project.kind is ProjectKind.IOS and "swift" in project.languages:
        return "swift"
    return None


def _codeql_skip_reason(project: Project, language: str | None) -> str | None:
    if (
        project.kind is ProjectKind.JAVA
        and "kotlin" in project.languages
        and "java" not in project.languages
    ):
        return "--build-mode=none does not extract Kotlin-only projects"
    if language is None and project.kind is ProjectKind.IOS and "objective-c" in project.languages:
        return "Objective-C is not supported"
    if language == "swift" and sys.platform != "darwin":
        return "Swift extraction requires macOS"
    return None


def _render_codeql_extension_packs(repo_dir: Path) -> list[Path]:
    """Render the per-language CodeQL extension YAMLs from the JSON sidecar.

    Phase 11: the model-proposal flow appends sinks to
    ``<repo_dir>/aics-codeql-extension-packs.json`` (promoted) +
    ``...staged.json`` (staged, NOT loaded at scan time). At scan time we
    emit per-language YAML files into ``<repo_dir>/codeql/model-packs/<lang>/``
    and return the language dirs so ``run_queries`` can pass them as
    ``--model-packs``. Missing or empty sidecar → empty list.
    """
    promoted = repo_dir / "aics-codeql-extension-packs.json"
    if not promoted.is_file():
        return []
    out_dir = repo_dir / "codeql" / "model-packs"
    written = render_codeql_yaml_extensions(promoted, out_dir=out_dir)
    if not written:
        return []
    # Each YAML lives at ``<out_dir>/<language>/extension.yml``; the language
    # dir is what `--model-packs` expects.
    lang_dirs = sorted({path.parent for path in written})
    return list(lang_dirs)


def _codeql_packs_for_language(
    extension_packs: list[Path] | None,
    language: str,
) -> list[Path] | None:
    if not extension_packs:
        return None
    matching = [path for path in extension_packs if path.name == language]
    return matching or None


def _codeql_tags(bug_classes: list[BugClass] | None) -> list[str]:
    return list(chain.from_iterable(item.codeql_tags for item in bug_classes or []))


@dataclass(frozen=True, slots=True)
class _CodeQLRunContext:
    snapshot_root: Path
    repo_dir: Path
    tags: list[str]
    extension_packs: list[Path] | None
    conn: duckdb.DuckDBPyConnection


def _run_codeql_project(
    project: Project,
    language: str,
    context: _CodeQLRunContext,
) -> None:
    project_id = project_artifact_id(project.name, project.base_path)
    db_path = build_database(
        context.snapshot_root / project.base_path,
        cache_dir=context.repo_dir,
        project_id=project_id,
        language=language,
    )
    result = run_queries(
        db_path,
        cache_dir=context.repo_dir,
        project_id=project_id,
        codeql_tags=context.tags,
        language=language,
        extension_packs=_codeql_packs_for_language(context.extension_packs, language),
    )
    ingest_sarif(
        context.conn,
        sarif_path=result.sarif_path,
        project_id=project_id,
        snapshot_root=context.snapshot_root / project.base_path,
        engine="codeql",
    )


def _run_codeql_for_projects(  # noqa: PLR0913 - five positional data inputs; policy is keyword-only
    snapshot_root: Path,
    projects: list[Project],
    repo_dir: Path,
    bug_classes: list[BugClass] | None,
    conn,
    *,
    strict: bool,
) -> bool:
    """Run CodeQL and return whether available projects failed in fallback mode."""
    tags = _codeql_tags(bug_classes)
    extension_packs = _render_codeql_extension_packs(repo_dir) or None
    if shutil.which("codeql") is None:
        if strict:
            raise RuntimeError("codeql engine requested but codeql is not on PATH")
        log.warning("codeql unavailable; hybrid fallback remains active")
        return False
    context = _CodeQLRunContext(
        snapshot_root=snapshot_root,
        repo_dir=repo_dir,
        tags=tags,
        extension_packs=extension_packs,
        conn=conn,
    )
    had_failures = False
    for project in projects:
        language = _codeql_language_for_project(project)
        if reason := _codeql_skip_reason(project, language):
            log.info("CodeQL skipped for %s: %s", project.name, reason)
            continue
        if language is None:
            continue
        try:
            _run_codeql_project(project, language, context)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            if strict:
                raise RuntimeError(f"codeql failed for {project.name}: {exc}") from exc
            log.warning("codeql failed for %s: %s", project.name, exc)
            had_failures = True
    return had_failures


def _mark_prep_started(repo_dir: Path) -> bool:
    """Write the crash marker and return whether an earlier attempt left it behind."""
    marker = repo_dir / _PREP_INCOMPLETE_MARKER
    was_incomplete = marker.is_file()
    temporary = marker.with_suffix(".tmp")
    temporary.write_text("prep in progress\n", encoding="utf-8")
    temporary.replace(marker)
    return was_incomplete


def _project_index_plans(
    snapshot_root: Path,
    projects: list[Project],
) -> list[_ProjectIndexPlan]:
    implementation = build_prep_implementation_fingerprint()
    indexed_ast_files: set[tuple[str, Path]] = set()
    plans: list[_ProjectIndexPlan] = []
    for project in projects:
        jobs = _deduplicate_ast_jobs(
            _ast_jobs_for_project(snapshot_root, project),
            indexed_ast_files,
        )
        plans.append(
            _ProjectIndexPlan(
                project=project,
                jobs=jobs,
                artifact_id=project_artifact_id(project.name, project.base_path),
                fingerprint=build_project_prep_fingerprint(
                    snapshot_root,
                    project,
                    jobs,
                    implementation_fingerprint=implementation,
                ),
            )
        )
    return plans


def _records_for_jobs(jobs: list[AstJob]) -> list[dict]:
    return list(run_jobs(jobs)) if jobs else []


def _scip_lookup_for_jobs(jobs: list[AstJob], scip_lookup: dict) -> dict:
    owned_files = {path.resolve().as_posix() for job in jobs for path in job.files}
    return {
        key: symbol
        for key, symbol in scip_lookup.items()
        if Path(str(key[0])).resolve().as_posix() in owned_files
    }


def _ingest_project_records(
    conn: duckdb.DuckDBPyConnection,
    *,
    project: Project,
    records: list[dict],
    scip_lookup: dict,
    snapshot_root: Path,
) -> None:
    files = [record for record in records if record.get("type") == "file"]
    symbols = [record for record in records if record.get("type") == "symbol"]
    xrefs = [record for record in records if record.get("type") == "xref"]
    duckdb_ingest(
        conn,
        files=files,
        symbols=symbols,
        xrefs=xrefs,
        scip_lookup=scip_lookup,
        project_id=project.name,
        snapshot_root=snapshot_root,
    )
    ingest_entrypoints(conn, detect_entrypoints(xrefs=xrefs, symbols=symbols))


def _index_projects(
    conn: duckdb.DuckDBPyConnection,
    *,
    snapshot_root: Path,
    projects: list[Project],
    scip_lookup: dict,
) -> None:
    indexed_ast_files: set[tuple[str, Path]] = set()
    for project in projects:
        jobs = _deduplicate_ast_jobs(
            _ast_jobs_for_project(snapshot_root, project),
            indexed_ast_files,
        )
        if not jobs:
            continue
        _ingest_project_records(
            conn,
            project=project,
            records=_records_for_jobs(jobs),
            scip_lookup=scip_lookup,
            snapshot_root=snapshot_root,
        )
    resolution_stats = resolve_repository_xrefs(conn)
    log.info("repository call resolution: %s", resolution_stats)


def _index_projects_with_cache(
    conn: duckdb.DuckDBPyConnection,
    *,
    snapshot_root: Path,
    projects: list[Project],
    repo_dir: Path,
    dependency_root: Path,
) -> bool:
    plans = _project_index_plans(snapshot_root, projects)
    cached: dict[str, ProjectPrepArtifacts] = {}
    for plan in plans:
        artifacts = load_project_prep_artifacts(
            repo_dir,
            project_id=plan.artifact_id,
            fingerprint=plan.fingerprint,
            snapshot_root=snapshot_root,
        )
        if artifacts is not None:
            cached[plan.artifact_id] = artifacts
            log.info("reusing prep artifacts for %s", plan.project.name)

    pending = [plan for plan in plans if plan.artifact_id not in cached]
    scip_lookup, had_gaps = _build_scip_lookup(
        snapshot_root,
        [plan.project for plan in pending],
        repo_dir,
        dependency_root,
    )
    for plan in plans:
        artifacts = cached.get(plan.artifact_id)
        if artifacts is None:
            artifacts = ProjectPrepArtifacts(
                records=_records_for_jobs(plan.jobs),
                scip_lookup=_scip_lookup_for_jobs(plan.jobs, scip_lookup),
            )
            if not had_gaps:
                publish_project_prep_artifacts(
                    repo_dir,
                    project_id=plan.artifact_id,
                    fingerprint=plan.fingerprint,
                    snapshot_root=snapshot_root,
                    artifacts=artifacts,
                )
        _ingest_project_records(
            conn,
            project=plan.project,
            records=artifacts.records,
            scip_lookup=artifacts.scip_lookup,
            snapshot_root=snapshot_root,
        )
    resolution_stats = resolve_repository_xrefs(conn)
    log.info("repository call resolution: %s", resolution_stats)
    return had_gaps


def _entrypoints_from_index(conn: duckdb.DuckDBPyConnection) -> list[Entrypoint]:
    rows = conn.execute("SELECT symbol_id, kind, signature, file, line FROM entrypoints").fetchall()
    return [
        Entrypoint(
            symbol_id=symbol_id,
            kind=kind,
            signature=signature,
            file=file or "",
            line=int(line or 0),
        )
        for symbol_id, kind, signature, file, line in rows
    ]


def _write_text_atomic(path: Path, content: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)


def _emit_index_artifacts(  # noqa: PLR0913 - one positional arg; artifact context is keyword-only
    conn: duckdb.DuckDBPyConnection,
    *,
    target_name: str,
    projects: list[Project],
    snapshot_root: Path,
    artifact_root: Path,
) -> None:
    _write_text_atomic(
        artifact_root / "repo.md",
        render_repo_md(target_name=target_name, projects=projects),
    )
    _write_text_atomic(
        artifact_root / "entrypoints.md",
        render_entrypoints_md(
            target_name=target_name,
            entrypoints=_entrypoints_from_index(conn),
        ),
    )
    sidecars_root = artifact_root / "sidecars"
    sidecars_root.mkdir(parents=True, exist_ok=True)
    emit_sidecars(conn, snapshot_root=snapshot_root, sidecars_root=sidecars_root)


def _promote_index_artifacts(artifact_root: Path, repo_dir: Path) -> None:
    """Publish staged projections only after the DuckDB transaction commits."""
    for name in ("repo.md", "entrypoints.md"):
        (artifact_root / name).replace(repo_dir / name)
    staged_sidecars = artifact_root / "sidecars"
    live_sidecars = repo_dir / "sidecars"
    backup_sidecars = repo_dir / ".sidecars.previous"
    if backup_sidecars.exists():
        shutil.rmtree(backup_sidecars)
    if live_sidecars.exists():
        live_sidecars.replace(backup_sidecars)
    try:
        staged_sidecars.replace(live_sidecars)
    except BaseException:
        if backup_sidecars.exists() and not live_sidecars.exists():
            backup_sidecars.replace(live_sidecars)
        raise
    if backup_sidecars.exists():
        shutil.rmtree(backup_sidecars)


def _rebuild_source_index(  # noqa: PLR0913 - one positional arg; scan context is keyword-only
    conn: duckdb.DuckDBPyConnection,
    *,
    snapshot_root: Path,
    projects: list[Project],
    repo_dir: Path,
    bug_classes: list[BugClass] | None,
    engine: str,
    dependency_root: Path,
) -> bool:
    _clear_source_index(conn)
    had_gaps = _index_projects_with_cache(
        conn,
        snapshot_root=snapshot_root,
        projects=projects,
        repo_dir=repo_dir,
        dependency_root=dependency_root,
    )
    if engine in {"codeql", "hybrid"}:
        had_gaps = (
            _run_codeql_for_projects(
                snapshot_root,
                projects,
                repo_dir,
                bug_classes,
                conn,
                strict=engine == "codeql",
            )
            or had_gaps
        )
    return had_gaps


def _prepare_index(  # noqa: PLR0913 - transaction inputs are keyword-only orchestration state
    *,
    db_path: Path,
    db_existed: bool,
    fingerprint: str,
    engine: str,
    force: bool,
    previous_attempt_failed: bool,
    snapshot: SnapshotResult,
    projects: list[Project],
    repo_dir: Path,
    target_name: str,
    bug_classes: list[BugClass] | None,
    artifact_root: Path,
    quiet: bool,
    dependency_root: Path,
) -> bool:
    conn = duckdb.connect(str(db_path))
    try:
        apply_schema(conn)
        incremental = (
            not force
            and not previous_attempt_failed
            and snapshot.skipped
            and db_existed
            and scan_stage_is_current(
                conn,
                fingerprint=fingerprint,
                engine=engine,
                required_stage="prep",
            )
        )
        if incremental:
            if not quiet:
                log.info("skipping AST/SCIP/CodeQL stages — cached results reused")
            _emit_index_artifacts(
                conn,
                target_name=target_name,
                projects=projects,
                snapshot_root=snapshot.snapshot_dir,
                artifact_root=artifact_root,
            )
            return True
        conn.execute("BEGIN TRANSACTION")
        try:
            had_gaps = _rebuild_source_index(
                conn,
                snapshot_root=snapshot.snapshot_dir,
                projects=projects,
                repo_dir=repo_dir,
                bug_classes=bug_classes,
                engine=engine,
                dependency_root=dependency_root,
            )
            _emit_index_artifacts(
                conn,
                target_name=target_name,
                projects=projects,
                snapshot_root=snapshot.snapshot_dir,
                artifact_root=artifact_root,
            )
            if engine in {"hybrid", "llm-heavy"}:
                stage = "prep_with_gaps" if had_gaps else "prep"
            else:
                stage = "complete_with_gaps" if had_gaps else "complete"
            set_scan_stage(conn, fingerprint=fingerprint, engine=engine, stage=stage)
            conn.execute("COMMIT")
        except BaseException:
            with suppress(duckdb.Error):
                conn.execute("ROLLBACK")
            raise
        return False
    finally:
        conn.close()


def run_prep(  # noqa: PLR0913 - keyword-only orchestration knobs
    target: Path,
    *,
    cache_root: Path,
    commit: str | None = None,
    bug_classes: list[BugClass] | None = None,
    engine: str = "codeql",
    llm_provider: str = "claude",
    llm_model: str = "",
    quiet: bool = False,
    force: bool = False,
) -> tuple[SnapshotResult, Path]:
    """Snapshot, detect, AST, SCIP, ingest. Returns the snapshot result and the duckdb path.

    Reuse requires both a matching snapshot and a complete scanner/config fingerprint.
    A failed rebuild rolls back source-derived rows and leaves a crash marker that forces
    the next invocation to retry. Pass ``force=True`` to bypass reuse explicitly.
    """
    repo_dir = cache_root / compute_repo_id(target)
    repo_dir.mkdir(parents=True, exist_ok=True)
    with repo_scan_lock(repo_dir):
        previous_attempt_failed = _mark_prep_started(repo_dir)
        snap = take_snapshot(target, cache_dir=repo_dir, commit=commit)
        projects = detect_projects(snap.snapshot_dir)
        fingerprint = build_scan_fingerprint(
            repo_dir,
            engine=engine,
            bug_classes=bug_classes,
            engine_config=(
                {"llm_provider": llm_provider, "llm_model": llm_model}
                if engine == "llm-heavy"
                else None
            ),
        )
        db_path = repo_dir / "index.duckdb"
        db_existed = db_path.is_file()
        artifact_root = Path(tempfile.mkdtemp(prefix=".prep-artifacts-", dir=repo_dir))
        try:
            incremental = _prepare_index(
                db_path=db_path,
                db_existed=db_existed,
                fingerprint=fingerprint,
                engine=engine,
                force=force,
                previous_attempt_failed=previous_attempt_failed,
                snapshot=snap,
                projects=projects,
                repo_dir=repo_dir,
                target_name=target.name,
                bug_classes=bug_classes,
                artifact_root=artifact_root,
                quiet=quiet,
                dependency_root=target.resolve(),
            )
            _promote_index_artifacts(artifact_root, repo_dir)
        finally:
            if artifact_root.exists():
                shutil.rmtree(artifact_root)
        (repo_dir / _PREP_INCOMPLETE_MARKER).unlink(missing_ok=True)
        return replace(
            snap,
            index_reused=incremental,
            scan_fingerprint=fingerprint,
        ), db_path
