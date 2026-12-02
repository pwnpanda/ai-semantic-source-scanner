"""Cache AST and SCIP prep artifacts for one detected subproject."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ai_codescan.artifact_id import normalize_artifact_id
from ai_codescan.ast.runner import AstJob
from ai_codescan.cache_gc import cache_entry_lock, mark_cache_entry_used
from ai_codescan.cache_state import _scanner_files, _tool_identity
from ai_codescan.manifest import build_manifest
from ai_codescan.source_paths import SourcePathError, resolve_contained_file
from ai_codescan.stack_detect import Project

_PROJECT_CACHE_VERSION = 1
_PREP_TOOLS = ("node", "perl", "scip-go", "scip-java", "scip-python", "scip-typescript")

ScipLookup = dict[tuple[str, int, int], str]


@dataclass(frozen=True, slots=True)
class ProjectPrepArtifacts:
    """Reusable AST records and resolved SCIP symbol identifiers."""

    records: list[dict[str, Any]]
    scip_lookup: ScipLookup


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


def build_prep_implementation_fingerprint() -> str:
    """Fingerprint scanner code and tools that produce project prep artifacts."""
    digest = hashlib.sha256()
    package_root = Path(__file__).resolve().parent
    settings = {
        "prebuilt_scip_java": os.environ.get("AI_CODESCAN_SCIP_JAVA_INDEX", ""),
        "tools": [_tool_identity(tool) for tool in _PREP_TOOLS],
        "version": _PROJECT_CACHE_VERSION,
    }
    digest.update(json.dumps(settings, sort_keys=True, separators=(",", ":")).encode())
    for path in _scanner_files(package_root):
        digest.update(path.relative_to(package_root).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    if prebuilt := os.environ.get("AI_CODESCAN_SCIP_JAVA_INDEX"):
        prebuilt_path = Path(prebuilt).expanduser()
        if prebuilt_path.is_file() and not prebuilt_path.is_symlink():
            digest.update(_hash_file(prebuilt_path).encode())
    return digest.hexdigest()


def _parent_file_entries(snapshot_root: Path, base_path: Path) -> list[tuple[str, str, int]]:
    entries: list[tuple[str, str, int]] = []
    for relative_parent in base_path.parents:
        parent = snapshot_root / relative_parent
        for path in sorted(parent.iterdir()):
            if not path.is_file() or path.is_symlink():
                continue
            entries.append(
                (
                    path.relative_to(snapshot_root).as_posix(),
                    _hash_file(path),
                    path.stat().st_size,
                )
            )
    return entries


def _project_payload(project: Project) -> dict[str, object]:
    return {
        "base_path": project.base_path.as_posix(),
        "frameworks": sorted(project.frameworks),
        "has_tsconfig": project.has_tsconfig,
        "is_workspace_member": project.is_workspace_member,
        "kind": project.kind.value,
        "languages": sorted(project.languages),
        "name": project.name,
        "package_manager": project.package_manager,
        "workspace_root": project.workspace_root.as_posix() if project.workspace_root else None,
    }


def _job_payload(snapshot_root: Path, jobs: list[AstJob]) -> list[dict[str, object]]:
    return [
        {
            "files": [path.relative_to(snapshot_root).as_posix() for path in job.files],
            "kind": job.kind,
            "tsconfig": (
                job.tsconfig.relative_to(snapshot_root).as_posix() if job.tsconfig else None
            ),
        }
        for job in jobs
    ]


def build_project_prep_fingerprint(
    snapshot_root: Path,
    project: Project,
    jobs: list[AstJob],
    *,
    implementation_fingerprint: str,
) -> str:
    """Return the exact cache key for one subproject prep artifact set."""
    project_root = snapshot_root / project.base_path
    project_files = [
        (entry.path, entry.sha256, entry.size) for entry in build_manifest(project_root)
    ]
    payload = {
        "implementation": implementation_fingerprint,
        "jobs": _job_payload(snapshot_root, jobs),
        "parent_files": _parent_file_entries(snapshot_root, project.base_path),
        "project": _project_payload(project),
        "project_files": project_files,
        "version": _PROJECT_CACHE_VERSION,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _serialized_lookup(snapshot_root: Path, lookup: ScipLookup) -> bytes:
    rows: list[dict[str, object]] = []
    for (raw_file, start, end), symbol in sorted(lookup.items()):
        file = resolve_contained_file(snapshot_root, raw_file)
        rows.append(
            {
                "end": end,
                "file": file.relative_to(snapshot_root.resolve()).as_posix(),
                "start": start,
                "symbol": symbol,
            }
        )
    return json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _serialized_records(snapshot_root: Path, records: list[dict[str, Any]]) -> bytes:
    normalized: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        if raw_file := item.get("file"):
            file = resolve_contained_file(snapshot_root, str(raw_file))
            item["file"] = file.relative_to(snapshot_root.resolve()).as_posix()
        normalized.append(item)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _restored_records(snapshot_root: Path, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    restored: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        if raw_file := item.get("file"):
            item["file"] = resolve_contained_file(snapshot_root, str(raw_file)).as_posix()
        restored.append(item)
    return restored


def _cache_entry(cache_root: Path, project_id: str, fingerprint: str) -> Path:
    return cache_root / "prep-projects" / normalize_artifact_id(project_id) / fingerprint


def _load_project_prep_entry(
    entry: Path,
    *,
    fingerprint: str,
    snapshot_root: Path,
) -> ProjectPrepArtifacts | None:
    records_path = entry / "ast.json"
    lookup_path = entry / "scip.json"
    marker_path = entry / "complete.json"
    if not all(
        path.is_file() and not path.is_symlink()
        for path in (records_path, lookup_path, marker_path)
    ):
        return None
    try:
        records_data = records_path.read_bytes()
        lookup_data = lookup_path.read_bytes()
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        expected = {
            "ast_sha256": hashlib.sha256(records_data).hexdigest(),
            "fingerprint": fingerprint,
            "scip_sha256": hashlib.sha256(lookup_data).hexdigest(),
            "version": _PROJECT_CACHE_VERSION,
        }
        if marker != expected:
            return None
        records = json.loads(records_data)
        lookup_rows = json.loads(lookup_data)
        if (
            not isinstance(records, list)
            or not all(isinstance(record, dict) for record in records)
            or not isinstance(lookup_rows, list)
            or not all(isinstance(row, dict) for row in lookup_rows)
        ):
            return None
        lookup = {
            (
                resolve_contained_file(snapshot_root, str(row["file"])).as_posix(),
                int(row["start"]),
                int(row["end"]),
            ): str(row["symbol"])
            for row in lookup_rows
        }
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError, SourcePathError):
        return None
    try:
        restored_records = _restored_records(snapshot_root, records)
    except (OSError, SourcePathError):
        return None
    return ProjectPrepArtifacts(records=restored_records, scip_lookup=lookup)


def load_project_prep_artifacts(
    cache_root: Path,
    *,
    project_id: str,
    fingerprint: str,
    snapshot_root: Path,
) -> ProjectPrepArtifacts | None:
    """Load one complete project artifact set and reject changed files."""
    entry = _cache_entry(cache_root, project_id, fingerprint)
    with cache_entry_lock(entry):
        artifacts = _load_project_prep_entry(
            entry,
            fingerprint=fingerprint,
            snapshot_root=snapshot_root,
        )
        if artifacts is not None:
            mark_cache_entry_used(entry)
        return artifacts


def publish_project_prep_artifacts(
    cache_root: Path,
    *,
    project_id: str,
    fingerprint: str,
    snapshot_root: Path,
    artifacts: ProjectPrepArtifacts,
) -> None:
    """Publish one complete project artifact set through an atomic rename."""
    entry = _cache_entry(cache_root, project_id, fingerprint)
    with cache_entry_lock(entry, exclusive=True):
        if entry.exists():
            shutil.rmtree(entry)
        entry.parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix=".pending-", dir=entry.parent))
        try:
            records = _serialized_records(snapshot_root, artifacts.records)
            lookup = _serialized_lookup(snapshot_root, artifacts.scip_lookup)
            (temporary / "ast.json").write_bytes(records)
            (temporary / "scip.json").write_bytes(lookup)
            marker = {
                "ast_sha256": hashlib.sha256(records).hexdigest(),
                "fingerprint": fingerprint,
                "scip_sha256": hashlib.sha256(lookup).hexdigest(),
                "version": _PROJECT_CACHE_VERSION,
            }
            (temporary / "complete.json").write_text(
                json.dumps(marker, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            os.rename(temporary, entry)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
