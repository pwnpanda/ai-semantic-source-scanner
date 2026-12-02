"""Wrap the CodeQL CLI: build database, run queries, emit SARIF."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import yaml

from ai_codescan.artifact_id import normalize_artifact_id
from ai_codescan.manifest import build_manifest

log = logging.getLogger(__name__)

_PACK_DOWNLOAD_TIMEOUT_SEC = 600
"""Hard cap for a single ``codeql pack download`` invocation.

Pack downloads vary widely (a few MB for Ruby up to a few hundred MB for
Java/C# on a cold cache); 10 minutes is generous enough to cover slow
networks while still surfacing a hung resolver."""

_PACK_DOWNLOAD_RETRIES = 2
"""Re-attempt count on transient download failures (network blips,
registry rate-limits). Total attempts = ``1 + _PACK_DOWNLOAD_RETRIES``."""

_QUERY_SUITES: dict[str, str] = {
    "javascript": "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
    "python": "codeql/python-queries:codeql-suites/python-security-extended.qls",
    "java": "codeql/java-queries:codeql-suites/java-security-extended.qls",
    "go": "codeql/go-queries:codeql-suites/go-security-extended.qls",
    "ruby": "codeql/ruby-queries:codeql-suites/ruby-security-extended.qls",
    "csharp": "codeql/csharp-queries:codeql-suites/csharp-security-extended.qls",
    "swift": "codeql/swift-queries:codeql-suites/swift-security-extended.qls",
}
"""Per-language default suite — security-extended is the broadest stable set.

Resolved as a CodeQL pack-qualified path; the bare ``.qls`` name is not
recognised by ``codeql database analyze``. The pack is downloaded on first
use via ``codeql pack download <pack>`` (auto-fetched when not present in
``~/.codeql/packages``)."""

_QUERY_PACKS: dict[str, str] = {
    "javascript": "codeql/javascript-queries",
    "python": "codeql/python-queries",
    "java": "codeql/java-queries",
    "go": "codeql/go-queries",
    "ruby": "codeql/ruby-queries",
    "csharp": "codeql/csharp-queries",
    "swift": "codeql/swift-queries",
}

_CODEQL_LANGUAGE_FLAG: dict[str, str] = {
    # Value passed to ``codeql database create --language=...``.
    # JS and TS share an extractor; Python is its own language; Java's
    # extractor analyses Kotlin too when present; Go is a single token;
    # Ruby is bare-source. Swift uses the macOS extractor.
    "javascript": "javascript-typescript",
    "python": "python",
    "java": "java-kotlin",
    "go": "go",
    "ruby": "ruby",
    "csharp": "csharp",
    "swift": "swift",
}

# Languages whose extractor needs ``--build-mode=none`` to extract source
# without an external build. JS/Python/Ruby don't accept this flag.
# Java/Kotlin: GA in CodeQL CLI 2.18.2.
# C#: GA in CodeQL CLI 2.18.4 — same shape, slightly less precision than
#     ``autobuild`` on Razor / source-generated code.
_CODEQL_BUILD_MODE_LANGS: frozenset[str] = frozenset({"java", "csharp"})
_CODEQL_AUTOBUILD_LANGS: frozenset[str] = frozenset({"swift"})

QUERY_SUITE = _QUERY_SUITES["javascript"]
"""Default JavaScript suite — kept as a public alias for back-compat."""

_DATABASE_CACHE_VERSION = 1
_SARIF_CACHE_VERSION = 1


def _ensure_codeql_on_path() -> None:
    if shutil.which("codeql") is None:
        raise RuntimeError("codeql CLI not on PATH. Install from github.com/github/codeql-cli.")


def _run_codeql_command(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    try:
        subprocess.run(cmd, check=True, capture_output=True, env=env)  # noqa: S603
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="replace") if exc.stderr else ""
        detail = stderr.strip() or "no stderr"
        raise RuntimeError(f"codeql command failed with exit {exc.returncode}: {detail}") from exc


def _codeql_version() -> str:
    try:
        result = subprocess.run(  # noqa: S603 - fixed CodeQL version command
            ["codeql", "version", "--format=json"],  # noqa: S607
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() if isinstance(exc.stderr, str) else ""
        detail = stderr or "no stderr"
        raise RuntimeError(f"codeql version failed with exit {exc.returncode}: {detail}") from exc
    output = result.stdout.strip()
    if not output:
        raise RuntimeError("codeql version returned no output")
    return output


def _tool_identity(command: list[str]) -> dict[str, object]:
    executable = shutil.which(command[0])
    if executable is None:
        return {"available": False, "tool": command[0]}
    path = Path(executable).resolve()
    try:
        stat = path.stat()
        result = subprocess.run(  # noqa: S603 - resolved host tool and fixed version arguments
            [path.as_posix(), *command[1:]],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        return {
            "available": False,
            "error": str(exc),
            "path": path.as_posix(),
            "tool": command[0],
        }
    return {
        "available": True,
        "modified_ns": stat.st_mtime_ns,
        "output": (result.stdout + result.stderr).strip(),
        "path": path.as_posix(),
        "returncode": result.returncode,
        "size": stat.st_size,
        "tool": command[0],
    }


def _toolchain_identity(language: str) -> list[dict[str, object]]:
    commands: dict[str, tuple[list[str], ...]] = {
        "go": (["go", "version"],),
        "swift": (["swift", "--version"], ["xcodebuild", "-version"]),
    }
    return [_tool_identity(command) for command in commands.get(language, ())]


def _database_build_mode(language: str) -> str:
    if language in _CODEQL_BUILD_MODE_LANGS:
        return "none"
    if language in _CODEQL_AUTOBUILD_LANGS:
        return "autobuild"
    return "default"


def _database_fingerprint(
    project_root: Path,
    *,
    language: str,
    allow_minified: bool,
) -> str:
    files = [(entry.path, entry.sha256, entry.size) for entry in build_manifest(project_root)]
    payload = json.dumps(
        {
            "allow_minified": allow_minified and language == "javascript",
            "build_mode": _database_build_mode(language),
            "codeql_version": _codeql_version(),
            "files": files,
            "language": _CODEQL_LANGUAGE_FLAG[language],
            "toolchains": _toolchain_identity(language),
            "version": _DATABASE_CACHE_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _read_database_fingerprint(metadata_path: Path) -> str | None:
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(metadata, dict) or metadata.get("version") != _DATABASE_CACHE_VERSION:
        return None
    fingerprint = metadata.get("fingerprint")
    return fingerprint if isinstance(fingerprint, str) else None


def _write_database_fingerprint(metadata_path: Path, fingerprint: str) -> None:
    temporary = metadata_path.with_suffix(metadata_path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(
            {"fingerprint": fingerprint, "version": _DATABASE_CACHE_VERSION},
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    temporary.replace(metadata_path)


def _database_is_complete(db_path: Path) -> bool:
    return db_path.is_dir() and (db_path / "codeql-database.yml").is_file()


def ensure_query_pack(language: str) -> None:
    """Idempotently download the language's query pack with retry + timeout.

    ``codeql database analyze`` resolves query packs against the local cache
    at ``~/.codeql/packages``. ``codeql database create`` ships extractor
    packs but doesn't pre-fetch query packs, so the first analyze call on a
    fresh host fails until the pack is fetched. This helper primes that
    cache deterministically, with a bounded timeout and a small retry budget
    for flaky networks. Safe to call repeatedly — CodeQL skips pack
    downloads when the requested version is already on disk.

    Silently no-ops when ``codeql`` isn't on PATH (the caller already
    surfaces a clearer error via ``_ensure_codeql_on_path`` later in the
    flow). Logs a warning on each failed attempt and surfaces the final
    error as ``RuntimeError`` if every retry fails.
    """
    pack = _QUERY_PACKS.get(language)
    if pack is None:
        raise ValueError(f"unsupported codeql language: {language!r}")
    if shutil.which("codeql") is None:
        return
    last_err: Exception | None = None
    for attempt in range(1 + _PACK_DOWNLOAD_RETRIES):
        try:
            # S603/S607: argv-only, no shell; ``pack`` is selected from a
            # static dict, never user-controlled.
            subprocess.run(  # noqa: S603
                ["codeql", "pack", "download", pack],  # noqa: S607
                check=True,
                capture_output=True,
                timeout=_PACK_DOWNLOAD_TIMEOUT_SEC,
            )
            return
        except subprocess.TimeoutExpired as exc:
            last_err = exc
            log.warning(
                "codeql pack download %s timed out (attempt %d/%d)",
                pack,
                attempt + 1,
                1 + _PACK_DOWNLOAD_RETRIES,
            )
        except subprocess.CalledProcessError as exc:
            last_err = exc
            stderr = exc.stderr.decode("utf-8", errors="replace") if exc.stderr else ""
            log.warning(
                "codeql pack download %s failed (attempt %d/%d): %s",
                pack,
                attempt + 1,
                1 + _PACK_DOWNLOAD_RETRIES,
                stderr.strip().splitlines()[-1] if stderr.strip() else "no stderr",
            )
    raise RuntimeError(
        f"codeql pack download failed for {pack} after "
        f"{1 + _PACK_DOWNLOAD_RETRIES} attempts: {last_err}"
    )


def build_database(
    project_root: Path,
    *,
    cache_dir: Path,
    project_id: str,
    allow_minified: bool = False,
    language: str = "javascript",
) -> Path:
    """Build a CodeQL DB for ``project_root`` rooted at ``cache_dir``.

    ``language`` selects a supported CodeQL extractor. Returns the database path.
    """
    _ensure_codeql_on_path()
    if language not in _CODEQL_LANGUAGE_FLAG:
        raise ValueError(f"unsupported codeql language: {language!r}")
    project_id = normalize_artifact_id(project_id)
    db_path = cache_dir / "codeql" / f"{project_id}.db"
    metadata_path = cache_dir / "codeql" / f"{project_id}.db.aics.json"
    fingerprint = _database_fingerprint(
        project_root,
        language=language,
        allow_minified=allow_minified,
    )
    if _database_is_complete(db_path) and _read_database_fingerprint(metadata_path) == fingerprint:
        log.info("reusing CodeQL database for %s", project_id)
        return db_path
    if db_path.exists():
        shutil.rmtree(db_path)
    metadata_path.unlink(missing_ok=True)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    if allow_minified and language == "javascript":
        env["CODEQL_EXTRACTOR_JAVASCRIPT_ALLOW_MINIFIED_FILES"] = "true"
    cmd = [
        "codeql",
        "database",
        "create",
        str(db_path),
        f"--language={_CODEQL_LANGUAGE_FLAG[language]}",
        "--source-root",
        str(project_root),
        "--overwrite",
    ]
    if language in _CODEQL_BUILD_MODE_LANGS:
        # ``none`` produces less precise results than a real build (no
        # annotation-processor output, no private-registry deps), but it
        # avoids requiring Maven/Gradle on the scanner host.
        cmd.append("--build-mode=none")
    elif language in _CODEQL_AUTOBUILD_LANGS:
        cmd.append("--build-mode=autobuild")
    # S603/S607: argv list with literal "codeql" on PATH; all arguments are
    # constructed locally (no shell) and the inputs are validated paths.
    _run_codeql_command(cmd, env=env)  # noqa: S607
    if not _database_is_complete(db_path):
        raise RuntimeError(f"codeql database create did not complete: {db_path}")
    _write_database_fingerprint(metadata_path, fingerprint)
    return db_path


@dataclass(frozen=True, slots=True)
class CodeqlResult:
    """Output of a CodeQL analysis run."""

    sarif_path: Path
    db_path: Path
    project_id: str


def _resolved_queries_identity(suite_arg: str) -> str:
    try:
        result = subprocess.run(  # noqa: S603 - fixed CodeQL resolver command
            ["codeql", "resolve", "queries", "--format=json", "--", suite_arg],  # noqa: S607
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() if isinstance(exc.stderr, str) else ""
        raise RuntimeError(
            f"codeql query resolution failed with exit {exc.returncode}: {detail or 'no stderr'}"
        ) from exc
    try:
        queries = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("codeql query resolution returned invalid JSON") from exc
    if not isinstance(queries, list) or not all(isinstance(query, str) for query in queries):
        raise RuntimeError("codeql query resolution returned an invalid query list")
    payload = json.dumps(sorted(queries), separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _extension_pack_identity(extension_packs: list[Path] | None) -> list[dict[str, object]]:
    identities: list[dict[str, object]] = []
    for pack in sorted(extension_packs or [], key=lambda path: path.as_posix()):
        if pack.is_dir():
            files = [(entry.path, entry.sha256, entry.size) for entry in build_manifest(pack)]
            identities.append({"files": files, "path": pack.resolve().as_posix()})
        elif pack.is_file() and not pack.is_symlink():
            data = pack.read_bytes()
            identities.append(
                {
                    "path": pack.resolve().as_posix(),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data),
                }
            )
        else:
            identities.append({"missing": True, "path": pack.as_posix()})
    return identities


def _query_fingerprint(
    *,
    database_fingerprint: str,
    language: str,
    codeql_tags: list[str],
    suite_arg: str,
    extension_packs: list[Path] | None,
) -> str:
    payload = json.dumps(
        {
            "codeql_tags": sorted({_suite_tag(tag) for tag in codeql_tags}),
            "codeql_version": _codeql_version(),
            "database_fingerprint": database_fingerprint,
            "extension_packs": _extension_pack_identity(extension_packs),
            "language": language,
            "query_pack": _QUERY_PACKS[language],
            "resolved_queries": _resolved_queries_identity(suite_arg),
            "suite": _QUERY_SUITES[language],
            "version": _SARIF_CACHE_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _valid_sarif_details(sarif_path: Path) -> tuple[str, int] | None:
    if not sarif_path.is_file() or sarif_path.is_symlink():
        return None
    try:
        data = sarif_path.read_bytes()
        document = json.loads(data)
    except (OSError, json.JSONDecodeError):
        return None
    if (
        not isinstance(document, dict)
        or document.get("version") != "2.1.0"
        or not isinstance(document.get("runs"), list)
    ):
        return None
    return (hashlib.sha256(data).hexdigest(), len(data))


def _sarif_cache_matches(metadata_path: Path, sarif_path: Path, fingerprint: str) -> bool:
    details = _valid_sarif_details(sarif_path)
    if details is None or not metadata_path.is_file() or metadata_path.is_symlink():
        return False
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    sha256, size = details
    expected = {
        "fingerprint": fingerprint,
        "sarif_sha256": sha256,
        "size": size,
        "version": _SARIF_CACHE_VERSION,
    }
    return metadata == expected


def _write_sarif_metadata(metadata_path: Path, sarif_path: Path, fingerprint: str) -> None:
    details = _valid_sarif_details(sarif_path)
    if details is None:
        raise RuntimeError(f"codeql database analyze produced invalid SARIF: {sarif_path}")
    sha256, size = details
    temporary = metadata_path.with_suffix(metadata_path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(
            {
                "fingerprint": fingerprint,
                "sarif_sha256": sha256,
                "size": size,
                "version": _SARIF_CACHE_VERSION,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    temporary.replace(metadata_path)


def _suite_tag(tag: str) -> str:
    """Map a taxonomy CWE tag onto the tag CodeQL queries actually carry.

    ``bug_classes.yaml`` spells CWE tags ``security/cwe/cwe-079``, but the
    ``@tags`` block of every query in the official packs uses
    ``external/cwe/cwe-079``. A suite filtering on the taxonomy spelling
    matches nothing and ``codeql database analyze`` exits 70 with an empty
    SARIF. Non-CWE tags pass through untouched.
    """
    if tag.startswith("security/cwe/"):
        return f"external/cwe/{tag.removeprefix('security/cwe/')}"
    return tag


def _write_tag_filtered_suite(
    suite_path: Path,
    codeql_tags: list[str],
    *,
    language: str = "javascript",
) -> None:
    """Write a CodeQL query-suite YAML that runs the security-extended
    queries from the language-appropriate query pack filtered to those
    whose ``@tags`` intersect ``codeql_tags``.

    A suite is a sequence of single-key instructions. ``queries: .`` plus
    ``qlpack:`` selects all queries in the pack; the ``include`` instruction
    keeps only queries whose tags match. Equivalent to a hand-written
    ``.qls`` such as those in ``codeql/<lang>-queries/codeql-suites/``.
    """
    pack = _QUERY_PACKS.get(language)
    if pack is None:
        raise ValueError(f"unsupported codeql language: {language!r}")
    instructions: list[dict[str, object]] = [
        {"description": "ai-codescan tag-filtered security suite"},
        {"queries": ".", "from": pack},
        {"include": {"tags contain": [_suite_tag(t) for t in codeql_tags]}},
        {"exclude": {"deprecated": "//"}},
    ]
    suite_path.write_text(yaml.safe_dump(instructions, sort_keys=False))


def run_queries(  # noqa: PLR0913 - keyword-only knobs are clearer than packing into a config object
    db_path: Path,
    *,
    cache_dir: Path,
    project_id: str,
    codeql_tags: list[str],
    extension_packs: list[Path] | None = None,
    language: str = "javascript",
) -> CodeqlResult:
    """Run the security suite filtered by ``codeql_tags`` and emit SARIF.

    When ``codeql_tags`` is empty the full security suite runs; otherwise a
    transient ``.qls`` file is generated that filters by ``@tags``.
    ``language`` selects which query pack to draw from.
    """
    _ensure_codeql_on_path()
    if language not in _QUERY_SUITES:
        raise ValueError(f"unsupported codeql language: {language!r}")
    project_id = normalize_artifact_id(project_id)
    # Prime the language pack before analyze. ``codeql database analyze``
    # resolves the suite's ``from:`` reference against the local pack cache
    # — a missing pack surfaces as exit-code 2 with no helpful stderr, so
    # we fetch it deterministically here with a bounded timeout + retry.
    ensure_query_pack(language)
    sarif_dir = cache_dir / "codeql"
    sarif_dir.mkdir(parents=True, exist_ok=True)
    sarif_path = sarif_dir / f"{project_id}.sarif"

    normalized_tags = sorted(set(codeql_tags))
    if normalized_tags:
        suite_path = sarif_dir / f"{project_id}.filter.qls"
        _write_tag_filtered_suite(suite_path, normalized_tags, language=language)
        suite_arg: str = str(suite_path)
    else:
        suite_arg = _QUERY_SUITES[language]

    database_metadata = cache_dir / "codeql" / f"{project_id}.db.aics.json"
    database_fingerprint = _read_database_fingerprint(database_metadata)
    sarif_metadata = sarif_dir / f"{project_id}.sarif.aics.json"
    query_fingerprint = (
        _query_fingerprint(
            database_fingerprint=database_fingerprint,
            language=language,
            codeql_tags=normalized_tags,
            suite_arg=suite_arg,
            extension_packs=extension_packs,
        )
        if database_fingerprint is not None
        else None
    )
    if query_fingerprint is not None and _sarif_cache_matches(
        sarif_metadata,
        sarif_path,
        query_fingerprint,
    ):
        log.info("reusing CodeQL SARIF for %s", project_id)
        return CodeqlResult(sarif_path=sarif_path, db_path=db_path, project_id=project_id)
    sarif_metadata.unlink(missing_ok=True)

    cmd = [
        "codeql",
        "database",
        "analyze",
        str(db_path),
        "--format=sarifv2.1.0",
        "--output",
        str(sarif_path),
        "--sarif-add-query-help",
    ]
    if extension_packs:
        for pack in extension_packs:
            cmd += ["--model-packs", str(pack)]
    cmd.append(suite_arg)

    # S603/S607: argv list with literal "codeql" on PATH; arguments are
    # constructed locally (no shell), with validated paths and tag strings.
    _run_codeql_command(cmd)  # noqa: S607
    if query_fingerprint is not None:
        _write_sarif_metadata(sarif_metadata, sarif_path, query_fingerprint)
    elif _valid_sarif_details(sarif_path) is None:
        raise RuntimeError(f"codeql database analyze produced invalid SARIF: {sarif_path}")
    return CodeqlResult(sarif_path=sarif_path, db_path=db_path, project_id=project_id)
