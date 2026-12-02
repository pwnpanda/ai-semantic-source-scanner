"""Tests for ai_codescan.index.duckdb_schema and ingestion."""

from pathlib import Path

import duckdb
import pytest

from ai_codescan.index.duckdb_ingest import ingest, resolve_repository_xrefs
from ai_codescan.index.duckdb_schema import apply_schema
from ai_codescan.source_paths import SourcePathError


def test_apply_schema_creates_phase1_tables(tmp_path: Path) -> None:
    db = tmp_path / "x.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    tables = {row[0] for row in conn.execute("SHOW TABLES").fetchall()}
    assert {
        "files",
        "symbols",
        "xrefs",
        "taint_sources",
        "taint_sinks",
        "flows",
        "candidate_scores",
        "review_verdicts",
        "notes",
        "entrypoints",
    } <= tables
    score_columns = {
        row[1] for row in conn.execute("PRAGMA table_info('candidate_scores')").fetchall()
    }
    assert "processing_bucket" in score_columns


def test_apply_schema_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "y.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    apply_schema(conn)  # second call must not raise
    row = conn.execute("SELECT COUNT(*) FROM files").fetchone()
    assert row is not None
    assert row[0] == 0


def test_apply_schema_migrates_legacy_xrefs(tmp_path: Path) -> None:
    conn = duckdb.connect(str(tmp_path / "legacy.duckdb"))
    conn.execute(
        """
        CREATE TABLE xrefs (
            caller_id VARCHAR,
            callee_id VARCHAR,
            kind VARCHAR NOT NULL,
            file VARCHAR,
            line INTEGER
        )
        """
    )
    conn.execute("INSERT INTO xrefs VALUES ('caller', NULL, 'call', '/x.ts', 2)")

    apply_schema(conn)
    apply_schema(conn)

    columns = {row[1] for row in conn.execute("PRAGMA table_info('xrefs')").fetchall()}
    assert {"callee_text", "caller_resolution", "callee_resolution"} <= columns
    assert conn.execute(
        "SELECT callee_text, caller_resolution, callee_resolution FROM xrefs"
    ).fetchone() == (None, "unresolved", "unresolved")


def test_views_for_source_sink_navigation(tmp_path: Path) -> None:
    db = tmp_path / "z.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    views = {
        row[0]
        for row in conn.execute(
            "SELECT view_name FROM duckdb_views() WHERE schema_name='main'"
        ).fetchall()
    }
    assert {"v_sources_to_sinks", "v_sinks_from_sources"} <= views


def test_ingest_files_and_symbols(tmp_path: Path) -> None:
    db = tmp_path / "ing.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    source_root = tmp_path / "source"
    source_root.mkdir()
    source = source_root / "x.ts"
    source.write_text("\n" * 10, encoding="utf-8")

    file_records = [{"file": source.as_posix(), "lang": "ts", "lineCount": 10}]
    symbol_records = [
        {
            "type": "symbol",
            "file": source.as_posix(),
            "kind": "function",
            "name": "greet",
            "range": [1, 3],
            "syntheticId": "synthetic:abc123",
        }
    ]
    xref_records = [
        {
            "type": "xref",
            "kind": "call",
            "file": source.as_posix(),
            "line": 5,
            "callerSyntheticId": None,
            "calleeText": "greet",
        }
    ]
    ingest(
        conn,
        files=file_records,
        symbols=symbol_records,
        xrefs=xref_records,
        scip_lookup={},
        project_id="p",
        snapshot_root=source_root,
    )
    resolve_repository_xrefs(conn)
    rows = conn.execute("SELECT id, kind, display_name FROM symbols").fetchall()
    assert ("synthetic:abc123", "function", "greet") in rows
    xref_rows = conn.execute("SELECT caller_id, callee_id, kind, file, line FROM xrefs").fetchall()
    assert (None, "synthetic:abc123", "call", source.as_posix(), 5) in xref_rows


def test_ingest_resolves_unique_tree_sitter_calls_across_files(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    route = source_root / "route.ts"
    handler = source_root / "handler.ts"
    database = source_root / "database.ts"
    for path in (route, handler, database):
        path.write_text("line one\nline two\nline three\n", encoding="utf-8")
    symbols = [
        {
            "file": route.as_posix(),
            "kind": "function",
            "name": "route",
            "range": [1, 3],
            "syntheticId": "synthetic:route",
        },
        {
            "file": handler.as_posix(),
            "kind": "function",
            "name": "handler",
            "range": [1, 3],
            "syntheticId": "synthetic:handler",
        },
        {
            "file": database.as_posix(),
            "kind": "function",
            "name": "query",
            "range": [1, 3],
            "syntheticId": "synthetic:query",
        },
    ]
    xrefs = [
        {
            "file": route.as_posix(),
            "kind": "call",
            "line": 2,
            "calleeText": "handler(request)",
        },
        {
            "file": handler.as_posix(),
            "kind": "call",
            "line": 2,
            "calleeText": "database.query(input)",
        },
    ]
    conn = duckdb.connect(str(tmp_path / "calls.duckdb"))
    apply_schema(conn)

    ingest(
        conn,
        files=[{"file": path.as_posix(), "lang": "ts"} for path in (route, handler, database)],
        symbols=symbols,
        xrefs=xrefs,
        scip_lookup={},
        project_id="app",
        snapshot_root=source_root,
    )
    resolve_repository_xrefs(conn)

    edges = conn.execute("SELECT caller_id, callee_id FROM xrefs ORDER BY caller_id").fetchall()
    assert edges == [
        ("synthetic:handler", "synthetic:query"),
        ("synthetic:route", "synthetic:handler"),
    ]


def test_ingest_leaves_ambiguous_tree_sitter_callee_unresolved(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    caller = source_root / "caller.ts"
    first = source_root / "first.ts"
    second = source_root / "second.ts"
    for path in (caller, first, second):
        path.write_text("line one\nline two\n", encoding="utf-8")
    symbols = [
        {
            "file": caller.as_posix(),
            "kind": "function",
            "name": "caller",
            "range": [1, 2],
            "syntheticId": "synthetic:caller",
        },
        *[
            {
                "file": path.as_posix(),
                "kind": "function",
                "name": "query",
                "range": [1, 2],
                "syntheticId": f"synthetic:query-{index}",
            }
            for index, path in enumerate((first, second), start=1)
        ],
    ]
    conn = duckdb.connect(str(tmp_path / "ambiguous.duckdb"))
    apply_schema(conn)

    ingest(
        conn,
        files=[{"file": path.as_posix(), "lang": "ts"} for path in (caller, first, second)],
        symbols=symbols,
        xrefs=[
            {
                "file": caller.as_posix(),
                "kind": "call",
                "line": 2,
                "calleeText": "query(value)",
            }
        ],
        scip_lookup={},
        project_id="app",
        snapshot_root=source_root,
    )
    resolve_repository_xrefs(conn)

    assert conn.execute(
        "SELECT caller_id, callee_id, callee_text, callee_resolution FROM xrefs"
    ).fetchone() == ("synthetic:caller", None, "query(value)", "ambiguous")


def test_resolver_links_calls_between_projects(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    caller_root = source_root / "packages" / "api"
    target_root = source_root / "packages" / "shared"
    caller_root.mkdir(parents=True)
    target_root.mkdir(parents=True)
    caller = caller_root / "handler.ts"
    target = target_root / "target.ts"
    caller.write_text("function handler() { return target(); }\n", encoding="utf-8")
    target.write_text("function target() { return true; }\n", encoding="utf-8")
    conn = duckdb.connect(str(tmp_path / "monorepo.duckdb"))
    apply_schema(conn)

    ingest(
        conn,
        files=[{"file": caller.as_posix(), "lang": "ts"}],
        symbols=[
            {
                "file": caller.as_posix(),
                "kind": "function",
                "name": "handler",
                "range": [1, 1],
                "syntheticId": "synthetic:handler",
            }
        ],
        xrefs=[
            {
                "file": caller.as_posix(),
                "kind": "call",
                "line": 1,
                "calleeText": "target()",
            }
        ],
        scip_lookup={},
        project_id="api",
        snapshot_root=source_root,
    )
    ingest(
        conn,
        files=[{"file": target.as_posix(), "lang": "ts"}],
        symbols=[
            {
                "file": target.as_posix(),
                "kind": "function",
                "name": "target",
                "range": [1, 1],
                "syntheticId": "synthetic:target",
            }
        ],
        xrefs=[],
        scip_lookup={},
        project_id="shared",
        snapshot_root=source_root,
    )

    stats = resolve_repository_xrefs(conn)

    assert stats == {"unique-name": 1}
    assert conn.execute(
        """
        SELECT caller_id, callee_id, callee_text,
               caller_resolution, callee_resolution
        FROM xrefs
        """
    ).fetchone() == (
        "synthetic:handler",
        "synthetic:target",
        "target()",
        "containing-symbol",
        "unique-name",
    )


def test_resolver_uses_file_qualifier_for_duplicate_names(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    caller = source_root / "handler.ts"
    database = source_root / "database.ts"
    cache = source_root / "cache.ts"
    for path in (caller, database, cache):
        path.write_text("line one\nline two\n", encoding="utf-8")
    conn = duckdb.connect(str(tmp_path / "qualified.duckdb"))
    apply_schema(conn)
    symbols = [
        {
            "file": caller.as_posix(),
            "kind": "function",
            "name": "handler",
            "range": [1, 2],
            "syntheticId": "synthetic:handler",
        },
        *[
            {
                "file": path.as_posix(),
                "kind": "function",
                "name": "query",
                "range": [1, 2],
                "syntheticId": f"synthetic:{path.stem}-query",
            }
            for path in (database, cache)
        ],
    ]
    ingest(
        conn,
        files=[{"file": path.as_posix(), "lang": "ts"} for path in (caller, database, cache)],
        symbols=symbols,
        xrefs=[
            {
                "file": caller.as_posix(),
                "kind": "call",
                "line": 2,
                "calleeText": "database.query(value)",
            }
        ],
        scip_lookup={},
        project_id="app",
        snapshot_root=source_root,
    )

    resolve_repository_xrefs(conn)

    assert conn.execute("SELECT callee_id, callee_resolution FROM xrefs").fetchone() == (
        "synthetic:database-query",
        "qualified-name",
    )


def test_ingest_prefers_scip_symbol_over_synthetic(tmp_path: Path) -> None:
    db = tmp_path / "ing2.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    source_root = tmp_path / "source"
    source_root.mkdir()
    source = source_root / "x.ts"
    source.write_text("\n" * 10, encoding="utf-8")

    file_records = [{"file": source.as_posix(), "lang": "ts", "lineCount": 10}]
    symbol_records = [
        {
            "type": "symbol",
            "file": source.as_posix(),
            "kind": "function",
            "name": "greet",
            "range": [1, 3],
            "syntheticId": "synthetic:abc123",
        }
    ]
    scip_lookup = {(source.as_posix(), 1, 3): "scip:npm/@p/0.0.1/x.ts/greet#"}
    ingest(
        conn,
        files=file_records,
        symbols=symbol_records,
        xrefs=[],
        scip_lookup=scip_lookup,
        project_id="p",
        snapshot_root=source_root,
    )
    rows = conn.execute("SELECT id, sym FROM symbols").fetchall()
    assert ("scip:npm/@p/0.0.1/x.ts/greet#", "scip:npm/@p/0.0.1/x.ts/greet#") in rows


def test_ingest_resolved_calls_use_scip_symbol_ids(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    source = source_root / "x.ts"
    source.write_text("caller\ntarget()\nrest\ntarget\nrest\n", encoding="utf-8")
    symbols = [
        {
            "file": source.as_posix(),
            "kind": "function",
            "name": "caller",
            "range": [1, 3],
            "syntheticId": "synthetic:caller",
        },
        {
            "file": source.as_posix(),
            "kind": "function",
            "name": "target",
            "range": [4, 5],
            "syntheticId": "synthetic:target",
        },
    ]
    scip_lookup = {
        (source.as_posix(), 1, 3): "scip:caller",
        (source.as_posix(), 4, 5): "scip:target",
    }
    conn = duckdb.connect(str(tmp_path / "scip-calls.duckdb"))
    apply_schema(conn)

    ingest(
        conn,
        files=[{"file": source.as_posix(), "lang": "ts"}],
        symbols=symbols,
        xrefs=[
            {
                "file": source.as_posix(),
                "kind": "call",
                "line": 2,
                "calleeText": "target()",
            }
        ],
        scip_lookup=scip_lookup,
        project_id="app",
        snapshot_root=source_root,
    )
    resolve_repository_xrefs(conn)

    assert conn.execute("SELECT caller_id, callee_id FROM xrefs").fetchone() == (
        "scip:caller",
        "scip:target",
    )


def test_ingest_validates_all_ast_paths_before_inserting(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    valid = source_root / "valid.ts"
    valid.write_text("export const valid = true;\n", encoding="utf-8")
    outside = tmp_path / "outside.ts"
    outside.write_text("outside AST sentinel\n", encoding="utf-8")
    conn = duckdb.connect(str(tmp_path / "index.duckdb"))
    apply_schema(conn)

    with pytest.raises(SourcePathError, match="escapes snapshot"):
        ingest(
            conn,
            files=[{"file": valid.as_posix(), "lang": "ts", "lineCount": 1}],
            symbols=[
                {
                    "type": "symbol",
                    "file": outside.as_posix(),
                    "kind": "function",
                    "name": "poisoned",
                    "range": [1, 1],
                    "syntheticId": "synthetic:poisoned",
                }
            ],
            xrefs=[],
            scip_lookup={},
            project_id="p",
            snapshot_root=source_root,
        )

    assert conn.execute("SELECT COUNT(*) FROM files").fetchone() == (0,)
