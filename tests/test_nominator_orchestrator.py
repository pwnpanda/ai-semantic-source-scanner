"""Tests for ai_codescan.nominator orchestrator (queue construction)."""

import json
from pathlib import Path
from typing import Any

import duckdb
import pytest

from ai_codescan.index.duckdb_schema import apply_schema
from ai_codescan.llm import LLMConfig
from ai_codescan.nominator import (
    _exclude_test_candidates,
    _reset_nomination_attempt_if_needed,
    build_queue,
    run_nominator,
    write_llm_cmd_script,
)
from ai_codescan.runs.state import load_or_create
from ai_codescan.taxonomy.loader import resolve_classes


def _seed_flow(conn: duckdb.DuckDBPyConnection) -> None:
    conn.execute("INSERT INTO files VALUES ('/abs/x.ts', 'sha', 'ts', 'p', 100)")
    conn.execute(
        "INSERT INTO symbols VALUES ('S1', 'sym1', 'function', '/abs/x.ts', 1, 5, NULL, 'h')"
    )
    conn.execute(
        "INSERT INTO taint_sources VALUES ('T1', 'S1', 'http.body', 'name', '/abs/x.ts:2')"
    )
    conn.execute(
        "INSERT INTO taint_sinks VALUES ('K1', 'S1', 'sql.exec', 'pg', 'template-literal', '[]')"
    )
    conn.execute(
        "INSERT INTO flows VALUES "
        "('F1', 'T1', 'K1', 'CWE-89', 'codeql', '[]', '/sarif', 'definite')"
    )
    conn.execute("INSERT INTO entrypoints VALUES ('S1', 'http_route', 'app.post', '/abs/x.ts', 1)")


def _seed_cross_file_calls(
    conn: duckdb.DuckDBPyConnection,
    *,
    caller_file: Path,
    source_file: Path,
    callee_file: Path,
) -> None:
    conn.execute(
        "INSERT INTO symbols VALUES ('S0', 'route', 'function', ?, 1, 1, NULL, 'route')",
        [caller_file.as_posix()],
    )
    conn.execute(
        "INSERT INTO symbols VALUES ('S2', 'query', 'function', ?, 1, 1, NULL, 'query')",
        [callee_file.as_posix()],
    )
    conn.execute(
        "INSERT INTO xrefs (caller_id, callee_id, kind, file, line) "
        "VALUES ('S0', 'S1', 'call', ?, 1)",
        [caller_file.as_posix()],
    )
    conn.execute(
        "INSERT INTO xrefs (caller_id, callee_id, kind, file, line) "
        "VALUES ('S1', 'S2', 'call', ?, 2)",
        [source_file.as_posix()],
    )
    conn.execute(
        """
        INSERT INTO xrefs (
            caller_id, callee_id, kind, file, line,
            callee_text, callee_resolution
        ) VALUES ('S1', NULL, 'call', ?, 3, 'client[method](value)', 'unresolved')
        """,
        [source_file.as_posix()],
    )


def _read_batch_candidates(run_dir: Path) -> list[dict[str, object]]:
    batches = sorted((run_dir / "nomination_batches").glob("batch-*.json"))
    return [
        candidate
        for path in batches
        for candidate in json.loads(path.read_text(encoding="utf-8"))["candidates"]
    ]


def _assert_staged_review_context(run_dir: Path, candidate: dict[str, Any]) -> None:
    context = candidate["review_context"]
    assert context["routes"][0]["signature"] == "app.post"
    assert context["data_flow"][0]["file"] == "x.ts"
    assert context["callers"][0]["caller"] == "route"
    assert context["callees"][0]["callee"] == "query"
    assert context["unresolved_calls"] == [
        {
            "callee": "client[method](value)",
            "file": "x.ts",
            "line": 3,
            "resolution": "unresolved",
        }
    ]
    staged_flow = next(item for item in _read_batch_candidates(run_dir) if item["id"] == "A-F1")
    assert staged_flow["review_context"] == context


def test_build_queue_includes_stream_a_for_each_flow(tmp_path: Path) -> None:
    db = tmp_path / "x.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    _seed_flow(conn)
    queue = build_queue(conn, target_bug_classes=["sqli"])
    streams = {q["stream"] for q in queue}
    assert "A" in streams
    flow_records = [q for q in queue if q["stream"] == "A"]
    assert flow_records[0]["fid"] == "F1"


def test_build_queue_includes_http_entrypoint_review(tmp_path: Path) -> None:
    db = tmp_path / "entrypoint.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    conn.execute(
        "INSERT INTO entrypoints VALUES "
        "('S1', 'http_route', 'HttpGet(\"{customerId}\")', "
        "'/repo/CustomersController.cs', 17)"
    )

    queue = build_queue(conn, target_bug_classes=[])

    candidate = next(item for item in queue if item["concern"] == "entrypoint-security-review")
    assert candidate["file"] == "/repo/CustomersController.cs"
    assert candidate["line"] == 17
    assert candidate["symbol_id"] == "S1"


def test_test_candidates_are_recorded_but_excluded_from_model_queue(tmp_path: Path) -> None:
    queue = [
        {
            "id": "A-test",
            "stream": "A",
            "source_loc": "/repo/src/__tests__/auth.test.ts:9",
        },
        {
            "id": "A-production",
            "stream": "A",
            "source_loc": "/repo/src/auth.ts:9",
        },
    ]

    review_queue = _exclude_test_candidates(queue, run_dir=tmp_path)

    assert [candidate["id"] for candidate in review_queue] == ["A-production"]
    skipped = [
        json.loads(line)
        for line in (tmp_path / "skipped_candidates.jsonl").read_text().splitlines()
    ]
    assert skipped[0]["id"] == "A-test"
    assert skipped[0]["skip_reason"] == "test-source"


def test_build_queue_filters_by_bug_class(tmp_path: Path) -> None:
    db = tmp_path / "y.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    _seed_flow(conn)
    queue = build_queue(conn, target_bug_classes=["xss"])
    flow_records = [q for q in queue if q["stream"] == "A"]
    assert flow_records == []  # CWE-89 is not in xss class


def test_build_queue_serialises_as_jsonl(tmp_path: Path) -> None:
    db = tmp_path / "z.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    _seed_flow(conn)
    queue = build_queue(conn, target_bug_classes=["sqli"])
    out = tmp_path / "queue.jsonl"
    out.write_text("\n".join(json.dumps(q) for q in queue))
    parsed = [json.loads(line) for line in out.read_text().splitlines() if line.strip()]
    assert parsed == queue


def test_codex_wrapper_streams_prompt_through_stdin(tmp_path: Path) -> None:
    script = write_llm_cmd_script(
        tmp_path / "codex-wrapper.sh",
        LLMConfig(provider="codex", model="gpt-daybreak-blue-latest"),
    )

    content = script.read_text(encoding="utf-8")
    assert 'PROMPT="$(cat -)"' not in content
    assert "--model gpt-daybreak-blue-latest -" in content


def test_partial_implicit_model_attempt_is_reused(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    state = load_or_create(
        repo_dir,
        engine="hybrid",
        temperature=0.0,
        target_bug_classes=[],
    )
    context = "same-context"
    (state.run_dir / "queue.jsonl").write_text(
        '{"id": "A-one"}\n{"id": "A-two"}\n',
        encoding="utf-8",
    )
    (state.run_dir / ".nominate-context").write_text(context, encoding="utf-8")
    done_dir = state.run_dir / ".done"
    done_dir.mkdir()
    (done_dir / "A-one").touch()
    nominations = state.run_dir / "nominations.md"
    nominations.write_text("# Nominations\n\npartial output\n", encoding="utf-8")

    _reset_nomination_attempt_if_needed(
        state,
        nominations_path=nominations,
        context_fingerprint=context,
        reusable=False,
    )

    assert (done_dir / "A-one").is_file()
    assert "partial output" in nominations.read_text(encoding="utf-8")


def test_build_queue_hashes_unsafe_scip_symbol_ids(tmp_path: Path) -> None:
    db = tmp_path / "scip.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    symbol_id = "scip:scip-java maven . . pkg/AuthGuard#requireAdmin()."
    conn.execute(
        "INSERT INTO symbols VALUES (?, 'sym', 'function', '/abs/Auth.kt', 1, 1, "
        "NULL, 'requireAdmin')",
        [symbol_id],
    )

    queue = build_queue(conn, target_bug_classes=[])

    candidate = next(item for item in queue if item["concern"] == "authz-callsite")
    assert candidate["id"].startswith("B-auth-h-")
    assert "/" not in candidate["id"]
    assert candidate["symbol_id"] == symbol_id


def test_build_queue_hashes_unsafe_flow_and_sink_ids(tmp_path: Path) -> None:
    db = tmp_path / "unsafe-flow-ids.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    tid = "../../../source"
    flow_sid = "../../../flow-sink"
    flow_id = "../../../outside"
    sink_only_id = "../../../sink-only"
    conn.execute(
        "INSERT INTO taint_sources VALUES (?, NULL, 'http.body', 'id', '/abs/x.ts:1')",
        [tid],
    )
    conn.execute(
        "INSERT INTO taint_sinks VALUES (?, NULL, 'sql.exec', 'query', 'unknown', '[]')",
        [flow_sid],
    )
    conn.execute(
        "INSERT INTO taint_sinks VALUES (?, NULL, 'sql.exec', 'query', 'unknown', '[]')",
        [sink_only_id],
    )
    conn.execute(
        "INSERT INTO flows VALUES (?, ?, ?, 'CWE-89', 'llm-heavy', '[]', '', 'inferred')",
        [flow_id, tid, flow_sid],
    )

    queue = build_queue(conn, target_bug_classes=[])

    flow = next(item for item in queue if item.get("fid") == flow_id)
    sink = next(item for item in queue if item.get("sink_id") == sink_only_id)
    assert flow["id"].startswith("A-h-")
    assert sink["id"].startswith("B-sink-h-")
    assert all("/" not in item["id"] and ".." not in item["id"] for item in (flow, sink))


def test_run_nominator_stages_scores_and_bundles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "repo.md").write_text("# Repo\n", encoding="utf-8")
    (repo_dir / "entrypoints.md").write_text("# Entrypoints\n", encoding="utf-8")
    source = repo_dir / "source"
    source.mkdir()
    source_file = source / "x.ts"
    source_file.write_text("const id = req.body.id\nawait db.query(id)\n", encoding="utf-8")
    caller_file = source / "router.ts"
    caller_file.write_text("handler(request)\n", encoding="utf-8")
    callee_file = source / "database.ts"
    callee_file.write_text("export function query() {}\n", encoding="utf-8")

    db = repo_dir / "index.duckdb"
    conn = duckdb.connect(str(db))
    apply_schema(conn)
    conn.execute("INSERT INTO files VALUES (?, 'sha', 'ts', 'p', 100)", [source_file.as_posix()])
    conn.execute(
        "INSERT INTO symbols VALUES ('S1', 'sym1', 'function', ?, 1, 2, NULL, 'handler')",
        [source_file.as_posix()],
    )
    _seed_cross_file_calls(
        conn,
        caller_file=caller_file,
        source_file=source_file,
        callee_file=callee_file,
    )
    conn.execute(
        "INSERT INTO taint_sources VALUES ('T1', 'S1', 'http.body', 'id', ?)",
        [f"{source_file}:1"],
    )
    conn.execute(
        "INSERT INTO taint_sinks VALUES ('K1', 'S1', 'sql.exec', 'query', 'unknown', '[]')"
    )
    conn.execute(
        "INSERT INTO flows VALUES ('F1', 'T1', 'K1', 'CWE-89', 'codeql', ?, '/sarif', 'definite')",
        [json.dumps([[source_file.as_posix(), 1], [source_file.as_posix(), 2]])],
    )
    conn.execute(
        "INSERT INTO entrypoints VALUES ('S1', 'http_route', 'app.post', ?, 1)",
        [source_file.as_posix()],
    )
    conn.close()

    state = load_or_create(repo_dir, engine="codeql", temperature=0.0, target_bug_classes=["sqli"])
    monkeypatch.setenv("PATH", "/nonexistent")

    nominations = run_nominator(
        state,
        repo_dir=repo_dir,
        bug_classes=resolve_classes(["sqli"]),
        db_path=db,
    )

    assert nominations.is_file()
    queued = [
        json.loads(line)
        for line in (state.run_dir / "queue.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert queued[0]["score_label"] in {"medium", "high"}
    assert Path(queued[0]["bundle_json"]).is_file()
    _assert_staged_review_context(state.run_dir, queued[0])
    conn = duckdb.connect(str(db), read_only=True)
    try:
        row = conn.execute(
            "SELECT label FROM candidate_scores WHERE candidate_id = 'A-F1'"
        ).fetchone()
    finally:
        conn.close()
    assert row is not None

    done_dir = state.run_dir / ".done"
    done_dir.mkdir()
    for candidate in queued:
        (done_dir / candidate["id"]).write_text("old-default-model", encoding="utf-8")
    nominations.write_text("# Nominations\n\nold default-model output\n", encoding="utf-8")

    run_nominator(
        state,
        repo_dir=repo_dir,
        bug_classes=resolve_classes(["sqli"]),
        db_path=db,
    )

    assert "old default-model output" not in nominations.read_text(encoding="utf-8")
    assert not (done_dir / "A-F1").exists()
