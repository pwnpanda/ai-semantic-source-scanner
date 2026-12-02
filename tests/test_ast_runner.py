"""Tests for ai_codescan.ast.runner."""

import logging
from pathlib import Path

import duckdb
import pytest

from ai_codescan.ast import runner as runner_mod
from ai_codescan.ast.runner import AstJob, run_jobs
from ai_codescan.index.duckdb_ingest import ingest, resolve_repository_xrefs
from ai_codescan.index.duckdb_schema import apply_schema


@pytest.mark.integration
def test_run_jobs_yields_records_for_typescript(tmp_path: Path) -> None:
    src = tmp_path / "x.ts"
    src.write_text("export function greet(n: string) { console.log(n); }\ngreet('hi');\n")
    jobs = [AstJob(kind="ts", project_root=tmp_path, files=[src])]
    records = list(run_jobs(jobs))
    kinds = [r["type"] for r in records]
    assert "file" in kinds
    assert any(r["type"] == "symbol" and r["name"] == "greet" for r in records)
    assert any(r["type"] == "xref" and r["kind"] == "call" for r in records)


@pytest.mark.integration
def test_typescript_ast_calls_create_call_graph_edges(tmp_path: Path) -> None:
    source = tmp_path / "x.ts"
    source.write_text(
        "export function greet() { return 'hi'; }\nexport function handler() { return greet(); }\n",
        encoding="utf-8",
    )
    records = list(run_jobs([AstJob(kind="ts", project_root=tmp_path, files=[source])]))
    conn = duckdb.connect(str(tmp_path / "index.duckdb"))
    apply_schema(conn)

    ingest(
        conn,
        files=[record for record in records if record["type"] == "file"],
        symbols=[record for record in records if record["type"] == "symbol"],
        xrefs=[record for record in records if record["type"] == "xref"],
        scip_lookup={},
        project_id="app",
        snapshot_root=tmp_path,
    )
    resolve_repository_xrefs(conn)

    edge = conn.execute(
        """
        SELECT caller.display_name, callee.display_name
        FROM xrefs
        JOIN symbols AS caller ON caller.id = xrefs.caller_id
        JOIN symbols AS callee ON callee.id = xrefs.callee_id
        WHERE caller.display_name = 'handler' AND callee.display_name = 'greet'
        """
    ).fetchone()
    assert edge == ("handler", "greet")


@pytest.mark.integration
def test_run_jobs_handles_html(tmp_path: Path) -> None:
    page = tmp_path / "p.html"
    page.write_text(
        "<!doctype html><body><button onclick='x()'>b</button>"
        "<script>console.log(1)</script></body>"
    )
    jobs = [AstJob(kind="html", project_root=tmp_path, files=[page])]
    records = list(run_jobs(jobs))
    assert any(r["type"] == "html_handler" for r in records)
    assert any(r["type"] == "html_script" for r in records)


def test_perl_jobs_skipped_when_ppi_missing(tmp_path, monkeypatch, caplog) -> None:
    """A repo carrying .pl files must still prep on a host without PPI.

    The Perl worker is an optional dependency; when it is unavailable the
    Perl jobs are dropped with a warning instead of failing the whole scan.
    """
    monkeypatch.setattr(runner_mod, "perl_worker_available", lambda: False)

    script = tmp_path / "helper.pl"
    script.write_text("sub main { print 'hi'; }\n", encoding="utf-8")
    job = runner_mod.AstJob(kind="perl", project_root=tmp_path, files=[script])

    with caplog.at_level(logging.WARNING):
        records = list(runner_mod.run_jobs([job]))

    assert records == []
    assert any("perl AST worker unavailable" in m for m in caplog.messages)


def test_perl_and_node_jobs_are_routed_to_their_own_workers(tmp_path, monkeypatch) -> None:
    """run_jobs partitions by language and merges both streams."""
    seen: list[list[str]] = []

    def fake_worker(argv, job_list):
        seen.append([argv[0], *[j.kind for j in job_list]])
        for job in job_list:
            yield {"type": "file", "file": str(job.files[0]), "lang": job.kind}

    monkeypatch.setattr(runner_mod, "_run_worker", fake_worker)
    monkeypatch.setattr(runner_mod, "perl_worker_available", lambda: True)

    pl = tmp_path / "a.pl"
    js = tmp_path / "b.js"
    pl.write_text("1;\n", encoding="utf-8")
    js.write_text("1;\n", encoding="utf-8")

    records = list(
        runner_mod.run_jobs(
            [
                runner_mod.AstJob(kind="ts", project_root=tmp_path, files=[js]),
                runner_mod.AstJob(kind="perl", project_root=tmp_path, files=[pl]),
            ]
        )
    )

    assert seen == [["node", "ts"], ["perl", "perl"]]
    assert {r["lang"] for r in records} == {"ts", "perl"}
