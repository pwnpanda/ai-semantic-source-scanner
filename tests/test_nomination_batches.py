"""Behavior tests for source-file nomination batches."""

import json
from pathlib import Path

import pytest

from ai_codescan.nomination_batches import (
    NominationOutputError,
    build_candidate_batches,
    ingest_nomination_output,
    render_nominations,
    write_pending_batch,
)


def _candidate(candidate_id: str, *, file: str, stream: str = "B") -> dict[str, str]:
    return {"id": candidate_id, "stream": stream, "file": file}


def _block(candidate_id: str, *, stream: str = "B") -> str:
    return (
        f"<<<AI_CODESCAN_NOMINATION:CANDIDATE={candidate_id}:STREAM={stream}>>>\n"
        "- [ ] N-NNN | project | vector | src/app.py:7 | rec: med | y/n:\n"
        "    Summary: candidate summary\n"
        "<<<AI_CODESCAN_NOMINATION:END>>>"
    )


def test_batches_share_stream_and_file_with_a_ten_candidate_limit() -> None:
    candidates = [_candidate(f"B-{index}", file="src/routes.py") for index in range(11)]
    candidates.append(_candidate("A-1", file="src/routes.py", stream="A"))

    batches = build_candidate_batches(candidates)

    assert [len(batch["candidates"]) for batch in batches] == [10, 1, 1]
    assert [candidate["id"] for batch in batches for candidate in batch["candidates"]] == [
        *(f"B-{index}" for index in range(11)),
        "A-1",
    ]


def test_partial_output_keeps_valid_items_and_only_retries_missing(tmp_path: Path) -> None:
    batch_path = tmp_path / "batch.json"
    pending_path = tmp_path / "pending.json"
    output_path = tmp_path / "model.out"
    items_dir = tmp_path / "items"
    done_dir = tmp_path / "done"
    batch_path.write_text(
        json.dumps(
            {
                "batch_id": "batch-1",
                "stream": "B",
                "source_file": "src/routes.py",
                "candidates": [
                    _candidate("B-one", file="src/routes.py"),
                    _candidate("B-two", file="src/routes.py"),
                ],
            }
        ),
        encoding="utf-8",
    )
    write_pending_batch(batch_path, items_dir=items_dir, output_path=pending_path)
    malformed = _block("B-two").replace("rec: med", "rec: invalid")
    output_path.write_text(_block("B-one") + "\n" + malformed, encoding="utf-8")

    missing = ingest_nomination_output(
        output_path,
        pending_path=pending_path,
        items_dir=items_dir,
        done_dir=done_dir,
    )

    assert missing == 1
    assert (items_dir / "B-one.json").is_file()
    assert write_pending_batch(batch_path, items_dir=items_dir, output_path=pending_path) == 1
    pending = json.loads(pending_path.read_text(encoding="utf-8"))
    assert [candidate["id"] for candidate in pending["candidates"]] == ["B-two"]


def test_render_uses_queue_order_for_ids_and_stream_sections(tmp_path: Path) -> None:
    queue = tmp_path / "queue.jsonl"
    items = tmp_path / "items"
    done = tmp_path / "done"
    model_output = tmp_path / "model.out"
    pending = tmp_path / "pending.json"
    nominations = tmp_path / "nominations.md"
    candidates = [
        _candidate("B-one", file="src/b.py"),
        _candidate("A-one", file="src/a.py", stream="A"),
    ]
    queue.write_text("".join(json.dumps(item) + "\n" for item in candidates), encoding="utf-8")
    pending.write_text(json.dumps({"candidates": candidates}), encoding="utf-8")
    model_output.write_text(
        _block("A-one", stream="A") + "\n" + _block("B-one"),
        encoding="utf-8",
    )
    ingest_nomination_output(model_output, pending_path=pending, items_dir=items, done_dir=done)

    render_nominations(queue, items_dir=items, output_path=nominations)

    body = nominations.read_text(encoding="utf-8")
    assert "- [ ] N-001 | project | vector" in body
    assert "    Candidate: B-one" in body
    assert "- [ ] N-002 | project | vector" in body
    assert body.index("Candidate: A-one") < body.index("## Stream B")


def test_unexpected_candidate_is_rejected(tmp_path: Path) -> None:
    pending = tmp_path / "pending.json"
    model_output = tmp_path / "model.out"
    pending.write_text(
        json.dumps({"candidates": [_candidate("B-one", file="a.py")]}),
        encoding="utf-8",
    )
    model_output.write_text(_block("B-other"), encoding="utf-8")

    with pytest.raises(NominationOutputError, match="unexpected candidates"):
        ingest_nomination_output(
            model_output,
            pending_path=pending,
            items_dir=tmp_path / "items",
            done_dir=tmp_path / "done",
        )
