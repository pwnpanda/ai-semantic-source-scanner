"""Batch nomination candidates and render deterministic nomination artifacts."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

DEFAULT_BATCH_SIZE = 10

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_LOCATION_LINE_RE = re.compile(r":\d+(?::\d+)?$")
_BLOCK_RE = re.compile(
    r"<<<AI_CODESCAN_NOMINATION:CANDIDATE=(?P<candidate>[A-Za-z0-9_.-]+):"
    r"STREAM=(?P<stream>[ABC])>>>\s*"
    r"(?P<body>.*?)\s*"
    r"<<<AI_CODESCAN_NOMINATION:END>>>",
    re.DOTALL,
)
_HEADER_RE = re.compile(
    r"^- \[ \] \S+ \| [^|\n]+ \| [^|\n]+ \| [^|\n]+ \| "
    r"rec: (?:high|med|low) \| y/n: ?[yn]?\s*$"
)
_BLOCK_ID_RE = re.compile(r"^- \[[ xX]\]\s*\S+(?=\s*\|)", re.MULTILINE)

_NOMINATIONS_HEADER = """# Nominations

## Stream A — Pre-traced (CodeQL flows ready for triage)

{stream_a}
## Stream B — AI-discovered candidates (no static flow exists; semantic concern)

{stream_b}
## Stream C — Proposed CodeQL model extensions

{stream_c}"""


class NominationOutputError(ValueError):
    """Raised when model output cannot produce safe nomination items."""


def candidate_source_file(candidate: dict[str, Any]) -> str:
    """Return the source file used to group one candidate."""
    for field in ("file", "sink_file", "source_loc"):
        value = candidate.get(field)
        if not isinstance(value, str) or not value:
            continue
        return _LOCATION_LINE_RE.sub("", value) if field == "source_loc" else value
    return f"candidate:{candidate['id']}"


def build_candidate_batches(
    candidates: Iterable[dict[str, Any]],
    *,
    batch_size: int = DEFAULT_BATCH_SIZE,
) -> list[dict[str, Any]]:
    """Group candidates by stream and source file without changing candidate order."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for candidate in candidates:
        key = (str(candidate["stream"]), candidate_source_file(candidate))
        groups.setdefault(key, []).append(candidate)

    batches: list[dict[str, Any]] = []
    for (stream, source_file), grouped in groups.items():
        for offset in range(0, len(grouped), batch_size):
            batch_number = len(batches) + 1
            batches.append(
                {
                    "batch_id": f"batch-{batch_number:06d}",
                    "stream": stream,
                    "source_file": source_file,
                    "candidates": grouped[offset : offset + batch_size],
                }
            )
    return batches


def _write_json_atomic(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def write_candidate_batches(
    candidates: Iterable[dict[str, Any]],
    *,
    batches_dir: Path,
    batch_size: int = DEFAULT_BATCH_SIZE,
) -> list[Path]:
    """Write stable batch files and remove obsolete batch files."""
    batches_dir.mkdir(parents=True, exist_ok=True)
    for path in batches_dir.glob("batch-*.json"):
        path.unlink()
    paths: list[Path] = []
    for batch in build_candidate_batches(candidates, batch_size=batch_size):
        path = batches_dir / f"{batch['batch_id']}.json"
        _write_json_atomic(path, batch)
        paths.append(path)
    return paths


def _candidate_item_path(items_dir: Path, candidate_id: str) -> Path:
    if not _SAFE_ID_RE.fullmatch(candidate_id):
        raise ValueError(f"unsafe candidate id: {candidate_id!r}")
    return items_dir / f"{candidate_id}.json"


def _completed_item_exists(items_dir: Path, candidate_id: str) -> bool:
    path = _candidate_item_path(items_dir, candidate_id)
    try:
        item = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return (
        item.get("candidate_id") == candidate_id
        and item.get("stream") in {"A", "B", "C"}
        and isinstance(item.get("body"), str)
    )


def write_pending_batch(batch_path: Path, *, items_dir: Path, output_path: Path) -> int:
    """Write candidates from a batch that have no completed item artifact."""
    batch = json.loads(batch_path.read_text(encoding="utf-8"))
    pending = [
        candidate
        for candidate in batch["candidates"]
        if not _completed_item_exists(items_dir, str(candidate["id"]))
    ]
    _write_json_atomic(output_path, {**batch, "candidates": pending})
    return len(pending)


def parse_nomination_output(output: str) -> dict[str, dict[str, str]]:
    """Parse all candidate-keyed nomination blocks from one model response."""
    items: dict[str, dict[str, str]] = {}
    for match in _BLOCK_RE.finditer(output):
        candidate_id = match.group("candidate")
        if candidate_id in items:
            raise NominationOutputError(f"duplicate nomination for {candidate_id}")
        body = match.group("body").strip()
        first_line = body.splitlines()[0] if body else ""
        if not _HEADER_RE.fullmatch(first_line):
            continue
        items[candidate_id] = {"stream": match.group("stream"), "body": body}
    if not items:
        raise NominationOutputError("model output contained no nomination blocks")
    return items


def ingest_nomination_output(
    output_path: Path,
    *,
    pending_path: Path,
    items_dir: Path,
    done_dir: Path,
) -> int:
    """Store valid items from one response and return the missing item count."""
    pending = json.loads(pending_path.read_text(encoding="utf-8"))["candidates"]
    expected = {str(candidate["id"]) for candidate in pending}
    parsed = parse_nomination_output(output_path.read_text(encoding="utf-8", errors="replace"))
    unexpected = set(parsed).difference(expected)
    if unexpected:
        names = ", ".join(sorted(unexpected))
        raise NominationOutputError(f"model returned unexpected candidates: {names}")

    done_dir.mkdir(parents=True, exist_ok=True)
    for candidate_id, item in parsed.items():
        _write_json_atomic(
            _candidate_item_path(items_dir, candidate_id),
            {"candidate_id": candidate_id, **item},
        )
        (done_dir / candidate_id).touch()
    return len(expected.difference(parsed))


def _render_item(candidate_id: str, item: dict[str, str], nomination_id: str) -> str:
    body, replacements = _BLOCK_ID_RE.subn(f"- [ ] {nomination_id}", item["body"], count=1)
    if replacements != 1:
        raise NominationOutputError(f"nomination for {candidate_id} has no replaceable ID")
    lines = body.splitlines()
    lines.insert(1, f"    Candidate: {candidate_id}")
    return "\n".join(lines)


def render_nominations(queue_path: Path, *, items_dir: Path, output_path: Path) -> None:
    """Render all item artifacts in queue order with stable nomination IDs."""
    candidates = [
        json.loads(line) for line in queue_path.read_text(encoding="utf-8").splitlines() if line
    ]
    streams: dict[str, list[str]] = {"A": [], "B": [], "C": []}
    for index, candidate in enumerate(candidates, start=1):
        candidate_id = str(candidate["id"])
        item_path = _candidate_item_path(items_dir, candidate_id)
        if not item_path.is_file():
            raise NominationOutputError(f"missing nomination item for {candidate_id}")
        item = json.loads(item_path.read_text(encoding="utf-8"))
        streams[str(item["stream"])].append(_render_item(candidate_id, item, f"N-{index:03d}"))
    rendered = _NOMINATIONS_HEADER.format(
        stream_a="\n\n".join(streams["A"]) + ("\n\n" if streams["A"] else ""),
        stream_b="\n\n".join(streams["B"]) + ("\n\n" if streams["B"] else ""),
        stream_c="\n\n".join(streams["C"]) + ("\n\n" if streams["C"] else ""),
    )
    output_path.write_text(rendered.rstrip() + "\n", encoding="utf-8")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    pending = subparsers.add_parser("pending")
    pending.add_argument("--batch", type=Path, required=True)
    pending.add_argument("--items-dir", type=Path, required=True)
    pending.add_argument("--output", type=Path, required=True)
    ingest = subparsers.add_parser("ingest")
    ingest.add_argument("--model-output", type=Path, required=True)
    ingest.add_argument("--pending", type=Path, required=True)
    ingest.add_argument("--items-dir", type=Path, required=True)
    ingest.add_argument("--done-dir", type=Path, required=True)
    render = subparsers.add_parser("render")
    render.add_argument("--queue", type=Path, required=True)
    render.add_argument("--items-dir", type=Path, required=True)
    render.add_argument("--output", type=Path, required=True)
    return parser


def main() -> None:
    """Run the command surface used by the nomination shell loop."""
    args = _build_parser().parse_args()
    if args.command == "pending":
        print(write_pending_batch(args.batch, items_dir=args.items_dir, output_path=args.output))
        return
    if args.command == "ingest":
        print(
            ingest_nomination_output(
                args.model_output,
                pending_path=args.pending,
                items_dir=args.items_dir,
                done_dir=args.done_dir,
            )
        )
        return
    render_nominations(args.queue, items_dir=args.items_dir, output_path=args.output)


if __name__ == "__main__":
    main()
