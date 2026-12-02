"""Ingest AST records (and optional SCIP lookup) into DuckDB."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb

from ai_codescan.source_paths import resolve_contained_file

ScipLookup = dict[tuple[str, int, int], str]
"""Map of (file, range_start, range_end) → SCIP symbol id."""

_CALLABLE_KINDS = frozenset({"constructor", "def", "func", "function", "method", "procedure"})
_DIRECT_CALLEE_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:(?:\.|::|->|\?\.)[A-Za-z_$][\w$]*)*$")


@dataclass(frozen=True, slots=True)
class _ResolvedSymbol:
    symbol_id: str
    synthetic_id: str | None
    kind: str
    file: str
    start: int
    end: int
    name: str


@dataclass(frozen=True, slots=True)
class _SymbolIndex:
    by_file: dict[str, list[_ResolvedSymbol]]
    by_name: dict[str, list[_ResolvedSymbol]]
    synthetic_ids: dict[str, str]
    known_ids: set[str]


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    if not path.is_file():
        return ""
    with path.open("rb") as f:
        while chunk := f.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def _resolve_symbol_id(record: dict[str, Any], scip_lookup: ScipLookup) -> str | None:
    file = record["file"]
    rng = record.get("range")
    if rng:
        scip = scip_lookup.get((file, rng[0], rng[1]))
        if scip:
            return scip
    return record.get("syntheticId")


def _file_rows(
    files: Iterable[dict[str, Any]], snapshot_root: Path, project_id: str
) -> list[tuple[Any, ...]]:
    rows = []
    for record in files:
        path = resolve_contained_file(snapshot_root, str(record["file"]))
        rows.append(
            (
                path.as_posix(),
                _file_sha256(path),
                record.get("lang", "unknown"),
                project_id,
                path.stat().st_size,
            )
        )
    return rows


def _resolved_symbols(
    symbols: Iterable[dict[str, Any]],
    snapshot_root: Path,
    scip_lookup: ScipLookup,
) -> list[_ResolvedSymbol]:
    resolved: list[_ResolvedSymbol] = []
    for record in symbols:
        symbol_id = _resolve_symbol_id(record, scip_lookup)
        if not symbol_id:
            continue
        file = resolve_contained_file(snapshot_root, str(record["file"])).as_posix()
        resolved.append(
            _ResolvedSymbol(
                symbol_id=symbol_id,
                synthetic_id=record.get("syntheticId"),
                kind=str(record["kind"]),
                file=file,
                start=int(record["range"][0]),
                end=int(record["range"][1]),
                name=str(record.get("name") or ""),
            )
        )
    return resolved


def _symbol_rows(symbols: Iterable[_ResolvedSymbol]) -> list[tuple[Any, ...]]:
    return [
        (
            symbol.symbol_id,
            symbol.symbol_id,
            symbol.kind,
            symbol.file,
            symbol.start,
            symbol.end,
            None,
            symbol.name,
        )
        for symbol in symbols
    ]


def _build_symbol_index(symbols: list[_ResolvedSymbol]) -> _SymbolIndex:
    by_file: dict[str, list[_ResolvedSymbol]] = {}
    by_name: dict[str, list[_ResolvedSymbol]] = {}
    synthetic_ids: dict[str, str] = {}
    known_ids: set[str] = set()
    for symbol in symbols:
        known_ids.add(symbol.symbol_id)
        if symbol.synthetic_id:
            synthetic_ids[symbol.synthetic_id] = symbol.symbol_id
        if symbol.kind.lower() not in _CALLABLE_KINDS:
            continue
        by_file.setdefault(symbol.file, []).append(symbol)
        by_name.setdefault(symbol.name.rsplit(".", 1)[-1], []).append(symbol)
    return _SymbolIndex(
        by_file=by_file,
        by_name=by_name,
        synthetic_ids=synthetic_ids,
        known_ids=known_ids,
    )


def _caller_at_line(index: _SymbolIndex, file: str, line: int) -> str | None:
    containing = [
        symbol for symbol in index.by_file.get(file, []) if symbol.start <= line <= symbol.end
    ]
    if not containing:
        return None
    narrowest = min(containing, key=lambda symbol: (symbol.end - symbol.start, -symbol.start))
    return narrowest.symbol_id


def _direct_callee(callee_text: object) -> tuple[str, str] | None:
    text = str(callee_text or "").strip()
    if not text:
        return None
    expression = text.split("(", 1)[0].strip()
    if not _DIRECT_CALLEE_RE.fullmatch(expression):
        return None
    normalized = re.sub(r"::|->|\?\.", ".", expression)
    return normalized, normalized.rsplit(".", 1)[-1]


def _callee_by_name(
    index: _SymbolIndex,
    *,
    callee_text: object,
    caller_file: str,
) -> tuple[str | None, str]:
    parsed = _direct_callee(callee_text)
    if parsed is None:
        return None, "unresolved"
    expression, name = parsed
    candidates = index.by_name.get(name, [])
    qualified = _qualified_callee(candidates, expression)
    if qualified:
        return qualified, "qualified-name"
    same_file = [symbol for symbol in candidates if symbol.file == caller_file]
    if len(same_file) == 1:
        return same_file[0].symbol_id, "same-file"
    if len(candidates) == 1:
        return candidates[0].symbol_id, "unique-name"
    return None, "ambiguous" if candidates else "unresolved"


def _qualified_callee(candidates: list[_ResolvedSymbol], expression: str) -> str | None:
    if "." not in expression:
        return None
    exact = [
        symbol for symbol in candidates if re.sub(r"::|->|\?\.", ".", symbol.name) == expression
    ]
    if len(exact) == 1:
        return exact[0].symbol_id
    qualifier = expression.rsplit(".", 1)[0].rsplit(".", 1)[-1]
    qualified = [
        symbol
        for symbol in candidates
        if Path(symbol.file).stem == qualifier or qualifier in Path(symbol.file).parts
    ]
    return qualified[0].symbol_id if len(qualified) == 1 else None


def _explicit_symbol_id(
    raw_id: object,
    *,
    index: _SymbolIndex,
) -> str | None:
    if not raw_id:
        return None
    value = str(raw_id)
    if value in index.synthetic_ids:
        return index.synthetic_ids[value]
    return value if value in index.known_ids else None


def _xref_rows(
    xrefs: Iterable[dict[str, Any]],
    snapshot_root: Path,
    symbols: list[_ResolvedSymbol],
) -> list[tuple[Any, ...]]:
    rows = []
    index = _build_symbol_index(symbols)
    for record in xrefs:
        raw_file = record.get("file")
        file = resolve_contained_file(snapshot_root, str(raw_file)).as_posix() if raw_file else None
        line = int(record.get("line") or 0)
        caller_id = _explicit_symbol_id(
            record.get("callerSyntheticId"),
            index=index,
        )
        callee_id = _explicit_symbol_id(
            record.get("calleeSyntheticId"),
            index=index,
        )
        caller_resolution = "explicit" if caller_id else "unresolved"
        callee_resolution = "explicit" if callee_id else "unresolved"
        if record["kind"] == "call" and file and caller_id is None:
            caller_id = caller_id or _caller_at_line(index, file, line)
            if caller_id:
                caller_resolution = "containing-symbol"
        callee_text = str(record.get("calleeText") or record.get("moduleSpecifier") or "")[:500]
        rows.append(
            (
                caller_id,
                callee_id,
                record["kind"],
                file,
                line,
                callee_text or None,
                caller_resolution,
                callee_resolution,
            )
        )
    return rows


def _indexed_symbols(conn: duckdb.DuckDBPyConnection) -> list[_ResolvedSymbol]:
    rows = conn.execute(
        """
        SELECT id, kind, file, range_start, range_end,
               COALESCE(NULLIF(display_name, ''), sym)
        FROM symbols
        """
    ).fetchall()
    return [
        _ResolvedSymbol(
            symbol_id=str(symbol_id),
            synthetic_id=None,
            kind=str(kind),
            file=str(file),
            start=int(start),
            end=int(end),
            name=str(name),
        )
        for symbol_id, kind, file, start, end, name in rows
    ]


def _resolved_caller(
    index: _SymbolIndex,
    *,
    current_id: object,
    current_resolution: object,
    file: str,
    line: int,
) -> tuple[str | None, str]:
    caller_id = str(current_id) if current_id else None
    resolution = str(current_resolution or "unresolved")
    if caller_id in index.known_ids and resolution == "explicit":
        return caller_id, resolution
    inferred = _caller_at_line(index, file, line)
    if inferred:
        return inferred, "containing-symbol"
    if caller_id in index.known_ids:
        return caller_id, "legacy"
    return None, "unresolved"


def _resolved_callee(
    index: _SymbolIndex,
    *,
    current_id: object,
    current_resolution: object,
    callee_text: object,
    caller_file: str,
) -> tuple[str | None, str]:
    callee_id = str(current_id) if current_id else None
    resolution = str(current_resolution or "unresolved")
    if callee_id in index.known_ids and resolution == "explicit":
        return callee_id, resolution
    if callee_text:
        return _callee_by_name(index, callee_text=callee_text, caller_file=caller_file)
    if callee_id in index.known_ids:
        return callee_id, "legacy"
    return None, "unresolved"


def resolve_repository_xrefs(conn: duckdb.DuckDBPyConnection) -> dict[str, int]:
    """Resolve call edges against all symbols after every subproject is indexed."""
    index = _build_symbol_index(_indexed_symbols(conn))
    rows = conn.execute(
        """
        SELECT rowid, caller_id, callee_id, file, line, callee_text,
               caller_resolution, callee_resolution
        FROM xrefs
        WHERE kind = 'call' AND file IS NOT NULL
        """
    ).fetchall()
    updates: list[tuple[object, ...]] = []
    resolutions: Counter[str] = Counter()
    for row_id, caller_id, callee_id, file, line, callee_text, caller_kind, callee_kind in rows:
        resolved_caller, caller_resolution = _resolved_caller(
            index,
            current_id=caller_id,
            current_resolution=caller_kind,
            file=str(file),
            line=int(line or 0),
        )
        resolved_callee, callee_resolution = _resolved_callee(
            index,
            current_id=callee_id,
            current_resolution=callee_kind,
            callee_text=callee_text,
            caller_file=str(file),
        )
        resolutions[callee_resolution] += 1
        updates.append(
            (
                resolved_caller,
                resolved_callee,
                caller_resolution,
                callee_resolution,
                row_id,
            )
        )
    if updates:
        conn.executemany(
            """
            UPDATE xrefs
            SET caller_id = ?, callee_id = ?,
                caller_resolution = ?, callee_resolution = ?
            WHERE rowid = ?
            """,
            updates,
        )
    return dict(resolutions)


def _insert_rows(conn: duckdb.DuckDBPyConnection, query: str, rows: list[tuple[Any, ...]]) -> None:
    if rows:
        conn.executemany(query, rows)


def ingest(  # noqa: PLR0913 - cohesive bulk-ingest entrypoint, kw-only args
    conn: duckdb.DuckDBPyConnection,
    *,
    files: Iterable[dict[str, Any]],
    symbols: Iterable[dict[str, Any]],
    xrefs: Iterable[dict[str, Any]],
    scip_lookup: ScipLookup,
    project_id: str,
    snapshot_root: Path,
) -> None:
    """Bulk-ingest AST + SCIP records into DuckDB tables."""
    file_rows = _file_rows(files, snapshot_root, project_id)
    resolved_symbols = _resolved_symbols(symbols, snapshot_root, scip_lookup)
    symbol_rows = _symbol_rows(resolved_symbols)
    xref_rows = _xref_rows(xrefs, snapshot_root, resolved_symbols)
    _insert_rows(
        conn,
        "INSERT OR REPLACE INTO files VALUES (?, ?, ?, ?, ?)",
        file_rows,
    )
    _insert_rows(
        conn,
        "INSERT OR REPLACE INTO symbols VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        symbol_rows,
    )
    _insert_rows(
        conn,
        """
        INSERT INTO xrefs (
            caller_id, callee_id, kind, file, line, callee_text,
            caller_resolution, callee_resolution
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        xref_rows,
    )
