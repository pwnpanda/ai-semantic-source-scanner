"""The nominator loop must survive a transient LLM failure.

Provider rate limits surface as a non-zero exit from the CLI. Without a retry
the loop marks the item failed and moves on, so one throttle burns every
remaining candidate in a long queue.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from ai_codescan.nomination_batches import write_candidate_batches

SKILL_DIR = Path(__file__).resolve().parents[1] / "ai_codescan" / "skills" / "wide_nominator"
LOOP_SH = SKILL_DIR / "scripts" / "loop.sh"

_ID_LINE = re.compile(r"^- \[[ xX]\]\s*(N-\d+)\s*\|", re.MULTILINE)

_BLOCK = (
    "<<<AI_CODESCAN_NOMINATION:CANDIDATE=__CANDIDATE_ID__:STREAM=A>>>\n"
    "- [ ] N-001 | proj | vector | src/a.ts:1 | rec: high | y/n:\n"
    "    Summary: a candidate\n"
    "<<<AI_CODESCAN_NOMINATION:END>>>"
)


def _make_run_dir(tmp_path: Path, *, candidates: int) -> Path:
    run_dir = tmp_path / "run"
    (run_dir / "inputs").mkdir(parents=True)
    (run_dir / "queue.jsonl").write_text(
        "".join(
            json.dumps({"id": f"A-{i}", "stream": "A", "file": f"src/{i}.ts"}) + "\n"
            for i in range(candidates)
        ),
        encoding="utf-8",
    )
    queue = [
        json.loads(line)
        for line in (run_dir / "queue.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    write_candidate_batches(queue, batches_dir=run_dir / "nomination_batches")
    return run_dir


def _run_loop(
    run_dir: Path,
    stub: Path,
    *,
    retries: str = "3",
    model_cache_dir: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "AI_CODESCAN_RUN_DIR": str(run_dir),
        "AI_CODESCAN_SKILL_DIR": str(SKILL_DIR),
        "AI_CODESCAN_LLM_CMD": str(stub),
        "AI_CODESCAN_SOURCE_ROOT": str(run_dir / "source"),
        "AI_CODESCAN_LLM_RETRY_DELAY": "0",
        "AI_CODESCAN_LLM_RETRIES": retries,
    }
    if model_cache_dir is not None:
        env["AI_CODESCAN_MODEL_CACHE_DIR"] = str(model_cache_dir)
    return subprocess.run(
        ["bash", str(LOOP_SH)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not on PATH")
def test_transient_llm_failure_is_retried(tmp_path: Path) -> None:
    """First call exits non-zero (throttled), second succeeds."""
    run_dir = _make_run_dir(tmp_path, candidates=1)
    counter = tmp_path / "calls"
    counter.write_text("", encoding="utf-8")
    stub = tmp_path / "flaky_llm.sh"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        "cat - >/dev/null\n"
        f'printf x >> "{counter}"\n'
        f'if [[ "$(wc -c < "{counter}")" -lt 2 ]]; then exit 1; fi\n'
        f"cat <<'BLOCK'\n{_BLOCK.replace('__CANDIDATE_ID__', 'A-0')}\nBLOCK\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)

    result = _run_loop(run_dir, stub)
    assert result.returncode == 0, result.stderr

    ids = _ID_LINE.findall((run_dir / "nominations.md").read_text(encoding="utf-8"))
    assert ids == ["N-001"], f"transient failure lost the candidate: {result.stderr}"
    assert counter.read_text(encoding="utf-8") == "xx", "expected exactly one retry"
    assert (run_dir / ".llm-retry-gate.serialized").is_file()


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not on PATH")
def test_persistent_llm_failure_leaves_loop_incomplete(tmp_path: Path) -> None:
    """A required candidate whose every attempt fails makes the stage fail."""
    run_dir = _make_run_dir(tmp_path, candidates=1)
    stub = tmp_path / "dead_llm.sh"
    stub.write_text("#!/usr/bin/env bash\ncat - >/dev/null\nexit 1\n", encoding="utf-8")
    stub.chmod(0o755)

    result = _run_loop(run_dir, stub)
    assert result.returncode != 0
    assert "FAIL 1 missing" in result.stderr
    assert "incomplete" in result.stderr
    ids = _ID_LINE.findall((run_dir / "nominations.md").read_text(encoding="utf-8"))
    assert ids == []


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not on PATH")
def test_partial_queue_failure_retries_only_incomplete_item(tmp_path: Path) -> None:
    run_dir = _make_run_dir(tmp_path, candidates=2)
    attempts = tmp_path / "attempts"
    stub = tmp_path / "partial_llm.sh"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "cat - >/dev/null\n"
        f'if [[ -f "{run_dir / ".done" / "A-0"}" ]]; then '
        "candidate=A-1; else candidate=A-0; fi\n"
        f'printf \'%s\\n\' "$candidate" >> "{attempts}"\n'
        f'if [[ "$candidate" == "A-1" && ! -f "{tmp_path / "allow-second"}" ]]; '
        "then exit 1; fi\n"
        "sed \"s/__CANDIDATE_ID__/$candidate/g\" <<'BLOCK'\n"
        f"{_BLOCK}\n"
        "BLOCK\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)

    first = _run_loop(run_dir, stub, retries="1")
    assert first.returncode != 0
    assert (run_dir / ".done" / "A-0").is_file()
    assert not (run_dir / ".done" / "A-1").exists()

    (tmp_path / "allow-second").touch()
    second = _run_loop(run_dir, stub, retries="1")
    assert second.returncode == 0, second.stderr
    assert attempts.read_text(encoding="utf-8").splitlines() == [
        "A-0",
        "A-1",
        "A-1",
        "A-1",
    ]
    ids = _ID_LINE.findall((run_dir / "nominations.md").read_text(encoding="utf-8"))
    assert sorted(ids) == ["N-001", "N-002"]


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not on PATH")
def test_nomination_reuses_an_exact_completion_in_a_new_run(tmp_path: Path) -> None:
    cache_dir = tmp_path / "model-cache"
    attempts = tmp_path / "attempts"
    stub = tmp_path / "llm.sh"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        "cat - >/dev/null\n"
        f'printf x >> "{attempts}"\n'
        f"cat <<'BLOCK'\n{_BLOCK.replace('__CANDIDATE_ID__', 'A-0')}\nBLOCK\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)

    for name in ("first", "second"):
        run_dir = _make_run_dir(tmp_path / name, candidates=1)
        result = _run_loop(run_dir, stub, model_cache_dir=cache_dir)
        assert result.returncode == 0, result.stderr
        ids = _ID_LINE.findall((run_dir / "nominations.md").read_text(encoding="utf-8"))
        assert ids == ["N-001"]

    assert attempts.read_text(encoding="utf-8") == "x"


ALL_LOOPS = sorted(
    (Path(__file__).resolve().parents[1] / "ai_codescan" / "skills").glob("*/scripts/loop.sh")
)


def test_every_skill_loop_retries_a_throttled_llm() -> None:
    """Each skill drives its own loop; a retry in only some of them is a gap.

    The first pass patched three of six, so a throttle during miss-review still
    burned that queue. Assert the property across every loop instead.
    """
    assert ALL_LOOPS, "no skill loops found"
    missing = [
        p.parent.parent.name
        for p in ALL_LOOPS
        if "_LLM_RETRIES" not in p.read_text(encoding="utf-8")
        and "llm_retry.sh" not in p.read_text(encoding="utf-8")
    ]
    assert not missing, f"skill loops with no LLM retry: {missing}"
