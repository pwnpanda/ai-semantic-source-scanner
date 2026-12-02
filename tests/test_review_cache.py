from pathlib import Path

import pytest

from ai_codescan.llm import LLMConfig
from ai_codescan.review_cache import build_llm_context_fingerprint, build_review_cache_key


def test_llm_fingerprints_change_with_provider_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    executable = tmp_path / "codex"
    executable.write_text("first", encoding="utf-8")
    monkeypatch.setattr(
        "ai_codescan.review_cache.shutil.which",
        lambda _provider: executable.as_posix(),
    )
    llm = LLMConfig(provider="codex", model="test-model")

    first_context = build_llm_context_fingerprint(llm, source_root=source_root)
    first_review = build_review_cache_key("evidence", llm)
    executable.write_text("second version", encoding="utf-8")
    second_context = build_llm_context_fingerprint(llm, source_root=source_root)
    second_review = build_review_cache_key("evidence", llm)

    assert first_context != second_context
    assert first_review != second_review
