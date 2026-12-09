"""Tests for the pre-commit and pre-push client-data leak check.

Every client-like name here is invented. Some strings are built from parts, so
that this file does not trip the check itself.
"""

import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_sensitive as cs  # noqa: E402
import sensitive_vocab as sv  # noqa: E402

HOME_PATH = "/" + "home/alice/project/app.py"
CLIENT = "Zorblex" + "corp"
DICT_WORDS = "apple\nbase\nchange\nclean\nfiles\nfile\nreport\ntest\nupdate\nwidget\nBoston\n"


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point every input of the check at temporary files."""
    env = tmp_path / "env"
    (env / "engagements").mkdir(parents=True)
    (env / "cache").mkdir()
    (env / "words").write_text(DICT_WORDS, encoding="utf-8")
    (env / "terms.txt").write_text(f"# clients\n{CLIENT}\nQxv  # short\n\n", encoding="utf-8")
    monkeypatch.setenv("AI_CODESCAN_SENSITIVE_TERMS", str(env / "terms.txt"))
    monkeypatch.setenv("AI_CODESCAN_ENGAGEMENT_ROOTS", str(env / "engagements"))
    monkeypatch.setenv("AI_CODESCAN_CACHE_ROOTS", str(env / "cache"))
    monkeypatch.setenv("AI_CODESCAN_DICTIONARY", str(env / "words"))
    return env


def _rules(known: set[str] | None = None, unknown_blocks: bool = True) -> cs.Rules:
    long_terms, short_terms = cs.split_terms([CLIENT, "Qxv", "Abcd"])
    return cs.Rules(cs.LEAK_PATTERNS, long_terms, short_terms, known or set(), unknown_blocks)


def _reasons(problems: list[cs.Problem]) -> str:
    return " | ".join(p.reason for p in problems)


@pytest.mark.parametrize(
    "path",
    [
        ".context-handoff.json",
        "sub/.claude-session-20260511T131214.json",
        ".claude/worktrees/agent-1",
        "flows.dot",
        "flows.svg",
        "report/findings.md",
        "scan-results/x.json",
        "scan-claude-opus/report/a.md",
        "output/playwright/a.png",
        "codescan-claude.log",
        "cache.duckdb",
        "vpn.ovpn",
        ".env",
        ".env.local",
        "results/run.sarif",
        "sensitive-terms.txt",
        "config/my-sensitive-terms.bak",
        "clients.terms",
    ],
)
def test_forbidden_paths_are_blocked(path: str) -> None:
    assert cs.check_path(path)


@pytest.mark.parametrize(
    "path",
    ["tests/fixtures/sample.sarif", "ai_codescan/reporter.py", "docs/report.md", "README.md"],
)
def test_normal_paths_pass(path: str) -> None:
    assert cs.check_path(path) == []


def test_normalize_ignores_case_spacing_and_nordic_letters() -> None:
    nordic = "Kr\u00f8ll Widgets"
    assert sv.normalize(nordic) == sv.normalize("kroll-widgets") == "krollwidgets"


def test_tokens_drop_string_escapes() -> None:
    assert sv.tokens("base\\nwidget") == {"base", "widget"}


def test_tokens_drop_hex_hashes() -> None:
    assert sv.tokens("gizmo-0123456789abcdef deadbeef") == {"gizmo", "deadbeef"}


def test_tokens_split_identifiers_and_skip_short_words_and_blobs() -> None:
    blob = "sha256-Ab3dEf9GhIjKlMnOpQrStUvWx12"
    assert sv.tokens(f"CandidateScorer get_user_name id {blob}") == {
        "candidate",
        "scorer",
        "user",
        "name",
    }


def test_is_known_accepts_common_suffixes() -> None:
    assert sv.is_known("widgets", {"widget"})
    assert sv.is_known("reporting", {"report"})
    assert not sv.is_known("zorblex", {"widget"})


def test_dictionary_keeps_only_lowercase_entries(isolated_env: Path) -> None:
    words = sv.load_dictionary()
    assert "apple" in words
    assert "boston" not in words


def test_missing_dictionary_gives_empty_set(tmp_path: Path) -> None:
    assert sv.load_dictionary(tmp_path / "missing") == set()


def test_long_term_matches_any_spelling() -> None:
    rules = _rules()
    assert "private term" in _reasons(cs.check_line("f", "see ZORBLEX-CORP.Portal", rules, False))
    assert "private term" in _reasons(cs.check_line("f", "zorblex corp", rules, False))


def test_short_terms_match_whole_words_and_case() -> None:
    rules = _rules()
    assert cs.check_line("f", "the Qxv-web scan", rules, False)
    assert cs.check_line("f", "qxv and Qxvz", rules, False) == []
    assert cs.check_line("f", "abcd-core", rules, False)
    assert cs.check_line("f", "abcde", rules, False) == []


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (f"cwd={HOME_PATH}", "home-directory"),
        ("C:\\Users\\a\\" + "Testing" + "\\Client\\x", "engagement folder"),
        ("--cache-dir /tmp/scan-" + "cache4/target-2.0/src", "scan cache"),
        ("Kr\u00f8ll", "Nordic letter"),
        ("see portal.example" + ".no for details", "Nordic domain"),
    ],
)
def test_leak_patterns(line: str, reason: str) -> None:
    assert reason in _reasons(cs.check_line("f", line, _rules(), False))


@pytest.mark.parametrize(
    "line",
    [
        "path = /usr/lib/python3",
        "--cache-dir /tmp/scan-" + "cache run",
        "if x.is_valid():",
        ".stage-node.is-selected {",
        "name.no-wrap",
    ],
)
def test_leak_patterns_ignore_normal_lines(line: str) -> None:
    assert cs.check_line("f", line, _rules(), False) == []


def test_allow_marker_skips_the_line() -> None:
    text = f"{HOME_PATH}  # {cs.ALLOW_MARKER}\n{HOME_PATH}"
    assert [p.where for p in cs.check_text("f", text, _rules(), False)] == ["f:2"]


def test_unknown_words_are_reported_once_and_can_warn_only() -> None:
    rules = _rules(known={"report", "found"}, unknown_blocks=False)
    problems = cs.check_text("f", "Report found Flimbart\nFlimbart again", rules)
    unknown = [p for p in problems if "unknown word" in p.reason]
    assert [p.reason.split("'")[1] for p in unknown] == ["flimbart", "again"]
    assert not any(p.blocking for p in unknown)


def test_engagement_terms_cover_new_client_folders(isolated_env: Path) -> None:
    root = isolated_env / "engagements"
    (root / "NewClientCo" / "portal-api").mkdir(parents=True)
    (root / "Test-files").mkdir()
    (root / "Brightwater.txt").write_text("notes", encoding="utf-8")
    (root / "CLAUDE.md").write_text("agent rules", encoding="utf-8")
    (root / ".hidden-notes").write_text("x", encoding="utf-8")
    (root / "Tools" / "src").mkdir(parents=True)
    (root / "Tools" / "2026").mkdir()
    (root / "QX").mkdir()
    (root / "QX" / "workspace").mkdir()
    terms = sv.engagement_terms([root], {"test", "files", "portal", "tools"})
    assert terms == {"NewClientCo", "portal-api", "Brightwater"}


def test_cache_target_terms_skip_samples_and_strip_hashes(isolated_env: Path) -> None:
    cache = isolated_env / "cache" / "repos-claude"
    for name in [
        "express-ssrf-39de10b0",
        "evals",
        "tmp-x-1234abcd",
        "gizmo-master-6c413c4f",
        "zeta-forms-0123456789abcdef",
    ]:
        (cache / name).mkdir(parents=True)
    terms = sv.cache_target_terms([isolated_env / "cache"], {"express-ssrf"})
    assert terms == {"gizmo-master", "zeta-forms"}


def test_repo_sample_names() -> None:
    paths = ["eval-targets/express-xss/server.js", "tests/fixtures/tiny-flask/app.py", "README.md"]
    assert sv.repo_sample_names(paths) == {"express-xss", "tiny-flask"}


def test_missing_terms_file_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("AI_CODESCAN_SENSITIVE_TERMS", str(tmp_path / "missing.txt"))
    assert cs.run(["files"]) == 1
    assert "fails closed" in caplog.text


def test_unknown_mode_is_a_usage_error() -> None:
    assert cs.run(["bogus"]) == 2
    assert cs.run([]) == 2


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    for name, text in files.items():
        (repo / name).write_text(text, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return _git(repo, "rev-parse", "HEAD").strip()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "user.email", "t@t.t")
    _commit(repo, {"a.txt": "base widget\n"}, "base")
    monkeypatch.chdir(repo)
    return repo


def _push(monkeypatch: pytest.MonkeyPatch, from_ref: str, to_ref: str) -> int:
    monkeypatch.setenv("PRE_COMMIT_FROM_REF", from_ref)
    monkeypatch.setenv("PRE_COMMIT_TO_REF", to_ref)
    return cs.run(["push"])


def test_files_mode_blocks_terms_and_only_warns_on_unknown_words(
    repo: Path, caplog: pytest.LogCaptureFixture
) -> None:
    Path("blob.bin").write_bytes(b"\xff\xfe\x00" + CLIENT.encode())
    Path("new.txt").write_text("Flimbart widget\n", encoding="utf-8")
    assert cs.run(["files", "a.txt", "blob.bin", "new.txt"]) == 0
    assert "flimbart" in caplog.text
    Path("leak.txt").write_text(f"target {CLIENT}\n", encoding="utf-8")
    assert cs.run(["files", "leak.txt"]) == 1


def test_push_checks_only_the_pushed_range(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    leaky = _commit(repo, {}, f"found by the {CLIENT} run")
    head = _commit(repo, {"b.txt": "clean widget\n"}, "clean change")
    assert _push(monkeypatch, leaky, head) == 0
    assert _push(monkeypatch, cs.ZERO_SHA, head) == 1


def test_push_blocks_unknown_word_until_it_is_allowed(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {"a.txt": "base widget\nFlimbart widget\n"}, "update widget")
    assert _push(monkeypatch, base, head) == 1
    head = _commit(repo, {cs.ALLOW_FILE: "flimbart\n"}, "update")
    assert _push(monkeypatch, base, head) == 0


def test_push_treats_words_already_in_the_repo_as_known(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _commit(repo, {"a.txt": "base widget Flimbart\n"}, "base")
    head = _commit(repo, {"b.txt": "Flimbart widget\n"}, "update")
    assert _push(monkeypatch, base, head) == 0


def test_push_blocks_added_lines_and_forbidden_paths(
    repo: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    base = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(
        repo, {".context-handoff.json": "{}\n", "a.txt": f"base\n{HOME_PATH}\n"}, "update"
    )
    assert _push(monkeypatch, base, head) == 1
    assert "agent handoff file" in caplog.text
    assert "home-directory path" in caplog.text


def test_push_blocks_name_of_new_engagement_folder(
    repo: Path, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (isolated_env / "engagements" / "Quorvane").mkdir()
    base = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {cs.ALLOW_FILE: "quorvane\n", "a.txt": "quorvane widget\n"}, "update")
    assert _push(monkeypatch, base, head) == 1


def test_push_checks_identity_for_terms_but_not_domains(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _git(repo, "rev-parse", "HEAD").strip()
    _git(repo, "config", "user.email", "dev@example" + ".no")
    head = _commit(repo, {}, "update")
    assert _push(monkeypatch, base, head) == 0
    _git(repo, "config", "user.email", f"dev@{CLIENT}.com")
    head = _commit(repo, {}, "update")
    assert _push(monkeypatch, base, head) == 1


def test_push_ignores_branch_deletion(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _push(monkeypatch, _git(repo, "rev-parse", "HEAD").strip(), cs.ZERO_SHA) == 0
