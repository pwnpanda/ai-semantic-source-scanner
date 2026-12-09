"""Block commits and pushes that would leak client data from this public repository.

Modes:

* ``files <path>...``: the pre-commit hook. It checks the staged files.
* ``push``: the pre-push hook. It checks every commit that the push sends:
  messages, author and committer identities, paths, and added lines.

Layers:

1. Forbidden paths: agent session files, scan output, reports, databases, and
   private term lists.
2. Leak patterns: home-directory paths, engagement-folder paths, scan-cache
   paths, Nordic letters, and Nordic domains.
3. Private terms. They come from a term file outside the repository
   (``AI_CODESCAN_SENSITIVE_TERMS``, default
   ``~/.config/ai-codescan/sensitive-terms.txt``) and are also derived on each
   run from engagement folders (``AI_CODESCAN_ENGAGEMENT_ROOTS``, default
   ``~/Testing``) and from scanner caches (``AI_CODESCAN_CACHE_ROOTS``, default
   ``~/.ai_codescan``). Terms stay in memory. Nothing writes them to disk.
4. Unknown words: a word that is not in the English dictionary, not in the
   repository before the change, and not in ``.sensitive-allow.txt``. New
   company names are caught here. The pre-commit hook only warns about
   unknown words. The pre-push hook blocks them.

A line that contains ``sensitive-check: allow`` is not checked by layers 2 to 4.
"""

import logging
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from sensitive_vocab import (
    cache_target_terms,
    engagement_terms,
    git_out,
    is_known,
    load_dictionary,
    normalize,
    repo_sample_names,
    tokens,
    tree_paths,
    tree_vocabulary,
)

LOG = logging.getLogger("check_sensitive")

HOME = Path.home()
DEFAULT_TERMS_FILE = HOME / ".config" / "ai-codescan" / "sensitive-terms.txt"
ALLOW_FILE = ".sensitive-allow.txt"
ALLOW_MARKER = "sensitive-check: allow"
ZERO_SHA = "0" * 40
# Terms shorter than this match whole words only, so that a term such as
# "ABC" does not fire inside "ABCD". Terms of three letters or fewer also
# match case.
SUBSTRING_MIN_LENGTH = 5
CASE_SENSITIVE_MAX_LENGTH = 3

FORBIDDEN_PATHS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(^|/)\.context-handoff\.json$"), "agent handoff file"),
    (re.compile(r"(^|/)\.claude-session-[^/]*\.json$"), "agent session file"),
    (re.compile(r"(^|/)\.claude/"), "agent state directory"),
    (re.compile(r"(^|/)flows\.(dot|svg)$"), "scan flow graph"),
    (re.compile(r"(^|/)(scan-results|report|output)/"), "scan output directory"),
    (re.compile(r"(^|/)scan-[^/]+/"), "scan run directory"),
    (re.compile(r"(^|/)\.ai_codescan/"), "scanner cache"),
    (re.compile(r"(^|/)codescan-[^/]*\.log$"), "scan log"),
    (re.compile(r"\.(duckdb|ovpn)$"), "database or VPN profile"),
    (re.compile(r"(^|/)\.env(\.[^/]*)?$"), "environment file"),
    (re.compile(r"(^|/)[^/]*sensitive-terms[^/]*$|\.terms$"), "private term list"),
]
SARIF_PATH = re.compile(r"\.sarif$")
SARIF_ALLOWED = re.compile(r"^tests/fixtures/")
# Generated or hashed files: their random letter runs are not words.
UNKNOWN_WORD_SKIP = re.compile(
    r"(^|/)(uv\.lock|[^/]*lock\.(yaml|json))$|\.(svg|scip)$|third_party/"
)

LEAK_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"/(home|Users)/[A-Za-z0-9._-]+/"), "absolute home-directory path"),
    (re.compile(r"[\\/]Testing[\\/]"), "path into an engagement folder"),
    (re.compile(r"/tmp/scan-cache\d*/[^\s/]+"), "path into a scan cache"),  # noqa: S108
    (
        re.compile(r"[\u00e6\u00f8\u00e5\u00c6\u00d8\u00c5]"),
        "Nordic letter (client names and Norwegian text)",
    ),  # sensitive-check: allow
    (re.compile(r"\b[\w-]+\.(no|se|dk|fi|is)\b(?![\w.-]*\()"), "Nordic domain"),
]


@dataclass(frozen=True)
class Problem:
    """One reason to block the commit or the push."""

    where: str
    reason: str
    blocking: bool = True

    def __str__(self) -> str:
        return f"{self.where}: {self.reason}"


@dataclass
class Rules:
    """Everything one run checks against."""

    patterns: list[tuple[re.Pattern[str], str]]
    long_terms: dict[str, str]
    short_terms: list[tuple[re.Pattern[str], str]]
    known: set[str]
    unknown_blocks: bool
    seen_unknown: set[str] = field(default_factory=set)


def load_terms(path: Path) -> list[str]:
    """Read the private term list: one term per line, ``#`` starts a comment.

    Raises:
        FileNotFoundError: the term file does not exist.
    """
    terms = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        term = raw.split("#", 1)[0].strip()
        if term:
            terms.append(term)
    return terms


def split_terms(terms: list[str]) -> tuple[dict[str, str], list[tuple[re.Pattern[str], str]]]:
    """Split terms into normalized substring terms and whole-word patterns."""
    long_terms: dict[str, str] = {}
    short_terms = []
    for term in terms:
        norm = normalize(term)
        if len(norm) >= SUBSTRING_MIN_LENGTH:
            long_terms[norm] = term
            continue
        flags = 0 if len(term) <= CASE_SENSITIVE_MAX_LENGTH else re.IGNORECASE
        rx = re.compile(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])", flags)
        short_terms.append((rx, term))
    return long_terms, short_terms


def check_path(path: str) -> list[Problem]:
    """Return the problems with a repository-relative file path."""
    problems = [
        Problem(path, f"forbidden path ({why})") for rx, why in FORBIDDEN_PATHS if rx.search(path)
    ]
    if SARIF_PATH.search(path) and not SARIF_ALLOWED.search(path):
        problems.append(Problem(path, "forbidden path (SARIF scan output)"))
    return problems


def _term_problems(where: str, line: str, rules: Rules) -> list[Problem]:
    norm = normalize(line)
    problems = [
        Problem(where, f"private term {term!r}")
        for term_norm, term in rules.long_terms.items()
        if term_norm in norm
    ]
    problems += [
        Problem(where, f"private term {term!r}")
        for rx, term in rules.short_terms
        if rx.search(line)
    ]
    return problems


def _unknown_word_problems(where: str, line: str, rules: Rules) -> list[Problem]:
    problems = []
    for word in sorted(tokens(line) - rules.seen_unknown):
        if is_known(word, rules.known):
            continue
        rules.seen_unknown.add(word)
        reason = f"unknown word {word!r} (possible new client name): {line.strip()[:100]}"
        problems.append(Problem(where, reason, blocking=rules.unknown_blocks))
    return problems


def check_line(where: str, line: str, rules: Rules, unknown_words: bool = True) -> list[Problem]:
    """Return the problems in one line of text."""
    if ALLOW_MARKER in line:
        return []
    problems = [Problem(where, why) for rx, why in rules.patterns if rx.search(line)]
    problems += _term_problems(where, line, rules)
    if unknown_words:
        problems += _unknown_word_problems(where, line, rules)
    return problems


def check_text(where: str, text: str, rules: Rules, unknown_words: bool = True) -> list[Problem]:
    """Return the problems in a block of text."""
    problems = []
    for number, line in enumerate(text.splitlines(), start=1):
        problems += check_line(f"{where}:{number}", line, rules, unknown_words)
    return problems


def git(*args: str) -> str:
    """Run git and return its standard output as text."""
    return git_out(*args).decode("utf-8", "replace")


def check_files(paths: list[str], rules: Rules) -> list[Problem]:
    """Check staged files: their paths and their contents."""
    problems = []
    for path in paths:
        problems += check_path(path)
        try:
            text = Path(path).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        problems += check_text(path, text, rules, not UNKNOWN_WORD_SKIP.search(path))
    return problems


def push_range() -> tuple[list[str], str | None, str | None]:
    """Return the pushed commits (oldest first), the base commit, and the pushed tip.

    prek sets ``PRE_COMMIT_FROM_REF`` and ``PRE_COMMIT_TO_REF``. For a new
    remote branch the old ref is all zeros, so the push sends every commit that
    no remote branch has yet. The base is then the parent of the oldest one.
    """
    to_ref = os.environ.get("PRE_COMMIT_TO_REF", "HEAD")
    from_ref = os.environ.get("PRE_COMMIT_FROM_REF", "")
    if to_ref == ZERO_SHA:
        return [], None, None
    if from_ref and from_ref != ZERO_SHA:
        return git("rev-list", "--reverse", f"{from_ref}..{to_ref}").split(), from_ref, to_ref
    commits = git("rev-list", "--reverse", to_ref, "--not", "--remotes").split()
    if not commits:
        return [], None, to_ref
    parents = git("rev-list", "--parents", "-n", "1", commits[0]).split()[1:]
    return commits, (parents[0] if parents else None), to_ref


def check_commit(sha: str, rules: Rules) -> list[Problem]:
    """Check one commit: message, identities, paths, and added lines."""
    short = sha[:10]
    # Identities get the term check only: the owner's own public e-mail domain
    # would trip the domain pattern on every commit.
    identities = git("show", "-s", "--format=%an <%ae> %cn <%ce>", sha)
    problems = _term_problems(f"commit {short} identity", identities, rules)
    problems += check_text(f"commit {short} message", git("show", "-s", "--format=%B", sha), rules)
    path = ""
    diff = git("show", "--format=", "--unified=0", "--no-color", "--root", sha)
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
            problems += [Problem(f"commit {short} {p.where}", p.reason) for p in check_path(path)]
        elif line.startswith("+"):
            scan_words = not UNKNOWN_WORD_SKIP.search(path)
            problems += check_line(f"commit {short} {path}", line[1:], rules, scan_words)
    return problems


def read_allow_words(rev: str | None) -> set[str]:
    """Read reviewed words from the allow file in a commit, or in the work tree."""
    try:
        if rev:
            text = git("show", f"{rev}:{ALLOW_FILE}")
        else:
            text = Path(ALLOW_FILE).read_text(encoding="utf-8")
    except (subprocess.CalledProcessError, FileNotFoundError):
        return set()
    return {word for line in text.splitlines() for word in tokens(line.split("#", 1)[0])}


def env_paths(name: str, default: Path) -> list[Path]:
    """Read a colon-separated path list from the environment."""
    value = os.environ.get(name)
    if not value:
        return [default]
    return [Path(p).expanduser() for p in value.split(":") if p]


def build_rules(terms: list[str], base: str | None, tip: str | None, unknown_blocks: bool) -> Rules:
    """Combine the term file, derived terms, and the known words for one run."""
    dictionary = load_dictionary()
    known = dictionary | tree_vocabulary(base) | read_allow_words(tip)
    samples = repo_sample_names(tree_paths(base or tip))
    engagement_roots = env_paths("AI_CODESCAN_ENGAGEMENT_ROOTS", HOME / "Testing")
    cache_roots = env_paths("AI_CODESCAN_CACHE_ROOTS", HOME / ".ai_codescan")
    # Derived terms are filtered by the dictionary only. The allow file and the
    # repository words must never be able to switch off a client name.
    derived = engagement_terms(engagement_roots, dictionary)
    derived |= cache_target_terms(cache_roots, samples, dictionary)
    LOG.debug("%d terms from the term file, %d derived", len(terms), len(derived))
    long_terms, short_terms = split_terms([*terms, *sorted(derived)])
    return Rules(LEAK_PATTERNS, long_terms, short_terms, known, unknown_blocks)


def report(problems: list[Problem]) -> int:
    """Log the problems and return the exit code."""
    blocking = [p for p in problems if p.blocking]
    for problem in problems:
        log = LOG.error if problem.blocking else LOG.warning
        log("%s", problem)
    if blocking:
        LOG.error(
            "Blocked: %d possible client-data leaks. Remove them. If a word is safe, add it "
            "to %s. If a line is safe, mark it with '%s'.",
            len(blocking),
            ALLOW_FILE,
            ALLOW_MARKER,
        )
        return 1
    if problems:
        LOG.warning("Unknown words do not block a commit, but they will block the push.")
    return 0


def run(argv: list[str]) -> int:
    """Run the check and return the process exit code."""
    if not argv or argv[0] not in {"files", "push"}:
        LOG.error("usage: check_sensitive.py files <path>... | check_sensitive.py push")
        return 2
    terms_file = Path(os.environ.get("AI_CODESCAN_SENSITIVE_TERMS", DEFAULT_TERMS_FILE))
    try:
        terms = load_terms(terms_file)
    except FileNotFoundError:
        LOG.error(
            "Private term list %s is missing. Create it with one client or engagement "
            "name per line, or set AI_CODESCAN_SENSITIVE_TERMS. The check fails closed.",
            terms_file,
        )
        return 1
    if argv[0] == "files":
        try:
            head: str | None = git("rev-parse", "--verify", "-q", "HEAD").strip()
        except subprocess.CalledProcessError:
            head = None
        rules = build_rules(terms, head, None, unknown_blocks=False)
        return report(check_files(argv[1:], rules))
    commits, base, tip = push_range()
    rules = build_rules(terms, base, tip, unknown_blocks=True)
    return report([p for sha in commits for p in check_commit(sha, rules)])


if __name__ == "__main__":
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"), format="%(levelname)s %(message)s"
    )
    sys.exit(run(sys.argv[1:]))
