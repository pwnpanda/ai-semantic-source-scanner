"""Word lists for scripts/check_sensitive.py.

The leak check needs to know which words are ordinary, so that it can flag a
word that is new. A new company or project name is almost always a word that
is not in an English dictionary and that the repository never used before.

This module builds three things:

* the set of known words: dictionary words plus every word in a git tree;
* derived private terms: names of engagement folders and of targets in the
  scanner cache, so that new clients are covered without a manual step;
* a tokenizer that splits text and identifiers into words.
"""

import logging
import os
import re
import subprocess
import unicodedata
from pathlib import Path

LOG = logging.getLogger("check_sensitive")

DICTIONARY = Path("/usr/share/dict/words")
MIN_WORD_LENGTH = 4
# Letters only, so that numbers and punctuation split words. Nordic letters
# count as letters, because client names often contain them.
_LETTER_RUN = re.compile(r"[^\W\d_]+")
_CAMEL_PART = re.compile(
    r"[A-Z\u00c6\u00d8\u00c5]?[a-z\u00e6\u00f8\u00e5\u00e4\u00f6\u00fc]+|[A-Z\u00c6\u00d8\u00c5\u00c4\u00d6\u00dc]+(?![a-z\u00e6\u00f8\u00e5\u00e4\u00f6\u00fc])"
)  # sensitive-check: allow
# Hashes, base64, and similar blobs produce random letter runs. A long token
# that mixes letters and digits is skipped as a whole.
_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
# Escape sequences in string literals, such as the "\\n" in "a\\nbase", would
# otherwise glue a letter to the next word.
_ESCAPE = re.compile(r"\\[nrtu]")
# Commit hashes and cache suffixes: hex runs that contain a digit.
_HEX = re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{8,}\b")
# Agent files and work folders in engagement folders that are not client names.
_GENERIC_NAMES = frozenset(
    {
        "agents",
        "claude",
        "gemini",
        "readme",
        "docs",
        "notes",
        "workspace",
        "scans",
        "reports",
        "dist",
        "build",
        "pocs",
        "findings",
    }
)
# Derived names with fewer letters, such as a two-letter client code, collide
# with ordinary text ("JAX-RS"). Put short codes in the term file instead.
MIN_DERIVED_LETTERS = 4
_SUFFIXES = ("ing", "ers", "ies", "ed", "es", "er", "ly", "s")
_CACHE_HASH = re.compile(r"-[0-9a-f]{8,}$")
_BRANCH_SUFFIX = re.compile(r"-(master|main|dev|develop)$")
_SAMPLE_DIR = re.compile(r"^(?:eval-targets|tests/fixtures)/([^/]+)/")
_NORDIC_FOLD = str.maketrans(
    {"\u00f8": "o", "\u00e6": "ae", "\u00e5": "a", "\u00d8": "O", "\u00c6": "AE", "\u00c5": "A"}
)


def normalize(text: str) -> str:
    """Lowercase, fold accents and Nordic letters, and drop non-alphanumerics.

    "Acme Widgets", "AcmeWidgets", and "acme-widgets" all become
    "acmewidgets", so that one term matches every spelling. Nordic letters
    fold to ASCII first, so a name with and without them also matches.
    """
    folded = unicodedata.normalize("NFKD", text.translate(_NORDIC_FOLD))
    return "".join(ch for ch in folded.lower() if ch.isalnum() and ch.isascii())


def tokens(text: str) -> set[str]:
    """Split text and identifiers into lowercase words of four or more letters."""
    text = _HEX.sub(" ", _ESCAPE.sub(" ", text))
    text = _BLOB.sub(lambda m: " " if _is_blob(m.group(0)) else m.group(0), text)
    words = set()
    for run in _LETTER_RUN.findall(text):
        for part in _CAMEL_PART.findall(run) or [run]:
            if len(part) >= MIN_WORD_LENGTH:
                words.add(part.lower())
    return words


def _is_blob(token: str) -> bool:
    has_digit = any(ch.isdigit() for ch in token)
    has_upper = any(ch.isupper() for ch in token)
    has_lower = any(ch.islower() for ch in token)
    return has_digit and has_upper and has_lower


def load_dictionary(path: Path | None = None) -> set[str]:
    """Load the lowercase entries of a word list.

    Capitalized entries are proper nouns, such as company and place names.
    They are left out on purpose, so that those names still count as unknown.
    A missing word list gives an empty set, which makes the check stricter.
    """
    path = path or Path(os.environ.get("AI_CODESCAN_DICTIONARY", DICTIONARY))
    if not path.exists():
        LOG.warning("word list %s is missing; more words will count as unknown", path)
        return set()
    words = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.islower() and "'" not in line:
            words.add(line)
    return words


def is_known(word: str, known: set[str]) -> bool:
    """Return True if the word, or the word without a common suffix, is known."""
    if word in known:
        return True
    return any(word.endswith(sfx) and word[: -len(sfx)] in known for sfx in _SUFFIXES)


def git_out(*args: str, data: bytes | None = None) -> bytes:
    """Run git and return its raw standard output."""
    # Fixed git subcommands with refs from the hook environment; no shell.
    result = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        input=data,
        capture_output=True,
        check=True,
    )
    return result.stdout


def tree_paths(rev: str | None) -> list[str]:
    """List every file path in a commit, or nothing for no commit."""
    if not rev:
        return []
    return git_out("ls-tree", "-r", "--name-only", rev).decode("utf-8", "replace").splitlines()


def tree_vocabulary(rev: str | None) -> set[str]:
    """Collect every word that occurs in the paths and text files of a commit."""
    paths = tree_paths(rev)
    words = tokens("\n".join(paths))
    if not paths:
        return words
    request = "".join(f"{rev}:{path}\n" for path in paths).encode()
    for blob in _split_batch(git_out("cat-file", "--batch", data=request)):
        if b"\0" not in blob[:8000]:
            words |= tokens(blob.decode("utf-8", "replace"))
    return words


def _split_batch(output: bytes) -> list[bytes]:
    """Split ``git cat-file --batch`` output into object contents."""
    blobs = []
    pos = 0
    while pos < len(output):
        header_end = output.index(b"\n", pos)
        header = output[pos:header_end].split()
        if header[-1] == b"missing":
            pos = header_end + 1
            continue
        size = int(header[2])
        blobs.append(output[header_end + 1 : header_end + 1 + size])
        pos = header_end + 1 + size + 1
    return blobs


def repo_sample_names(paths: list[str]) -> set[str]:
    """Return the names of eval targets and fixtures; those are not client names."""
    names = set()
    for path in paths:
        match = _SAMPLE_DIR.match(path)
        if match:
            names.add(match.group(1))
    return names


def cache_target_terms(
    cache_roots: list[Path], sample_names: set[str], known: set[str]
) -> set[str]:
    """Derive terms from target folders in the scanner cache.

    The cache names each target ``<name>-<hash>``. Every name that is not an
    eval target or a fixture of this repository is a scanned real target.
    """
    terms = set()
    for root in cache_roots:
        for cache in sorted(root.glob("repos*")):
            for entry in _subdirs(cache):
                name = _CACHE_HASH.sub("", entry.name)
                if name in sample_names or name == "evals" or name.startswith("tmp-"):
                    continue
                terms.add(name)
                stem = _BRANCH_SUFFIX.sub("", name)
                if stem != name and not _all_known(stem, known):
                    terms.add(stem)
    return terms


def engagement_terms(roots: list[Path], known: set[str]) -> set[str]:
    """Derive terms from engagement folders: folder names two levels deep.

    File names directly under a root also count, because a client can be a
    single notes file. Names made only of ordinary words, such as
    ``Test-files``, are left out.
    """
    terms = set()
    for root in roots:
        for entry in _subdirs(root):
            terms.add(entry.name)
            terms.update(child.name for child in _subdirs(entry))
        if root.is_dir():
            terms.update(path.stem for path in root.iterdir() if path.is_file())
    return {
        term
        for term in terms
        if len("".join(_LETTER_RUN.findall(term))) >= MIN_DERIVED_LETTERS
        and not term.startswith(".")
        and term.lower() not in _GENERIC_NAMES
        and not _all_known(term, known)
    }


def _subdirs(path: Path) -> list[Path]:
    if not path.is_dir():
        return []
    return sorted(p for p in path.iterdir() if p.is_dir() and not p.name.startswith("."))


def _all_known(name: str, known: set[str]) -> bool:
    """Return True if every part of a name is an ordinary word of four or more letters."""
    parts = _LETTER_RUN.findall(name)
    split = [p.lower() for run in parts for p in (_CAMEL_PART.findall(run) or [run])]
    if not split or any(len(p) < MIN_WORD_LENGTH for p in split):
        return False
    return all(is_known(p, known) for p in split)
