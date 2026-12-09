# Agent rules for ai-codescan

This repository is public on GitHub. Anything that you commit or push is published. Git history keeps it after you delete the file.

## Client data must never enter this repository

The scanner runs against client source code during security engagements. Scan output, logs, and agent notes from those runs contain client names, client code, and findings. None of that data belongs here.

Do not commit or push any of these items:

1. Scan output: `report/`, `scan-*/`, `scan-results/`, `output/`, `flows.dot`, `flows.svg`, SARIF files, DuckDB files, and `codescan-*.log` files.
2. Agent session state: `.context-handoff.json`, `.claude-session-*.json`, and `.claude/`.
3. Client or engagement names, client hostnames, client file paths, or code that you copied from a client repository.
4. Absolute local paths, for example a path under a home directory or under an engagement folder.

Apply the same rule to commit messages, branch names, tag names, test data, documentation, and eval targets. If a scan of a real target exposed a scanner bug, describe the bug in neutral terms. Write "a real-target scan" and do not name the target.

If a test or a fixture needs realistic names, invent them. Use names such as `Example.Portal.API`, `demo-web`, or `sample-backend`.

## Automatic checks

`scripts/check_sensitive.py` runs as a prek hook on every commit and again on every push. It has four layers:

1. Forbidden paths: scan output, agent session files, databases, and private term lists.
2. Leak patterns: home-directory paths, engagement-folder paths, scan-cache paths, Nordic letters, and Nordic domains.
3. Private terms: client and engagement names. They come from a local term file and from names that the check derives on each run. It derives them from the engagement folders in `~/Testing` and from the targets in the scanner cache `~/.ai_codescan`. A new client folder or a new scan target is protected at once.
4. Unknown words: an added word that is not in the English dictionary, not in the repository before the change, and not in `.sensitive-allow.txt`. This layer catches new company names that no list knows yet. The commit hook warns about unknown words. The push hook blocks them.

Install the hooks after each clone:

```bash
prek install
```

Do not bypass the hooks with `--no-verify`. If the push hook reports an unknown word, read the line it shows. If the word is an ordinary technical word, add it to `.sensitive-allow.txt`. If it is a client name, remove it from the change. The allow list cannot switch off a private term.

## The term list is client data too

The private term list names the clients. It is as sensitive as scan output. Keep it only in `~/.config/ai-codescan/sensitive-terms.txt`, or at the path in `AI_CODESCAN_SENSITIVE_TERMS`. Never copy it, or any part of it, into the repository, a commit message, an issue, or a log that leaves this machine. Never put a client name in `.sensitive-allow.txt`, because that file is public. The check computes derived terms in memory and never writes them to disk. If the term file is missing, the hook blocks the commit or the push.

## If client data reaches the remote

Stop and tell the user immediately. Do not try to hide it with a new commit, because the old commit stays public. The fix is a history rewrite (for example with `git filter-repo`) and a force-push, and the user must approve it. GitHub can still serve the old commits by their hashes after the rewrite, so the user must also ask GitHub Support to purge them.
