#!/usr/bin/env bash
# Drive the deep-analyzer skill loop. Same protocol as wide_nominator:
# inputs are inlined into the prompt, and the LLM emits its output via
# sentinels on stdout so we don't depend on file-modifying-tool
# permissions.
set -euo pipefail
RUN_DIR="${AI_CODESCAN_RUN_DIR:?missing AI_CODESCAN_RUN_DIR}"
SKILL_DIR="${AI_CODESCAN_SKILL_DIR:?missing AI_CODESCAN_SKILL_DIR}"
QUEUE="$RUN_DIR/findings_queue.md"
LLM_CMD="${AI_CODESCAN_LLM_CMD:-}"
PYTHON_BIN="${AI_CODESCAN_PYTHON:-python3}"
PROMPT="$SKILL_DIR/prompts/analyzer.md"
SOURCE_ROOT="${AI_CODESCAN_SOURCE_ROOT:-$RUN_DIR/../../source}"
AICS_LLM_CONTEXT="${AI_CODESCAN_LLM_CONTEXT:-}"
AICS_MODEL_CACHE_DIR="${AI_CODESCAN_MODEL_CACHE_DIR:-}"
AICS_TRANSIENT_ROOT="$RUN_DIR"
export AICS_LLM_CONTEXT AICS_MODEL_CACHE_DIR AICS_TRANSIENT_ROOT
WORKER_INDEX="${AI_CODESCAN_WORKER_INDEX:-0}"
WORKER_COUNT="${AI_CODESCAN_WORKER_COUNT:-1}"
RETRY_STATE="${AI_CODESCAN_RETRY_STATE:-$RUN_DIR/.llm-retry-gate}"
export LLM_CMD PYTHON_BIN RETRY_STATE
# shellcheck source=/dev/null
source "$(dirname "$SKILL_DIR")/item_cache.sh"
# shellcheck source=/dev/null
source "$(dirname "$SKILL_DIR")/llm_retry.sh"

[[ -f "$QUEUE" ]] || {
	echo "no $QUEUE" >&2
	exit 1
}
mkdir -p "$RUN_DIR/findings" "$RUN_DIR/.done-analyze"

# Markdown backticks are literal prompt syntax.
# shellcheck disable=SC2016
render_prompt() {
	local nomination="$1"
	local evidence_file="$2"
	local finding_id="$3"
	cat "$PROMPT"
	printf '\n\n---\n\n## This iteration\n\n'
	printf 'Nomination id: `%s`\n' "$nom_id"
	printf 'Candidate id: `%s`\n' "$candidate_id"
	printf 'Finding id: `%s`\n\n' "$finding_id"
	printf 'Nomination block (from `nominations.md`):\n\n```\n%s\n```\n\n' "$nomination"
	printf 'Reference paths (for Read/Grep — do not write):\n\n'
	printf -- '- Evidence bundle JSON: `%s`\n' "$evidence_file"
	printf -- '- Source snapshot root: `%s`\n\n' "$SOURCE_ROOT"
	if [[ -f "$evidence_file" ]]; then
		printf '## Embedded evidence bundle JSON\n\n```json\n'
		cat "$evidence_file"
		printf '\n```\n'
	fi
}

write_finding_from_stdout() {
	local llm_out="$1"
	local finding_path="$2"
	local candidate_id="$3"
	python3 - "$llm_out" "$finding_path" "$candidate_id" <<'PY'
import re
import sys
from pathlib import Path

raw = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
out_path = Path(sys.argv[2])
candidate_id = sys.argv[3]
start = re.search(r"<<<AI_CODESCAN_FINDING:STATUS=([a-z_]+)>>>", raw)
end = re.search(r"<<<AI_CODESCAN_FINDING:END>>>", raw[start.end():]) if start else None
if not start or not end:
    print("no finding block in LLM output", file=sys.stderr)
    sys.exit(2)
body = raw[start.end():start.end() + end.start()].strip("\n")
if not body.startswith("---\n"):
    print("finding block has no YAML frontmatter", file=sys.stderr)
    sys.exit(3)
frontmatter_end = body.find("\n---\n", 4)
if frontmatter_end == -1:
    print("finding block has unterminated YAML frontmatter", file=sys.stderr)
    sys.exit(4)
frontmatter = body[4:frontmatter_end]
frontmatter = re.sub(r"(?m)^candidate_id:\s*.*\n?", "", frontmatter).rstrip()
body = (
    "---\n"
    + frontmatter
    + f"\ncandidate_id: {candidate_id}\n---\n"
    + body[frontmatter_end + 5:].lstrip("\n")
)
out_path.write_text(body + "\n", encoding="utf-8")
PY
}

total=$(grep -cE '^- \[ \] N-' "$QUEUE" || true)
done_count=$(find "$RUN_DIR/.done-analyze" -maxdepth 1 -type f ! -name '*.stdout' 2>/dev/null | wc -l | tr -d ' ')
echo "[analyze] queue: $total nominations ($done_count already done)" >&2

idx=0
failures=0
while IFS= read -r line; do
	if [[ ! "$line" =~ ^-\ \[\ \]\ (N-[A-Za-z0-9_-]+)\ \|\ ([^|]+)\ \|\ ([^|]+)\ \| ]]; then
		continue
	fi
	idx=$((idx + 1))
	if (((idx - 1) % WORKER_COUNT != WORKER_INDEX)); then
		continue
	fi
	nom_id="${BASH_REMATCH[1]}"
	candidate_id="${line##* | candidate: }"
	if [[ "$candidate_id" == "$line" ]]; then
		candidate_id="$nom_id"
	fi
	done="$RUN_DIR/.done-analyze/${nom_id}"
	finding_id="F-${nom_id#N-}"
	finding_path="$RUN_DIR/findings/${finding_id}.md"
	evidence_file="$RUN_DIR/bundles/${nom_id}.json"
	if [[ ! -f "$evidence_file" ]]; then
		evidence_file="$RUN_DIR/slices/${nom_id}.json"
	fi
	if [[ ! -f "$evidence_file" ]]; then
		echo "[analyze] $idx/$total $nom_id … FAIL (no evidence bundle)" >&2
		failures=$((failures + 1))
		continue
	fi
	item_fingerprint="$(aics_item_fingerprint "$line" "$PROMPT" "$evidence_file")"
	marker_fingerprint=""
	if [[ -f "$done" ]]; then
		marker_fingerprint="$(cat "$done")"
	fi
	if [[ -f "$finding_path" && "$marker_fingerprint" == "$item_fingerprint" ]]; then
		echo "[analyze] $idx/$total $nom_id … skip (unchanged review input)" >&2
		continue
	fi
	rm -f "$done" "$finding_path"
	printf '[analyze] %d/%d %s … ' "$idx" "$total" "$nom_id" >&2
	iter_log="$RUN_DIR/.done-analyze/${nom_id}.stdout"
	start_ts=$(date +%s)
	cache_hit=0
	if aics_model_cache_restore analysis "$item_fingerprint" "$iter_log"; then
		cache_hit=1
	elif ! render_prompt "$line" "$evidence_file" "$finding_id" | aics_invoke_llm >"$iter_log"; then
		echo "FAIL (llm error)" >&2
		failures=$((failures + 1))
		continue
	fi
	if ! write_finding_from_stdout "$iter_log" "$finding_path" "$candidate_id"; then
		elapsed=$(($(date +%s) - start_ts))
		echo "FAIL no block (${elapsed}s)" >&2
		failures=$((failures + 1))
		continue
	fi
	if [[ "$cache_hit" -eq 0 ]]; then
		aics_model_cache_publish analysis "$item_fingerprint" "$iter_log"
	fi
	status=$(grep -E '^status:' "$finding_path" | head -1 | awk '{print $2}')
	elapsed=$(($(date +%s) - start_ts))
	echo "ok → ${status:-unknown} (${elapsed}s)" >&2
	printf '%s\n' "$item_fingerprint" >"$done"
done <"$QUEUE"
if [[ "$failures" -ne 0 ]]; then
	echo "[analyze] incomplete: $failures required nomination(s) failed" >&2
	exit 1
fi
echo "[analyze] done" >&2
