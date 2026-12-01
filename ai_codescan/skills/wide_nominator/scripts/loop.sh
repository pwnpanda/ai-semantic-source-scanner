#!/usr/bin/env bash
# Drive source-file batches through the wide-nominator skill.
set -euo pipefail

RUN_DIR="${AI_CODESCAN_RUN_DIR:?missing AI_CODESCAN_RUN_DIR}"
SKILL_DIR="${AI_CODESCAN_SKILL_DIR:?missing AI_CODESCAN_SKILL_DIR}"
LLM_CMD="${AI_CODESCAN_LLM_CMD:-}"
PYTHON_BIN="${AI_CODESCAN_PYTHON:-python3}"
QUEUE="$RUN_DIR/queue.jsonl"
NOMS="$RUN_DIR/nominations.md"
PROMPT="$SKILL_DIR/prompts/nominator.md"
REPO_MD="$RUN_DIR/inputs/repo.md"
ENTRY_MD="$RUN_DIR/inputs/entrypoints.md"
SOURCE_ROOT="${AI_CODESCAN_SOURCE_ROOT:-$RUN_DIR/../../source}"
BATCH_DIR="$RUN_DIR/nomination_batches"
ITEM_DIR="$RUN_DIR/nomination_items"
DONE_DIR="$RUN_DIR/.done"
PARSE_RETRIES="${AI_CODESCAN_NOMINATION_PARSE_RETRIES:-2}"

[[ -f "$QUEUE" ]] || {
	echo "no queue at $QUEUE" >&2
	exit 1
}
[[ -d "$BATCH_DIR" ]] || {
	echo "no nomination batches at $BATCH_DIR" >&2
	exit 1
}
[[ -f "$NOMS" ]] || : >"$NOMS"

invoke_llm() {
	local prompt_file attempt delay rc retries
	prompt_file="$(mktemp)"
	cat - >"$prompt_file"
	delay="${AI_CODESCAN_LLM_RETRY_DELAY:-60}"
	retries="${AI_CODESCAN_LLM_RETRIES:-5}"
	rc=1
	for attempt in $(seq 1 "$retries"); do
		if [[ -n "$LLM_CMD" ]]; then
			"$LLM_CMD" <"$prompt_file" && rc=0
		else
			claude -p "$(cat "$prompt_file")" && rc=0
		fi
		[[ "$rc" -eq 0 ]] && break
		[[ "$attempt" -eq "$retries" ]] && break
		printf 'llm attempt %d failed; retrying in %ds … ' "$attempt" "$delay" >&2
		sleep "$delay"
		delay=$((delay * 2))
	done
	unlink "$prompt_file"
	return "$rc"
}

# Markdown backticks are literal prompt syntax.
# shellcheck disable=SC2016
render_prompt() {
	local pending_file="$1"
	cat "$PROMPT"
	printf '\n\n---\n\n## This iteration\n\n'
	printf 'Candidate batch JSON:\n\n```json\n'
	cat "$pending_file"
	printf '```\n\nReference paths (read-only):\n\n'
	printf -- '- Repo overview: `%s`\n' "$REPO_MD"
	printf -- '- Entrypoints: `%s`\n' "$ENTRY_MD"
	printf -- '- Source snapshot root: `%s`\n\n' "$SOURCE_ROOT"
	if [[ -f "$REPO_MD" ]]; then
		printf '## Embedded `repo.md`\n\n```markdown\n'
		cat "$REPO_MD"
		printf '\n```\n\n'
	fi
	if [[ -f "$ENTRY_MD" ]]; then
		printf '## Embedded `entrypoints.md`\n\n```markdown\n'
		cat "$ENTRY_MD"
		printf '\n```\n'
	fi
}

pending_count() {
	local batch_file="$1"
	local pending_file="$2"
	"$PYTHON_BIN" -m ai_codescan.nomination_batches pending \
		--batch "$batch_file" \
		--items-dir "$ITEM_DIR" \
		--output "$pending_file"
}

ingest_output() {
	local model_output="$1"
	local pending_file="$2"
	"$PYTHON_BIN" -m ai_codescan.nomination_batches ingest \
		--model-output "$model_output" \
		--pending "$pending_file" \
		--items-dir "$ITEM_DIR" \
		--done-dir "$DONE_DIR"
}

total=$(grep -cve '^[[:space:]]*$' "$QUEUE" || true)
mkdir -p "$DONE_DIR" "$ITEM_DIR"
done_count=$(
	find "$DONE_DIR" -maxdepth 1 -type f ! -name '*.stdout' ! -name '*.pending.json' |
		wc -l | tr -d ' '
)
batch_count=$(find "$BATCH_DIR" -maxdepth 1 -type f -name 'batch-*.json' | wc -l | tr -d ' ')
echo "[nominate] queue: $total candidates in $batch_count batches ($done_count done)" >&2

batch_index=0
failures=0
for batch_file in "$BATCH_DIR"/batch-*.json; do
	[[ -f "$batch_file" ]] || continue
	batch_index=$((batch_index + 1))
	batch_name="$(basename "$batch_file" .json)"
	pending_file="$DONE_DIR/${batch_name}.pending.json"
	remaining="$(pending_count "$batch_file" "$pending_file")"
	if [[ "$remaining" -eq 0 ]]; then
		echo "[nominate] batch $batch_index/$batch_count $batch_name … skip" >&2
		continue
	fi

	printf '[nominate] batch %d/%d %s (%d candidates) … ' \
		"$batch_index" "$batch_count" "$batch_name" "$remaining" >&2
	start_ts=$(date +%s)
	for parse_attempt in $(seq 1 "$PARSE_RETRIES"); do
		iter_log="$DONE_DIR/${batch_name}.attempt-${parse_attempt}.stdout"
		if render_prompt "$pending_file" | invoke_llm >"$iter_log"; then
			if ! ingest_output "$iter_log" "$pending_file" >/dev/null; then
				echo "invalid batch response; retrying missing candidates" >&2
			fi
		else
			echo "model call failed; retrying missing candidates" >&2
		fi
		remaining="$(pending_count "$batch_file" "$pending_file")"
		[[ "$remaining" -eq 0 ]] && break
	done
	elapsed=$(($(date +%s) - start_ts))
	if [[ "$remaining" -ne 0 ]]; then
		echo "FAIL $remaining missing (${elapsed}s)" >&2
		failures=$((failures + remaining))
		continue
	fi
	echo "ok (${elapsed}s)" >&2
done

if [[ "$failures" -ne 0 ]]; then
	echo "[nominate] incomplete: $failures required candidate(s) failed" >&2
	exit 1
fi

"$PYTHON_BIN" -m ai_codescan.nomination_batches render \
	--queue "$QUEUE" \
	--items-dir "$ITEM_DIR" \
	--output "$NOMS"
echo "[nominate] done" >&2
