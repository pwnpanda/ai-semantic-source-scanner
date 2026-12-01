#!/usr/bin/env bash
# Shared model retry loop for concurrent skill workers.
set -euo pipefail

aics_invoke_llm() {
	local prompt_file attempt delay rc retries
	prompt_file="$(mktemp)"
	cat - >"$prompt_file"
	delay="${AI_CODESCAN_LLM_RETRY_DELAY:-60}"
	retries="${AI_CODESCAN_LLM_RETRIES:-5}"
	rc=1
	for attempt in $(seq 1 "$retries"); do
		"$PYTHON_BIN" -m ai_codescan.llm_retry wait --state "$RETRY_STATE"
		if [[ -n "$LLM_CMD" ]]; then
			"$LLM_CMD" <"$prompt_file" && rc=0
		else
			claude -p "$(cat "$prompt_file")" && rc=0
		fi
		[[ "$rc" -eq 0 ]] && break
		[[ "$attempt" -eq "$retries" ]] && break
		"$PYTHON_BIN" -m ai_codescan.llm_retry record \
			--state "$RETRY_STATE" --delay "$delay"
		printf 'llm attempt %d failed; retrying in %ds … ' "$attempt" "$delay" >&2
		delay=$((delay * 2))
	done
	unlink "$prompt_file"
	return "$rc"
}
