#!/usr/bin/env bash
set -euo pipefail

aics_item_fingerprint() {
	local payload="$1"
	shift
	AICS_ITEM_PAYLOAD="$payload" "${PYTHON_BIN:-python3}" -c '
import hashlib
import os
import sys
from pathlib import Path

digest = hashlib.sha256()
transient_root = os.environ.get("AICS_TRANSIENT_ROOT", "").encode()

def stable(data):
    if transient_root:
        return data.replace(transient_root, b"<RUN_DIR>")
    return data

digest.update(stable(os.environ.get("AICS_LLM_CONTEXT", "").encode()))
digest.update(b"\0")
digest.update(stable(os.environ["AICS_ITEM_PAYLOAD"].encode()))
digest.update(b"\0")
for index, raw_path in enumerate(sys.argv[1:]):
    path = Path(raw_path)
    digest.update(str(index).encode())
    digest.update(b"\0")
    if path.is_file() and not path.is_symlink():
        digest.update(stable(path.read_bytes()))
    else:
        digest.update(b"missing")
    digest.update(b"\0")
print(digest.hexdigest())
' _ "$@"
}

aics_model_cache_restore() {
	local stage="$1"
	local fingerprint="$2"
	local output_path="$3"
	[[ -n "${AICS_MODEL_CACHE_DIR:-}" ]] || return 1
	"${PYTHON_BIN:-python3}" -m ai_codescan.model_completion_cache restore \
		--root "$AICS_MODEL_CACHE_DIR" \
		--stage "$stage" \
		--key "$fingerprint" \
		--path "$output_path"
}

aics_model_cache_publish() {
	local stage="$1"
	local fingerprint="$2"
	local input_path="$3"
	[[ -n "${AICS_MODEL_CACHE_DIR:-}" ]] || return 0
	"${PYTHON_BIN:-python3}" -m ai_codescan.model_completion_cache publish \
		--root "$AICS_MODEL_CACHE_DIR" \
		--stage "$stage" \
		--key "$fingerprint" \
		--path "$input_path"
}
