#!/usr/bin/env bash
# Builds, signs and runs the hash_handles fuzz target against the static
# library, as run-handles.sh describes.
#
#   run-hash-handles.sh <dir> [libFuzzer argument ...]
#   run-hash-handles.sh --coverage <dir>
#
# --coverage counts every hash, HMAC and SHAKE function
# include/oxicrypt.h declares, the one-shot functions and those of the three
# handle types.
set -euo pipefail

export OXI_FUZZ_SCRIPT=run-hash-handles.sh
export OXI_FUZZ_TARGET=hash_handles
export OXI_FUZZ_BUILD=fuzz-hash
export OXI_FUZZ_FAMILY='hash, HMAC and SHAKE'
# The names of the hash-based and HMAC-based DRBG functions begin the same
# way, and do not match.
export OXI_FUZZ_FUNCTIONS='oxi_(?:hmac_)?sha[0-9][a-z0-9_]*|oxi_shake(?:128|256)(?:_new)?|oxi_(?:hash|hmac|shake)_(?:update|finalize|verify|squeeze|free)'
# As for run-aes-handles.sh: a run starts at the full input length and from
# random bytes.
export OXI_FUZZ_OPTIONS='-len_control=0 -max_len=512'
export OXI_FUZZ_SEEDS=256
exec "$(dirname "$0")/run-handles.sh" "$@"
