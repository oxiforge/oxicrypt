#!/usr/bin/env bash
# Builds, signs and runs the drbg_handles fuzz target against the static
# library, as run-handles.sh describes.
#
#   run-drbg-handles.sh <dir> [libFuzzer argument ...]
#   run-drbg-handles.sh --coverage <dir>
#
# --coverage counts every `oxi_drbg_*`, `_new_rbg` and typed-handle DRBG
# function include/oxicrypt.h declares.
set -euo pipefail

export OXI_FUZZ_SCRIPT=run-drbg-handles.sh
export OXI_FUZZ_TARGET=drbg_handles
export OXI_FUZZ_BUILD=fuzz-drbg
export OXI_FUZZ_FAMILY=DRBG
export OXI_FUZZ_FUNCTIONS='oxi_(?:drbg_[a-z0-9_]+|(?:hmac|hash|ctr)_drbg_[a-z0-9]+_[a-z0-9_]+)'
export OXI_FUZZ_OPTIONS=
exec "$(dirname "$0")/run-handles.sh" "$@"
