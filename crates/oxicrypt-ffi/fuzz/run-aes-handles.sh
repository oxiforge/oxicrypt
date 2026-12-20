#!/usr/bin/env bash
# Builds, signs and runs the aes_handles fuzz target against the static
# library, as run-handles.sh describes.
#
#   run-aes-handles.sh <dir> [libFuzzer argument ...]
#   run-aes-handles.sh --coverage <dir>
#
# --coverage counts every `oxi_aes_*` function include/oxicrypt.h declares.
set -euo pipefail

export OXI_FUZZ_SCRIPT=run-aes-handles.sh
export OXI_FUZZ_TARGET=aes_handles
export OXI_FUZZ_BUILD=fuzz-aes
export OXI_FUZZ_FAMILY=AES
export OXI_FUZZ_FUNCTIONS='oxi_aes_[a-z0-9_]+'
# A call takes about 15 bytes of input and the target makes up to 32. Left to
# grow the length itself, libFuzzer spends a short run on one or two calls.
export OXI_FUZZ_OPTIONS='-len_control=0 -max_len=512'
# The inputs libFuzzer makes from an empty corpus are mostly runs of one byte,
# which repeat a few choices of the decoder; random bytes reach them all.
export OXI_FUZZ_SEEDS=256
exec "$(dirname "$0")/run-handles.sh" "$@"
