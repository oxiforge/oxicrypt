#!/usr/bin/env bash
# Builds, signs and runs the ecc_handles fuzz target against the static
# library, as run-handles.sh describes.
#
#   run-ecc-handles.sh <dir> [libFuzzer argument ...]
#   run-ecc-handles.sh --coverage <dir>
#
# --coverage counts every ECDH function include/oxicrypt.h declares, the
# retired ones among them, and the two ECDSA verification functions.
set -euo pipefail

export OXI_FUZZ_SCRIPT=run-ecc-handles.sh
export OXI_FUZZ_TARGET=ecc_handles
export OXI_FUZZ_BUILD=fuzz-ecc
export OXI_FUZZ_FAMILY='ECDH and ECDSA verification'
export OXI_FUZZ_FUNCTIONS='oxi_ecdh_[a-z0-9_]+|oxi_ecdsa_p(?:256|384)_verify'
# As for run-aes-handles.sh: a run starts at the full input length and from
# random bytes.
export OXI_FUZZ_OPTIONS='-len_control=0 -max_len=512'
export OXI_FUZZ_SEEDS=256
exec "$(dirname "$0")/run-handles.sh" "$@"
