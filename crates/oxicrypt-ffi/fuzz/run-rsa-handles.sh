#!/usr/bin/env bash
# Builds, signs and runs the rsa_handles fuzz target against the static
# library, as run-handles.sh describes.
#
#   run-rsa-handles.sh <dir> [libFuzzer argument ...]
#   run-rsa-handles.sh --coverage <dir>
#
# --coverage counts every RSA verification function include/oxicrypt.h
# declares.
set -euo pipefail

export OXI_FUZZ_SCRIPT=run-rsa-handles.sh
export OXI_FUZZ_TARGET=rsa_handles
export OXI_FUZZ_BUILD=fuzz-rsa
export OXI_FUZZ_FAMILY='RSA verification'
export OXI_FUZZ_FUNCTIONS='oxi_rsa_(?:pkcs1_v15|pss)_verify_[a-z0-9_]+'
# As for run-aes-handles.sh: a run starts at the full input length and from
# random bytes.
export OXI_FUZZ_OPTIONS='-len_control=0 -max_len=512'
export OXI_FUZZ_SEEDS=256
exec "$(dirname "$0")/run-handles.sh" "$@"
