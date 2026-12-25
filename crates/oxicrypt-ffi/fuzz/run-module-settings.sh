#!/usr/bin/env bash
# Builds, signs and runs the module_settings fuzz target against the static
# library, as run-handles.sh describes.
#
#   run-module-settings.sh <dir> [libFuzzer argument ...]
#   run-module-settings.sh --coverage <dir>
#
# --coverage counts the functions of include/oxicrypt.h that the target
# drives.
set -euo pipefail

export OXI_FUZZ_SCRIPT=run-module-settings.sh
export OXI_FUZZ_TARGET=module_settings
export OXI_FUZZ_BUILD=fuzz-settings
export OXI_FUZZ_FAMILY='module setting and comparison'
export OXI_FUZZ_FUNCTIONS='oxi_(?:init|init_accel|active_profile|active_acceleration|implementation_count|implementation_info|secret_eq)'
export OXI_FUZZ_OPTIONS='-len_control=0 -max_len=512'
# Random bytes reach every choice of the decoder from the first inputs.
export OXI_FUZZ_SEEDS=256
exec "$(dirname "$0")/run-handles.sh" "$@"
