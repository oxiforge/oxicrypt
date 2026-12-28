#!/usr/bin/env bash
# Runs the Kani proofs of the AES modes and the TLS records, of CMAC, of the C
# interface with its ECDH, ECDSA and RSA verification functions, of the
# module's acceleration setting and its comparison of byte strings, and of the
# hash functions, by
#
#   cargo kani -p <crate> --output-format terse
#
# for each crate of `expected` below, and fails unless each crate verifies
# exactly the harnesses listed for it. `cargo kani` itself succeeds on a
# crate that holds no harness, so a harness that was removed, renamed or
# compiled out fails here and not there.
#
# Usage: check-kani-proofs.sh [<crate>...]
#
# With no crate it checks every one. `expected` is the one list of the
# harnesses: a harness that is verified and not on it fails the check too, so
# that a new one is added to it. Kani runs on the host, where a `usize` has 64
# bits; each harness states its bound where it is written.
#
# Needs `cargo install --locked kani-verifier` and `cargo kani setup`.

set -euo pipefail

cd "$(dirname "$0")/.."
# Kani's compiler calls a function used only by `#[kani::stub]` unused, so a
# caller's `-D warnings` would stop the build.
unset RUSTFLAGS

# One "<crate> <harness>" per line.
expected='
oxicrypt-aes ccm::proofs::ccm_b0_decodes
oxicrypt-aes ccm::proofs::ccm_counter_block_decodes
oxicrypt-aes ccm::proofs::ccm_length_limits
oxicrypt-aes kw::proofs::kw_length_limits
oxicrypt-aes kw::proofs::kwp_check_is_algorithm_6_for_16_bytes
oxicrypt-aes kw::proofs::kwp_check_is_algorithm_6_for_24_bytes
oxicrypt-aes kw::proofs::kwp_check_is_algorithm_6_for_8_bytes
oxicrypt-aes kw::proofs::kwp_length_limits
oxicrypt-aes modes::proofs::cbc_length_limits
oxicrypt-aes modes::proofs::gcm_length_limits
oxicrypt-aes modes::proofs::inc128_is_its_definition
oxicrypt-aes modes::proofs::inc32_is_its_definition
oxicrypt-aes tls12_record::proofs::record_lengths_accept_exactly_the_stated
oxicrypt-aes tls12_record::proofs::tls12_nonce_and_aad_match_definition
oxicrypt-aes tls13_record::proofs::record_lengths_accept_exactly_the_stated
oxicrypt-aes tls13_record::proofs::tls13_nonce_is_iv_xor_sequence
oxicrypt-aes tls13_record::proofs::tls13_padding_scan_finds_last_nonzero
oxicrypt-aes xts::proofs::mul_alpha_is_its_definition
oxicrypt-aes xts::proofs::xts_length_limits
oxicrypt-cmac cmac::proofs::doubling_is_its_definition
oxicrypt-ffi aes::proofs::shares_byte_is_exactly_a_common_byte
oxicrypt-ffi aes::proofs::span_accepts_no_range_that_wraps
oxicrypt-ffi aes::proofs::write_all_refused_leaves_zero_or_untouched
oxicrypt-ffi ecc::proofs::ecc_span_checks_admit_only_valid_disjoint_ranges
oxicrypt-ffi ecc::proofs::ecdh_handle_check_refuses_every_other_header
oxicrypt-ffi hash::proofs::hash_header_refuses_every_other_header
oxicrypt-ffi hash::proofs::hash_span_checks_admit_only_valid_disjoint_ranges
oxicrypt-ffi proofs::ecdsa_verify_arguments_are_checked
oxicrypt-ffi proofs::implementation_info_writes_only_on_success
oxicrypt-ffi rbg::proofs::out_of_range_is_exactly_too_long_or_wrapping
oxicrypt-ffi rbg::proofs::write_out_writes_only_the_bytes_given
oxicrypt-ffi rsa::proofs::rsa_verify_arguments_are_checked
oxicrypt-module proofs::acceleration_decodes_every_byte
oxicrypt-module proofs::ct_eq_equals_slice_equality
oxicrypt-sha keccak::proofs::sponge_offsets_stay_in_rate
oxicrypt-sha proofs::sha2_counter_refuses_exactly_past_bound
oxicrypt-sha proofs::sha2_padding_stays_in_buffer
'

if [ "$#" -gt 0 ]; then
  crates=("$@")
else
  mapfile -t crates < <(awk 'NF { print $1 }' <<<"$expected" | sort -u)
fi

log="$(mktemp)"
trap 'rm -f -- "$log"' EXIT

status=0
for crate in "${crates[@]}"; do
  echo "== $crate"
  want="$(awk -v c="$crate" '$1 == c { print $2 }' <<<"$expected" | sort)"
  if [ -z "$want" ]; then
    echo "FAIL $crate: no harness is listed for it" >&2
    status=1
    continue
  fi
  if ! cargo kani -p "$crate" --output-format terse >"$log" 2>&1; then
    cat "$log" >&2
    echo "FAIL $crate: cargo kani failed" >&2
    status=1
    continue
  fi
  # A harness counts when the first verdict after its name is a success.
  verified="$(awk '
    /^Checking harness / { name = $3; sub(/\.\.\.$/, "", name) }
    /^VERIFICATION:- / { if ($0 == "VERIFICATION:- SUCCESSFUL" && name != "") print name; name = "" }
  ' "$log" | sort)"
  while IFS= read -r harness; do
    if grep -qxF -- "$harness" <<<"$verified"; then
      echo "verified $harness"
    else
      echo "FAIL $crate: $harness was not verified" >&2
      status=1
    fi
  done <<<"$want"
  while IFS= read -r harness; do
    [ -n "$harness" ] || continue
    grep -qxF -- "$harness" <<<"$want" \
      || { echo "FAIL $crate: $harness is not on the list of this script" >&2; status=1; }
  done <<<"$verified"
done

exit "$status"
