#!/usr/bin/env bash
# Runs unit tests under Miri, which reports undefined behaviour:
#
#   run-miri.sh <part>...
#   run-miri.sh all
#
# The parts are base, sha, hmac, xof, aes, records, cmac and ffi. The `miri`
# job of `.github/workflows/ci.yml` runs each in a job of its own, and
# `scripts/gate-scope.sh` prints the parts a change needs as `miri=`. No
# argument is a usage error, so an empty list from it never means every part.
#
# nextest starts a Miri process for each test and runs as many at once as
# there are cores, where `cargo miri test` interprets every test on one. It
# fails when a test fails or leaks memory, and when no test is selected.
#
# Needs the nightly toolchain with its `miri` component, and cargo-nextest.
#
# Exit codes: 0 every test of the parts passed, 2 a usage error, 1 a required
# test did not run, and nextest's own code when a test failed.
set -euo pipefail

me="run-miri.sh"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
log="$(mktemp)"
trap 'rm -f -- "$log"' EXIT

run() {
  cargo +nightly miri nextest run --no-fail-fast --no-tests=fail --ignore-default-filter \
    --color never "$@" 2>&1 | tee "$log"
}

# Refuses the last run unless a test whose path matches each pattern passed.
require() {
  local pattern
  for pattern in "$@"; do
    grep -Eq "PASS \[.*\] .* oxicrypt-[a-z0-9-]+ $pattern" "$log" \
      || { echo "$me: no test matching $pattern passed under Miri" >&2; exit 1; }
  done
}

# Refuses the last run unless exactly $1 tests passed.
require_count() {
  grep -Eq "Summary \[.*\] +$1 tests? run: $1 passed" "$log" \
    || { echo "$me: the run did not pass its $1 tests" >&2; exit 1; }
}

# The nextest filter for every test but those whose path contains an argument.
skip() {
  local name filter="all()"
  for name in "$@"; do filter="$filter and not test($name)"; done
  echo "$filter"
}

# The same for tests whose whole path is an argument.
skip_exact() {
  local name filter="all()"
  for name in "$@"; do filter="$filter and not test(=$name)"; done
  echo "$filter"
}

part_base() {
  # Every unit test of oxicrypt-platform, including those marked
  # `cfg_attr(miri, ignore)`, which the skips below name. Skipped, each
  # of which runs in the test job:
  # - `tests::spincell_rebuilds_in_forked_child` and
  #   `tests::spincell_child_wipes_parent_contents` fork the process,
  #   which Miri cannot do.
  run -p oxicrypt-platform --features fault-injection --lib --run-ignored all -E "$(skip_exact \
    tests::spincell_rebuilds_in_forked_child \
    tests::spincell_child_wipes_parent_contents)"
  # Every unit test of oxicrypt-zeroize.
  run -p oxicrypt-zeroize --lib
  # The unit tests of the acceleration setting, of the implementation
  # status, over a list built in the test, and of the comparison of byte
  # strings. The integration tests of all three start a child process,
  # which Miri cannot do; the test job runs them.
  run -p oxicrypt-module --lib \
    -E 'test(tests::acceleration_) or test(tests::implementation_status_) or test(ct_eq)'
  require '.*tests::acceleration_' '.*tests::implementation_status_' '.*ct_eq'
  # The accelerated crates: for each implementation the probe over recorded
  # register words, one known answer, or for the permutation a comparison
  # with the portable one, and the zeroization of the working values. Miri
  # interprets the accelerated instructions when the build enables their
  # target features, and not CPUID, so these tests take the features of the
  # build for the answer of the probe. The other tests run in the test and
  # `accelerated` jobs. A line below names a crate and the known-answer test
  # of each of its implementations; each implementation has the tests of
  # the first two names in the filter as well, and the count holds both.
  local crate names answer filter
  while read -r crate names; do
    read -ra answers <<<"$names"
    filter="test(probe_decisions_match_recorded_words) or test(working_values_are_wiped)"
    for answer in "${answers[@]}"; do filter="$filter or test($answer)"; done
    RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+sha,+ssse3,+sse4.1,+avx2,+aes,+pclmulqdq" \
      run -p "$crate" --lib -E "$filter" </dev/null
    require_count "$(( ${#answers[@]} * 3 ))"
  done <<'RUNS'
oxicrypt-sha-accel kat_abc_matches_nist_example
oxicrypt-keccak-accel x4_matches_the_portable_permutation
oxicrypt-aes-accel kat_appendix_b_matches_fips_197 kat_case_2_matches_the_gcm_paper
RUNS
}

part_sha() {
  # Every unit test of oxicrypt-sha. The skipped tests, matched by their
  # whole names, run in the test job: the last reads the vendored NIST
  # files, which Miri's isolation refuses, and the others start a child
  # process, which Miri cannot do.
  run -p oxicrypt-sha --lib -E "$(skip_exact \
    implementations::tests::a_failed_self_test_leaves_its_implementation_untested \
    implementations::tests::implementation_self_tests_refuse_outside_the_started_states \
    implementations::tests::implementation_self_tests_run_their_implementation \
    keccak::tests::sponge_phases \
    sha1::tests::length_bound_refuses_without_digest \
    sha256::accel_oracle_tests::accel_and_portable_digests_agree_across_block_boundaries \
    sha256::accel_oracle_tests::accel_compression_matches_portable_state_for_state \
    sha256::accel_oracle_tests::streaming_matches_one_shot_under_accel_dispatch \
    sha256::tests::length_bound_refuses_without_digest \
    sha512::tests::length_bound_refuses_without_digest \
    tests::final_state_check \
    tests::sponge_absorb_refuses_before_initialization_and_unverified \
    tests::token_forms_read_no_state \
    tests::cast_constants_are_the_generated_vectors)"
}

part_hmac() {
  # Every unit test of oxicrypt-hmac. The skipped tests, matched by their
  # whole names, run in the test job: the first two start a child process,
  # which Miri cannot do, and the other two read the vector files, which
  # Miri's isolation refuses.
  run -p oxicrypt-hmac --lib -E "$(skip_exact \
    tests::final_state_check \
    tests::module_failure_while_keying_is_reported \
    tests::cast_constants_are_the_generated_vectors \
    tests::new_internal_takes_any_key_length)"
}

part_xof() {
  # Every unit test of oxicrypt-xof. The skipped tests, matched by their
  # whole names, run in the test job: the last reads the vendored NIST
  # files, which Miri's isolation refuses, and the others start a child
  # process, which Miri cannot do.
  run -p oxicrypt-xof --lib -E "$(skip_exact \
    output_tests::hidden_forms_enter_error_state \
    output_tests::parallelhash_zeroizes_its_block_buffer \
    output_tests::final_state_check \
    output_tests::squeeze_returns_during_the_self_tests \
    shake_tests::shake_phases \
    shake_tests::zero_length_squeeze \
    shake_tests::final_state_check_of_the_reader_and_into_forms \
    shake_tests::cast_constants_are_the_generated_vectors)"
}

part_aes() {
  # `testing-interfaces` builds the module as the ACVP tests do, with the
  # ECB and raw functions public.
  # The TLS record key tests, which the patterns `tls13_`, `tls12_` and
  # `record_key` match, are the part `records`.
  # `xts_cavp`, `xts_acvp_stealing` and `kats_xts_are_the_vendored_cases`
  # are skipped because they read the vendored NIST files, which Miri's
  # isolation refuses, and `xts_longest_data_unit` for its cost under
  # interpretation, about 3,000,000 block operations. The XTS code they
  # drive runs under Miri in `xts_data_unit_number` and
  # `xts_data_unit_length`. `xts_profiles` and
  # `xts_data_unit_length_before_cipher` start a child process, as do
  # the next seven. All six run in the test job.
  # The next seven skipped tests run their bodies through
  # `test_support::isolated`, which re-executes the test binary as a
  # child process; Miri cannot spawn a process and aborts the run. They
  # run in the test job. So do the tests that the patterns `accel_oracle`,
  # `implementation_self_tests_run_their_implementation` and
  # `a_failed_self_test_leaves_its_implementation_untested` match: the
  # comparisons of each accelerated implementation with the portable
  # one, which need the processor's instructions as well, the counts of
  # what each self-test ran, and the test of a failed self-test.
  # `record_services_are_refused_in_a_self_test`,
  # `profile_refusals_name_the_service`, `module_state_is_read_first` and
  # `opens_check_the_profile_in_its_place` start a child process too, and
  # an attribute of their own ignores them under Miri. One ignores
  # `gcm_long_message` too, which reads a vector file. The other
  # callers of `isolated` are behind `fault-injection` and compiled out of
  # this part. The self-tests of the portable implementations run here,
  # over a changed first and last byte of their expected values.
  # `ccm_aad_length_encoding_boundary` is skipped for its cost under
  # interpretation: each of its two cases puts about 65 KB of associated
  # data, some 4,100 AES blocks, through the CBC-MAC three times (its own
  # reference computation, the seal and the open), about 24,000 block
  # operations in all. The CCM formatting and CBC-MAC it exercises run
  # under Miri in this module's other CCM tests, `ccm_invocation_accounting`
  # among them, and the encoding of the length at each boundary in
  # `ccm_aad_length_prefix`. The round trip is checked by the test job.
  # `ccm_substitute_nonce_never_verifies_long_payload` is skipped for its
  # cost under interpretation: it seals 65,536 bytes and opens them
  # twice, about 28,700 block operations in all. The same assertions on a
  # 20-byte payload run under Miri in
  # `ccm_substitute_nonce_never_verifies`, and the long payload is checked
  # by the test job.
  # `ccm_decrypt_one_error_for_all_invalid_inputs_long_payload` is skipped
  # for its cost under interpretation: it opens 65,536 bytes, about 8,200
  # block operations. The other invalid inputs run under Miri in
  # `ccm_decrypt_one_error_for_all_invalid_inputs`, and the long payload
  # is checked by the test job.
  # `ccm_invocation_accounting_long_aad` is skipped for its cost under
  # interpretation: four passes over 0xFF00 bytes of associated data,
  # about 16,300 block operations in all. The other lengths run under
  # Miri in `ccm_invocation_accounting`, and the long associated data is
  # checked by the test job.
  # `kwp_length_limits` runs in part: its calls of the four public KWP
  # functions on inputs up to 2^32 + 8 bytes are compiled out under Miri,
  # which would allocate the whole input. The length functions they call
  # run under Miri at the same limits, and the test job makes the calls.
  run -p oxicrypt-aes --features testing-interfaces --lib -E "$(skip \
    xts_cavp \
    xts_acvp_stealing \
    kats_xts_are_the_vendored_cases \
    xts_longest_data_unit \
    xts_profiles \
    xts_data_unit_length_before_cipher \
    all_kats_pass \
    forbidden_mode_refused_under_cnsa_profile \
    held_token_refused_after_error_state \
    kw_unwrap_fail_leaves_buffer_wiped \
    set_key_states_profile_refused \
    set_key_states_module_failed \
    ecb_key_self_test_admission \
    ccm_aad_length_encoding_boundary \
    ccm_substitute_nonce_never_verifies_long_payload \
    ccm_decrypt_one_error_for_all_invalid_inputs_long_payload \
    ccm_invocation_accounting_long_aad \
    accel_oracle \
    implementation_self_tests_run_their_implementation \
    a_failed_self_test_leaves_its_implementation_untested \
    tls13_ \
    tls12_ \
    record_key)"
}

part_records() {
  # The TLS record key tests of oxicrypt-aes. The six skipped tests run
  # their bodies through `test_support::isolated`, which starts a child
  # process, as in the part `aes`. They compile only with
  # `fault-injection`, and run in the `c-integration` job. An attribute of
  # its own ignores each test that is too long to interpret or that reads
  # a vector file, and says which. Those run in the test job. The attribute
  # also ignores three tests that start a child process:
  # `records_left_answers_in_every_module_state`, which runs in the test
  # job, and `tls13_skipping_open_module_failure_state` and
  # `tls13_seal_refusals_call_no_cipher`, which run in the `c-integration`
  # job.
  run -p oxicrypt-aes --features fault-injection --lib -E "(test(tls13_) or test(tls12_) or test(record_key)) and $(skip \
    record_key_self_tests \
    record_key_failed_opens \
    record_key_limit \
    record_key_wipes \
    tls12_length_refusals_call_no_cipher \
    tls13_open_length_refusals_call_no_cipher)"
  require '.*tls13_' '.*tls12_' '.*record_key'
}

part_cmac() {
  # The two skipped tests run their bodies through the crate's own
  # `test_support::isolated`, which starts a child process, as in the
  # part `aes`. `profile_refusals_name_the_service`,
  # `module_state_is_read_first` and
  # `cmac_verify_reads_the_module_state_first` start one too, and an
  # attribute of their own ignores them under Miri. All five run in the
  # test job. The other seven callers are behind `fault-injection` and
  # compiled out of this part.
  run -p oxicrypt-cmac --features testing-interfaces --lib -E "$(skip \
    all_kats_pass \
    forbidden_mode_refused_under_cnsa_profile)"
}

part_ffi() {
  # The AES, DRBG, hash, comparison and module-setting unit tests of
  # oxicrypt-ffi, `aes::tests::`, `aes::record_tests::`, `rbg::tests::`,
  # `drbg::tests::`, `hash::tests::`, `secret_eq::tests::` and
  # `settings_tests::`. Many run alone in a child process of the test
  # binary, through `in_own_process`; Miri cannot start a process. So each
  # test runs in a Miri process of its own, with the variable that marks
  # the child set, and its body runs in place as it would in the child.
  # `fault-injection` supplies the seam that replaces the seed path's draw,
  # because Miri cannot execute the entropy source's counter reads.
  # Skipped here. The `c-integration` job runs every test of the crate with
  # `fault-injection`, these among them:
  # - `rbg::tests::drbg_header_statements` and
  #   `rbg::tests::no_raw_output_copies` read the crate's source files,
  #   which Miri's isolation refuses. They run no unsafe code.
  # - `rbg::tests::inherited_handle_is_taken_over_by_one_thread`,
  #   `rbg::tests::label_index_knows_the_environment_row_label` and
  #   `rbg::tests::label_index_knows_the_reported_label` draw from the
  #   entropy source itself, whose counter reads Miri cannot execute.
  # - `aes::tests::ccm_open_unrepresentable_length_returns_22_charged_as_a_wrong_tag`
  #   is skipped for its cost under interpretation: it opens 65,536 bytes
  #   twice, about 16,400 block operations in all. The same assertions on
  #   20 bytes run under Miri in
  #   `aes::tests::ccm_open_bad_nonce_length_returns_22_charged_as_a_wrong_tag`.
  # - `aes::record_tests::tls_record_free_after_a_failure_or_a_fork` forks
  #   the process, which Miri cannot do.
  # - `aes::record_tests::tls_record_module_fails_during_a_call` runs each
  #   of its cases in a child process of its own, which the variable
  #   names, so the one value set here is none of them.
  # - `aes::record_tests::tls_record_ranges_cover_their_last_byte` leaves
  #   its handles to the end of the process, which Miri reports as leaks.
  # - `aes::record_tests::tls_record_refusals_are_those_of_the_rust_key`
  #   is skipped for its cost under interpretation: it seals and opens
  #   records of up to 16,384 bytes, on the handle and on the Rust key. The
  #   other tests of the module seal and open short records under Miri.
  # - The tests of `aes::fault_tests::` are not selected. They put every
  #   exported AES function through each refusal, and `aes::tests::` enters
  #   each of those functions under Miri.
  # - The tests of `hash::fault_tests::` are not selected. They repeat, at
  #   each refusal, the calls `hash::tests::` makes under Miri.
  # - `secret_eq::fault_tests::secret_eq_release_check` is not selected. It
  #   needs an operational module.
  # `hash::tests::hmac_key_bounds` runs here with a 65,536-byte key for
  # one of the seven HMACs, for its cost under interpretation.
  # Each module must have a test that passed, and so must each test required
  # by name: three whose faults only Miri reports, and those of
  # `secret_eq::tests::`. `--run-ignored all` keeps a test that is ignored
  # under Miri from being left out without a name here.
  local skipped='^(rbg::tests::(drbg_header_statements|no_raw_output_copies|inherited_handle_is_taken_over_by_one_thread|label_index_knows_the_environment_row_label|label_index_knows_the_reported_label)|aes::record_tests::(tls_record_free_after_a_failure_or_a_fork|tls_record_module_fails_during_a_call|tls_record_ranges_cover_their_last_byte|tls_record_refusals_are_those_of_the_rust_key)|aes::tests::ccm_open_unrepresentable_length_returns_22_charged_as_a_wrong_tag)$'
  local modules='^((aes|d?rbg|hash|secret_eq)::tests|aes::record_tests|settings_tests)::'
  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
    run -p oxicrypt-ffi --features fault-injection --lib --run-ignored all \
    -E "test(/$modules/) and not test(/$skipped/)"
  require aes::tests:: aes::record_tests:: rbg::tests:: drbg::tests:: hash::tests:: \
    settings_tests:: 'hash::tests::threads_share_a_handle$' \
    'hash::tests::hmac_verify_holds_its_handle$' 'aes::record_tests::tls_record_two_sealers$' \
    'secret_eq::tests::secret_eq_refuses_null_first$' \
    'secret_eq::tests::secret_eq_refuses_a_bad_range_before_the_state$' \
    'secret_eq::tests::secret_eq_refuses_before_the_module_is_operational$' \
    'secret_eq::tests::secret_eq_refuses_in_the_error_state$'
}

every=(base sha hmac xof aes records cmac ffi)
[ $# -gt 0 ] || { echo "usage: $me <part>... | all" >&2; exit 2; }
parts=("$@")
if [ "$*" = all ]; then parts=("${every[@]}"); fi
for part in "${parts[@]}"; do
  [[ " ${every[*]} " == *" $part "* ]] || { echo "$me: no such part: $part" >&2; exit 2; }
done
for part in "${parts[@]}"; do
  echo "== Miri: $part"
  "part_$part"
done
