#!/usr/bin/env bash
# Runs unit tests under Miri, which reports undefined behaviour:
#
#   run-miri.sh <part>...
#   run-miri.sh all
#
# The parts are base, sha, hmac, xof, aes, records, cmac, ffi, ecc_p256,
# ecc_p384, ecc_ecdh, ecc_c and rsa. The `miri` job of
# `.github/workflows/ci.yml` runs each in a job of its own, and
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
  # - `tests::spincell_rebuilds_in_forked_child`,
  #   `tests::spincell_child_wipes_parent_contents`,
  #   `tests::exit_child_now_runs_no_exit_handler` and the four
  #   `tests::bounded_wait_` tests that wait for a child fork the process,
  #   which Miri cannot do.
  run -p oxicrypt-platform --features fault-injection --lib --run-ignored all -E "$(skip_exact \
    tests::spincell_rebuilds_in_forked_child \
    tests::spincell_child_wipes_parent_contents \
    tests::bounded_wait_reports_the_exit_code \
    tests::bounded_wait_kills_and_reaps_at_the_limit \
    tests::bounded_wait_reports_a_signal_it_did_not_send \
    tests::bounded_wait_reports_a_sigkill_it_did_not_send \
    tests::exit_child_now_runs_no_exit_handler)"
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
  # `implementation_self_tests_run_their_implementation`,
  # `implementation_self_tests_refuse_outside_the_started_states` and
  # `a_failed_self_test_leaves_its_implementation_untested` match: the
  # comparisons of each accelerated implementation with the portable
  # one, which need the processor's instructions as well, the counts of
  # what each self-test ran, the test of a refused self-test and that of a
  # failed one.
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
    implementation_self_tests_refuse_outside_the_started_states \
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
  #   runs each of its cases in a child process of its own, which the variable
  #   names, so the one value set here is none of them.
  # - `ecc::` and `rsa::verify_tests::` run in the parts `ecc_c` and `rsa`.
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

# The four parts of the elliptic curves. oxicrypt-ecdsa holds ECDSA and the
# ECDH primitive: its unit tests whose path starts with `p256_` are the part
# `ecc_p256`, those that start with `p384_` the part `ecc_p384`, and every other
# one, with the unit tests of oxicrypt-ecdh, the part `ecc_ecdh`. `ecc::` of
# oxicrypt-ffi, the C functions of both crates, is the part `ecc_c`. The test
# job runs every test and case of the first two crates, and the `c-integration`
# job those of the third.
#
# A multiplication takes about two minutes on P-256 under interpretation and
# five on P-384. So the tests of these parts make fewer of them under Miri, each
# as its body says and as its part lists.
#
# Each test runs in a Miri process of its own, with the variable that marks a
# child process set where a test asks for one, as in the part `ffi`. The seam of
# `fault-injection` replaces the seed path's draw, because Miri cannot execute
# the entropy source's counter reads. `testing-interfaces`, which the tests of
# oxicrypt-ecdh turn on in oxicrypt-ecdsa, is on in each run of its unit tests,
# but for the runs of one case.

part_ecc_p256() {
  # Skipped by name, nine tests, for the cost of their multiplications under
  # interpretation:
  # - `p256_ecdsa::tests::self_test_passes`, `self_test_needs_both_answers` and
  #   `each_known_answer_test_is_of_its_own_curve`, whose every self-test makes
  #   up to eight multiplications with those by the group order: the `kat_`
  #   tests sign and derive, and `public_api_gated_on_operational` verifies.
  # - `from_bytes_of_the_kat_scalar_derives_its_public_key_and_signs`,
  #   `generate_then_sign_and_verify_roundtrips` and
  #   `pairwise_consistency_rejects_a_foreign_public_key` of the same module:
  #   `keygen_output_is_pinned_for_a_fixed_stream` makes and tests a pair, and
  #   `sign_sha256_randomizes_across_calls` signs.
  # - `scalar_mul_by_zero_is_identity`, `scalar_mul_by_one_is_point` and
  #   `scalar_mul_by_n_minus_one_is_minus_g` of `p256_point::tests`: other tests
  #   there multiply by other scalars.
  #
  # With fewer multiplications under Miri:
  # - `p256_ecdsa::tests`: the module starts without the known-answer test.
  #   `derive_public_key_refuses_zero_n_and_above`, `verify_answers`: refusals.
  #   `validate_public_key_answers`: one valid key.
  #   `timed_operations_compute_on_the_reduced_input`: one product, every
  #   inversion. `public_api_gated_on_operational`: the verification.
  #   `a_rejected_nonce_sampler_leaves_the_module_operational` and the two tests
  #   of an `rbg_` strength: the known-answer pair in place of a generated one,
  #   and no `from_bytes` on it. `sign_sha256_randomizes_across_calls` and
  #   `keygen_output_is_pinned_for_a_fixed_stream`: up to the first
  #   verification or second derivation.
  # - `p256_point::tests`: `mul_by_order_is_the_identity`, `decoder_refusals` and
  #   `scalar_mul_matches_small_multiples`: one accepted point or multiple.
  #   `results_written_to_a_used_place`: a doubled point for the first one.
  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
    run -p oxicrypt-ecdsa --features fault-injection,testing-interfaces --lib \
    --run-ignored all -E "test(/^p256_/) and $(skip_exact \
    p256_ecdsa::tests::each_known_answer_test_is_of_its_own_curve \
    p256_ecdsa::tests::from_bytes_of_the_kat_scalar_derives_its_public_key_and_signs \
    p256_ecdsa::tests::generate_then_sign_and_verify_roundtrips \
    p256_ecdsa::tests::pairwise_consistency_rejects_a_foreign_public_key \
    p256_ecdsa::tests::self_test_needs_both_answers \
    p256_ecdsa::tests::self_test_passes \
    p256_point::tests::scalar_mul_by_n_minus_one_is_minus_g \
    p256_point::tests::scalar_mul_by_one_is_point \
    p256_point::tests::scalar_mul_by_zero_is_identity)"
  require p256_{ecdsa,field,keygen,point,scalar}::tests::
}

part_ecc_p384() {
  # Skipped by name, eight tests, for the cost of their multiplications under
  # interpretation:
  # - `p384_ecdsa::tests::self_test_passes` and `self_test_needs_both_answers`,
  #   whose every self-test makes up to eight multiplications with those by the
  #   group order, and `public_api_gated_on_operational` of the same module: the
  #   `kat_` tests sign and derive, and `ecc::tests::verify_codes_under_cnsa1` of
  #   the part `ecc_c` verifies.
  # - `generate_then_sign_and_verify_roundtrips` and
  #   `pairwise_consistency_rejects_a_foreign_public_key` of the same module: no
  #   ECDSA key of P-384 is generated under Miri.
  # - `scalar_mul_by_zero_is_identity`, `scalar_mul_by_one_is_point` and
  #   `scalar_mul_by_n_minus_one_is_minus_g` of `p384_point::tests`: other tests
  #   there multiply by other scalars.
  #
  # With fewer multiplications under Miri:
  # - `p384_ecdsa::tests`: the module starts without the known-answer test.
  #   `derive_public_key_refuses_zero_n_and_above`, `verify_answers`: refusals.
  #   `validate_public_key_answers`: one valid key.
  #   `timed_operations_compute_on_the_reduced_input`: one product, every
  #   inversion. `a_rejected_nonce_sampler_leaves_the_module_operational` and
  #   the two tests of an `rbg_` strength: the known-answer pair in place of a
  #   generated one, and no `from_bytes` on it.
  # - `p384_point::tests`: `mul_by_order_is_the_identity`, `decoder_refusals` and
  #   `scalar_mul_matches_small_multiples`: one accepted point or multiple.
  #   `results_written_to_a_used_place`: a doubled point for the first one.
  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
    run -p oxicrypt-ecdsa --features fault-injection,testing-interfaces --lib \
    --run-ignored all -E "test(/^p384_/) and $(skip_exact \
    p384_ecdsa::tests::generate_then_sign_and_verify_roundtrips \
    p384_ecdsa::tests::pairwise_consistency_rejects_a_foreign_public_key \
    p384_ecdsa::tests::public_api_gated_on_operational \
    p384_ecdsa::tests::self_test_needs_both_answers \
    p384_ecdsa::tests::self_test_passes \
    p384_point::tests::scalar_mul_by_n_minus_one_is_minus_g \
    p384_point::tests::scalar_mul_by_one_is_point \
    p384_point::tests::scalar_mul_by_zero_is_identity)"
  require p384_{ecdsa,field,keygen,point,scalar}::tests::
}

part_ecc_ecdh() {
  # The filter negates those of the parts `ecc_p256` and `ecc_p384`, so that a
  # new module of oxicrypt-ecdsa is in one of the three.
  #
  # Skipped by name in oxicrypt-ecdsa:
  # - Eight tests that run their cases in child processes. The loop below
  #   runs in place the cases that need no multiplication. Of the others, one,
  #   `no fault`, runs both known-answer tests, and the rest put the module in
  #   its error state after a key generation or a multiplication.
  # - `ecdh::tests::a_generated_pair_is_d_and_its_public_key` and
  #   `ecdh::tests::the_pairwise_test_compares_the_two_secrets`, for the cost of
  #   their multiplications under interpretation: the C functions, in the part
  #   `ecc_c`, generate and test a pair of each curve.
  # Skipped by name in oxicrypt-ecdh, for the same cost: `tests::rfc5903` and
  # `tests::shared_secret_wipes_on_drop`. The C functions call its services.
  #
  # With fewer multiplications under Miri:
  # - `wipe::tests::counted::scalar_copy_of_a_multiplication_is_wiped`: P-256.
  # - `ecdh::tests`: `rfc5903_in_both_directions`,
  #   `the_primitive_takes_private_keys_from_1_to_n_less_1`,
  #   `a_known_answer_test_reads_every_vector`,
  #   `counted::each_known_answer_test_is_of_its_own_curve` and
  #   `counted::shared_secret_wipes_on_drop`: one shared secret or one
  #   self-test, on P-256.
  #   `a_switch_of_the_seam_does_not_stay_armed`: the refusal, on both curves.
  #   `self_test_vectors_are_in_range`: the ranges.
  #   `counted::sixty_four_rejected_draws_are_wiped_and_returned_as_an_error`:
  #   no generation after it. Of the cases that the loop runs, those of an
  #   admitted curve, of the self-test state and of
  #   `key_is_wiped_on_every_return`: invalid peer keys.
  # - `oxicrypt-ecdh`: `self_test_vectors_are_in_range`: the ranges.
  #   `generator_error_wipes_and_stays_operational`: the error.
  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
    run -p oxicrypt-ecdsa -p oxicrypt-ecdh --features fault-injection --lib \
    --run-ignored all -E "(package(oxicrypt-ecdh) or not (test(/^p256_/) or test(/^p384_/))) and $(skip_exact \
    ecdh::key_is_wiped_on_every_return \
    ecdh::tests::a_failed_known_answer_test_fails_initialization \
    ecdh::tests::a_generated_pair_is_d_and_its_public_key \
    ecdh::tests::the_gate_comes_first_and_is_the_curves_own \
    ecdh::tests::the_pairwise_test_compares_the_two_secrets \
    ecdh::tests::the_testing_interface_answers_during_the_self_tests \
    ecdh::tests::counted::a_failed_conditional_test_wipes_the_pair_and_stops_the_module \
    ecdh::tests::counted::a_pair_is_refused_and_wiped_after_the_module_fails \
    ecdh::tests::counted::an_error_of_key_generation_precedes_the_final_state_check \
    ecdh::tests::counted::shared_secret_refused_after_error_state \
    tests::rfc5903 \
    tests::shared_secret_wipes_on_drop)"
  require ecdh::tests:: signed_digits::tests:: wipe::tests:: tests::
  # A line below names a test and the case it runs in place.
  local name case
  while IFS='|' read -r name case; do
    OXICRYPT_ECDH_CASE="$case" MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_ECDH_CASE \
      run -p oxicrypt-ecdsa --features fault-injection --lib -E "test(=$name)" </dev/null
    require_count 1
  done <<'RUNS'
ecdh::key_is_wiped_on_every_return|a valid and an invalid peer key
ecdh::key_is_wiped_on_every_return|a refusing profile
ecdh::key_is_wiped_on_every_return|the error state
ecdh::tests::counted::an_error_of_key_generation_precedes_the_final_state_check|p256 generator
ecdh::tests::counted::an_error_of_key_generation_precedes_the_final_state_check|p384 generator
ecdh::tests::counted::shared_secret_refused_after_error_state|p256 invalid
ecdh::tests::counted::shared_secret_refused_after_error_state|p384 invalid
ecdh::tests::counted::shared_secret_refused_after_error_state|p256 internal invalid
ecdh::tests::counted::shared_secret_refused_after_error_state|p384 internal invalid
ecdh::tests::the_gate_comes_first_and_is_the_curves_own|cnsa 1.0
ecdh::tests::the_gate_comes_first_and_is_the_curves_own|cnsa 2.0
ecdh::tests::the_gate_comes_first_and_is_the_curves_own|cnsa 2.0 in the error state
ecdh::tests::the_testing_interface_answers_during_the_self_tests|both curves
RUNS
}

part_ecc_c() {
  # Skipped by name:
  # - `ecc::tests::c_verify_gives_no_verdict_after_error_state` and
  #   `ecc::ecdh_tests::faults::ecdh_shared_secret_refused_after_error_state`,
  #   whose cases all end in the error state.
  # - `ecc::tests::verify_reads_the_whole_message`, for its cost under
  #   interpretation: it hashes 16 MB eight times.
  # - The tests with named cases, which the loop below runs, but for those
  #   that end in the error state.
  #
  # No test here calls the C functions that generate an ECDSA key, sign with
  # one, copy out its public key or free it, `oxi_ecdsa_*_private_key_*`. The
  # reason is the cost under interpretation of the key generation that every
  # handle of theirs comes from.
  #
  # With fewer multiplications under Miri:
  # - `ecc::tests`: a constant key and constant signatures.
  #   `ecc::verify_codes`: the refusals of a key, a pointer or a length, and on
  #   P-256 one failed signature and the empty message.
  #   `verify_codes_under_cnsa1`: one verification.
  # - `ecc::ecdh_tests`: handles with no key where the call does not read
  #   it. `ecdh_handles_agree`: one P-384 key, agreed with its own public key
  #   from one handle and freed in another.
  #   `ecdh_generate_refuses_pointers_and_ranges_first`,
  #   `ecdh_generate_refused_at_a_copy` and
  #   `faults::ecdh_every_end_of_a_handle_wipes_the_key`: P-256.
  #   `ecdh_handle_is_consumed`,
  #   `ecdh_generate_walks_the_order_of_checks`, `ecdh_p384_under_cnsa1`,
  #   `ecdh_p384_under_migration` and `faults::ecdh_generate_failures`: the
  #   refusals.
  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
    run -p oxicrypt-ffi --features fault-injection --lib \
    --run-ignored all -E "test(/^ecc::/) and $(skip_exact \
    ecc::deprecated_functions_refuse \
    ecc::tests::c_verify_gives_no_verdict_after_error_state \
    ecc::tests::verify_reads_the_whole_message \
    ecc::ecdh_tests::ecdh_handle_is_consumed \
    ecc::ecdh_tests::ecdh_handle_of_another_kind_is_left_alone \
    ecc::ecdh_tests::ecdh_generate_walks_the_order_of_checks \
    ecc::ecdh_tests::faults::ecdh_generate_failures \
    ecc::ecdh_tests::faults::ecdh_generate_without_memory \
    ecc::ecdh_tests::faults::ecdh_shared_secret_refused_after_error_state)"
  require 'ecc::verify_codes$' ecc::tests:: ecc::ecdh_tests::ecdh_ \
    'ecc::ecdh_tests::faults::ecdh_every_end_of_a_handle_wipes_the_key$'
  # A line below names a test and the case it runs in place.
  local name case
  while IFS='|' read -r name case; do
    OXICRYPT_STATE_GUARD_CHILD="$case" MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
      run -p oxicrypt-ffi --features fault-injection --lib -E "test(=$name)" </dev/null
    require_count 1
  done <<'RUNS'
ecc::deprecated_functions_refuse|Unrestricted
ecc::deprecated_functions_refuse|Cnsa1
ecc::deprecated_functions_refuse|Cnsa2
ecc::deprecated_functions_refuse|Migration
ecc::ecdh_tests::ecdh_handle_is_consumed|unrestricted
ecc::ecdh_tests::ecdh_handle_is_consumed|refusing profile
ecc::ecdh_tests::ecdh_handle_of_another_kind_is_left_alone|unrestricted
ecc::ecdh_tests::ecdh_generate_walks_the_order_of_checks|unrestricted
ecc::ecdh_tests::ecdh_generate_walks_the_order_of_checks|cnsa1
ecc::ecdh_tests::faults::ecdh_generate_failures|P-256: rejected draws
ecc::ecdh_tests::faults::ecdh_generate_failures|P-256: reseed busy
ecc::ecdh_tests::faults::ecdh_generate_failures|P-384: rejected draws
ecc::ecdh_tests::faults::ecdh_generate_failures|P-384: reseed busy
ecc::ecdh_tests::faults::ecdh_generate_without_memory|unrestricted
ecc::ecdh_tests::faults::ecdh_generate_without_memory|cnsa1
RUNS
}

part_rsa() {
  # The tests of oxicrypt-rsa whose path holds `verify`, and
  # `rsa::verify_tests::` of oxicrypt-ffi, the C verification functions.
  #
  # Skipped by name in oxicrypt-rsa:
  # - Nine tests that generate a key: the four of `rsa3072::tests` and the
  #   four of `rsa4096::tests`, and `tests::generate_then_pss_sign_and_verify`.
  # - `tests::sign_then_verify_roundtrips_for_multiple_messages`,
  #   `tests::pss_sign_verify_roundtrips_across_salts_and_messages` and
  #   `tests::private_key_sign_pss_then_public_verify`, for the cost of a
  #   private-key operation under interpretation.
  # - The four `state_check` tests, whose cases run in child processes and
  #   all end in the error state.
  # - The four other tests that run their cases in child processes. The loop
  #   below runs every case of theirs in place.
  # Skipped by name in oxicrypt-ffi:
  # - `c_verify_gives_no_verdict_after_error_state`, whose cases all end in
  #   the error state.
  # - `verify_reads_the_whole_message`, for its cost under interpretation: it
  #   hashes 16 MB 54 times.
  # - `verify_codes_under_a_refusing_profile`, whose cases the second loop
  #   runs.
  # The test job runs every test and case of the first crate, and the
  # `c-integration` job those of the second.
  #
  # A verification takes a minute or more under interpretation. So these
  # tests make fewer of them under Miri, each as its body says:
  # - `verify::tests`: one signature of each scheme, at 3072 bits.
  #   `verify_accepts_a_signature_of_the_message_only`: it and another
  #   message. `verify_accepts_e_from_65537`, `verify_refuses_short_modulus`,
  #   `verify_refuses_signature_not_below_n`: every refusal, and one input
  #   that is computed. `verify_refuses_message_longer_than_the_hash_accepts`
  #   and `internal_functions_have_the_state_gate_alone`: one hash for the
  #   inputs that are computed. `internal_functions_answer_as_the_services`:
  #   the scheme and the hash of each signature alone.
  # - `verify::kats`: each self-test once, and one changed bit.
  # - `verify::encoding`: the encodings are read directly in place of a
  #   signature. `whole_messages_are_hashed`: up to 257 bytes.
  #   `every_byte_of_the_encoding_counts` and
  #   `every_bit_of_the_pss_padding_counts`: bytes at a distance.
  # - `verify::profile`: an exponent the module refuses in place of a
  #   mismatch, and the signatures of 3072 bits.
  # - `rsa::verify_tests` of oxicrypt-ffi: every refusal. Of the calls that
  #   are computed, `verify_codes`: the valid signatures and an empty message
  #   at 2048 bits. `verify_needs_the_scheme_and_the_hash`: SHA-384 at 3072
  #   and 4096 bits. `verify_reads_all_of_e`: one.
  #   `verify_codes_under_a_refusing_profile` and
  #   `c_verify_refuses_message_longer_than_the_hash_accepts`: none.
  #
  # The tests of oxicrypt-ffi take their signatures from the vendored NIST
  # files, which Miri's isolation refuses, so those runs turn it off. That
  # also passes the variables on.
  run -p oxicrypt-rsa --features fault-injection --lib --run-ignored all -E "test(verify) and $(skip_exact \
    rsa3072::tests::pkcs1_v15_sign_verify_roundtrip \
    rsa3072::tests::pkcs1_v15_verify_rejects_tampered_sig \
    rsa3072::tests::pss_sign_verify_roundtrip \
    rsa3072::tests::pss_verify_rejects_wrong_msg \
    rsa4096::tests::pkcs1_v15_sign_verify_roundtrip \
    rsa4096::tests::pkcs1_v15_verify_rejects_tampered_sig \
    rsa4096::tests::pss_sign_verify_roundtrip \
    rsa4096::tests::pss_verify_rejects_wrong_msg \
    tests::generate_then_pss_sign_and_verify \
    tests::private_key_sign_pss_then_public_verify \
    tests::pss_sign_verify_roundtrips_across_salts_and_messages \
    tests::sign_then_verify_roundtrips_for_multiple_messages \
    verify::profile::each_profile_admits_its_services \
    verify::profile::sha384_verifies_under_cnsa1 \
    verify::tests::internal_functions_have_the_state_gate_alone \
    verify::tests::internal_state_check_holds_for_every_hash \
    verify::tests::internal_state_check_precedes_the_verdict \
    verify::tests::verify_gate_precedes_the_inputs \
    verify::tests::verify_state_check_holds_for_every_hash \
    verify::tests::verify_state_check_precedes_the_verdict)"
  require verify::encoding:: verify::kats:: verify::tests::
  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-disable-isolation \
    run -p oxicrypt-ffi --features fault-injection --lib --run-ignored all \
    -E "test(/^rsa::verify_tests::/) and $(skip_exact \
    rsa::verify_tests::c_verify_gives_no_verdict_after_error_state \
    rsa::verify_tests::verify_codes_under_a_refusing_profile \
    rsa::verify_tests::verify_reads_the_whole_message)"
  require 'rsa::verify_tests::verify_codes$'
  # A line below names a test and the case it runs in place.
  local name case
  while IFS='|' read -r name case; do
    OXICRYPT_RSA_VERIFY_CASE="$case" MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_RSA_VERIFY_CASE \
      run -p oxicrypt-rsa --features fault-injection --lib -E "test(=verify::$name)" </dev/null
    require_count 1
  done <<'RUNS'
profile::each_profile_admits_its_services|Unrestricted
profile::each_profile_admits_its_services|CNSA 1.0
profile::each_profile_admits_its_services|CNSA 2.0
profile::each_profile_admits_its_services|Migration
profile::sha384_verifies_under_cnsa1|CNSA 1.0
tests::internal_functions_have_the_state_gate_alone|once
tests::verify_gate_precedes_the_inputs|once
RUNS
  for case in Cnsa1 Cnsa2 Migration; do
    OXICRYPT_STATE_GUARD_CHILD="$case" MIRIFLAGS=-Zmiri-disable-isolation \
      run -p oxicrypt-ffi --features fault-injection --lib \
      -E 'test(=rsa::verify_tests::verify_codes_under_a_refusing_profile)'
    require_count 1
  done
}

every=(base sha hmac xof aes records cmac ffi ecc_p256 ecc_p384 ecc_ecdh ecc_c rsa)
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
