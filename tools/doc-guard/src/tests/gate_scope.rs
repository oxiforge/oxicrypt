//! The parts of `scripts/run-miri.sh`: that the `miri` job of `ci.yml` runs
//! each, that a failed test or a required one that did not run fails it, and
//! that `scripts/gate-scope.sh` selects a part for a change to a crate whose
//! tests it runs, and a crate for Kani and a fuzz target for a change to any
//! crate it is built from.

use std::collections::{BTreeMap, BTreeSet};

use super::comparison_sources::{
    COMPARISON_TESTS, HASH_TESTS, HOLD_TESTS, RECORD_HOLD_TESTS, RECORD_TESTS,
};
use super::hash_sources::{changed, collapsed};
use super::package_scope::is_rust;
use super::slh_dsa_buffers::blank_comments_and_literals;
use super::{read_source, repo_root};

const WORKFLOW: &str = ".github/workflows/ci.yml";
const MIRI: &str = "scripts/run-miri.sh";
const SCOPE: &str = "scripts/gate-scope.sh";
const KANI: &str = "scripts/check-kani-proofs.sh";
const FUZZ: &str = "scripts/run-fuzz.sh";

// ----- the Miri script -----

/// The lines of the script `text`: comments and blank lines left out, a line
/// that a backslash ends joined to the next, white space collapsed.
fn script_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut open = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(start) = line.strip_suffix('\\') {
            open.push_str(start);
            open.push(' ');
        } else {
            open.push_str(line);
            lines.push(collapsed(&open));
            open.clear();
        }
    }
    lines
}

/// The lines of the function `name` between its braces.
fn body<'a>(lines: &'a [String], name: &str) -> &'a [String] {
    let opening = format!("{name}() {{");
    let mut starts = lines.iter().enumerate().filter(|(_, l)| **l == opening);
    let (Some((at, _)), None) = (starts.next(), starts.next()) else {
        return &[];
    };
    let rest = lines.get(at.saturating_add(1)..).unwrap_or_default();
    let end = rest.iter().position(|l| l == "}").unwrap_or_default();
    rest.get(..end).unwrap_or_default()
}

/// The parts `scripts/run-miri.sh` runs for `all`.
fn miri_parts(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .find_map(|l| l.strip_prefix("every=(")?.strip_suffix(')'))
        .map(|list| list.split(' ').collect())
        .unwrap_or_default()
}

/// All of the script but its comments and the bodies of its parts: the shell
/// options, the functions every run goes through, and the loop over the parts.
const FRAME: &str = r#"set -euo pipefail
me="run-miri.sh"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
log="$(mktemp)"
trap 'rm -f -- "$log"' EXIT
run() {
  cargo +nightly miri nextest run --no-fail-fast --no-tests=fail --ignore-default-filter \
    --color never "$@" 2>&1 | tee "$log"
}
require() {
  local pattern
  for pattern in "$@"; do
    grep -Eq "PASS \[.*\] .* oxicrypt-[a-z0-9-]+ $pattern" "$log" \
      || { echo "$me: no test matching $pattern passed under Miri" >&2; exit 1; }
  done
}
require_count() {
  grep -Eq "Summary \[.*\] +$1 tests? run: $1 passed" "$log" \
    || { echo "$me: the run did not pass its $1 tests" >&2; exit 1; }
}
skip() {
  local name filter="all()"
  for name in "$@"; do filter="$filter and not test($name)"; done
  echo "$filter"
}
skip_exact() {
  local name filter="all()"
  for name in "$@"; do filter="$filter and not test(=$name)"; done
  echo "$filter"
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
done"#;

/// How the part `base` ends: the run that must pass the comparison tests of
/// `oxicrypt-module`, and those of the accelerated crates, which are counted.
const BASE_END: &str = r#"  run -p oxicrypt-module --lib \
    -E 'test(tests::acceleration_) or test(tests::implementation_status_) or test(ct_eq)'
  require '.*tests::acceleration_' '.*tests::implementation_status_' '.*ct_eq'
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
RUNS"#;

/// The part `records`. The names it skips are part of the form: each starts a
/// child process, and another name here would leave a test out.
const RECORDS: &str = r#"  run -p oxicrypt-aes --features fault-injection --lib -E "(test(tls13_) or test(tls12_) or test(record_key)) and $(skip \
    record_key_self_tests \
    record_key_failed_opens \
    record_key_limit \
    record_key_wipes \
    tls12_length_refusals_call_no_cipher \
    tls13_open_length_refusals_call_no_cipher)"
  require '.*tls13_' '.*tls12_' '.*record_key'"#;

/// The part `ffi`, with the names it skips and the modules it selects. The
/// files of those modules are [`FFI_FILES`] and [`FFI_DIRS`].
const FFI: &str = r#"  local skipped='^(rbg::tests::(drbg_header_statements|no_raw_output_copies|inherited_handle_is_taken_over_by_one_thread|label_index_knows_the_environment_row_label|label_index_knows_the_reported_label)|aes::record_tests::(tls_record_free_after_a_failure_or_a_fork|tls_record_module_fails_during_a_call|tls_record_ranges_cover_their_last_byte|tls_record_refusals_are_those_of_the_rust_key)|aes::tests::ccm_open_unrepresentable_length_returns_22_charged_as_a_wrong_tag)$'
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
    'secret_eq::tests::secret_eq_refuses_in_the_error_state$'"#;

/// The part `ecc_p256`, with the names it skips.
const ECC_P256: &str = r#"  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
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
  require p256_{ecdsa,field,keygen,point,scalar}::tests::"#;

/// The part `ecc_p384`, with the names it skips.
const ECC_P384: &str = r#"  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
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
  require p384_{ecdsa,field,keygen,point,scalar}::tests::"#;

/// The part `ecc_ecdh`, with the names it skips and the cases it runs in place.
/// Its filter negates those of [`ECC_P256`] and [`ECC_P384`], so the three hold
/// every test of `oxicrypt-ecdsa`.
const ECC_ECDH: &str = r#"  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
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
RUNS"#;

/// The part `ecc_c`, with the names it skips and the cases it runs in place.
const ECC_C: &str = r#"  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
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
RUNS"#;

/// The part `rsa`, with the names it skips and the cases it runs in place.
const RSA: &str = r#"  run -p oxicrypt-rsa --features fault-injection --lib --run-ignored all -E "test(verify) and $(skip_exact \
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
  done"#;

/// The lines of `lines` outside the bodies of the parts.
fn frame(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in lines {
        if line.starts_with("part_") && line.ends_with("() {") {
            inside = true;
        } else if !inside {
            out.push(line.clone());
        } else if line == "}" {
            inside = false;
        }
    }
    out
}

/// Whether `line` is one run of a crate's tests and nothing else, so that
/// `set -e` stops the script when it fails.
fn is_plain_run(line: &str) -> bool {
    let without_skips = line.replace("$(skip_exact ", "").replace("$(skip ", "");
    line.starts_with("run -p oxicrypt-")
        && !without_skips.contains(['|', '&', ';', '`', '$', '<', '>'])
}

/// The patterns that a `require` of the part `ffi` must hold.
fn required_of_ffi() -> Vec<String> {
    [
        (HASH_TESTS, &HOLD_TESTS[..]),
        (RECORD_TESTS, &RECORD_HOLD_TESTS[..]),
        ("secret_eq::tests", &COMPARISON_TESTS[..]),
    ]
    .iter()
    .flat_map(|(module, tests)| tests.iter().map(move |t| format!("'{module}::{t}$'")))
    .collect()
}

/// What keeps the script `text` from failing on a failed test, or on a
/// required one that did not run.
fn script_faults(text: &str) -> Vec<String> {
    let lines = script_lines(text);
    let mut faults = Vec::new();
    if frame(&lines) != script_lines(FRAME) {
        faults.push("the script is not of the form".to_owned());
    }
    for part in miri_parts(&lines) {
        let body = body(&lines, &format!("part_{part}"));
        let form = script_lines(match part {
            "base" => BASE_END,
            "records" => RECORDS,
            "ffi" => FFI,
            "ecc_p256" => ECC_P256,
            "ecc_p384" => ECC_P384,
            "ecc_ecdh" => ECC_ECDH,
            "ecc_c" => ECC_C,
            "rsa" => RSA,
            _ => "",
        });
        let Some(plain) = body.strip_suffix(&form[..]) else {
            faults.push(format!("{part} is not of the form"));
            continue;
        };
        if body.is_empty() {
            faults.push(format!("{part} runs nothing"));
        }
        for line in plain.iter().filter(|l| !is_plain_run(l)) {
            faults.push(format!("{part} holds more than runs: {line}"));
        }
    }
    faults
}

#[test]
#[allow(clippy::too_many_lines, reason = "a table of faults")]
fn miri_script_runs_the_named_tests() {
    let script = read_source(MIRI);
    assert_eq!(script_faults(&script), Vec::<String>::new());

    // The tests that must have passed are those that the sources hold.
    for pattern in required_of_ffi() {
        assert!(FFI.contains(&pattern), "{pattern} is not required");
    }

    let form = |name: &str| format!("{name} is not of the form");
    for (from, to, expected) in [
        ("set -euo pipefail", "set -uo pipefail", form("the script")),
        (" --no-tests=fail", "", form("the script")),
        (" --ignore-default-filter", "", form("the script")),
        (
            "| tee \"$log\"\n",
            "| tee \"$log\" ||true\n",
            form("the script"),
        ),
        ("; exit 1; }", "; }", form("the script")),
        (
            "EXIT\n",
            "EXIT\nexport MIRIFLAGS=-Zmiri-ignore-leaks\n",
            form("the script"),
        ),
        ("EXIT\n", "EXIT\nrun () { :; }\n", form("the script")),
        ("parts=(\"$@\")", "parts=()", form("the script")),
        ("(=$name)", "($name)", form("the script")),
        (
            "  \"part_$part\"\n",
            "  \"part_$part\" || true\n",
            form("the script"),
        ),
        (" '.*ct_eq'", "", form("base")),
        (" or test(ct_eq)", "", form("base")),
        ("    require_count ", "    echo ", form("base")),
        (" '.*record_key'", "", form("records")),
        (
            "    record_key_limit \\\n",
            "    record_key_ \\\n",
            form("records"),
        ),
        (
            "local skipped='^(",
            "local skipped='^(hash::tests::(sha|shake).*|",
            form("ffi"),
        ),
        ("|settings_tests)::'", ")::'", form("ffi")),
        (
            "not test(/$skipped/)",
            "not test(/$skipped|gcm/)",
            form("ffi"),
        ),
        (
            "'aes::record_tests::tls_record_two_sealers$'",
            "",
            form("ffi"),
        ),
        (
            "  OXICRYPT_STATE_GUARD_CHILD=1 MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \\\n    run -p oxicrypt-ffi --features fault-injection --lib --run-ignored all \\\n    -E \"test(/$modules/)",
            "  MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \\\n    run -p oxicrypt-ffi --features fault-injection --lib --run-ignored all \\\n    -E \"test(/$modules/)",
            form("ffi"),
        ),
        (
            "    p256_ecdsa::tests::self_test_passes \\\n",
            "    p256_ecdsa::tests::self_test_passes \\\n    p256_ecdsa::tests::verify_answers \\\n",
            form("ecc_p256"),
        ),
        (
            "  require p256_{ecdsa,field,",
            "  require p256_{ecdsa,",
            form("ecc_p256"),
        ),
        (
            "-E \"test(/^p256_/) and",
            "-E \"test(/^p256_ecdsa/) and",
            form("ecc_p256"),
        ),
        (
            "-E \"test(/^p384_/) and",
            "-E \"test(/^p384_ecdsa/) and",
            form("ecc_p384"),
        ),
        (
            "  require p384_{ecdsa,field,keygen,point,scalar}::tests::\n",
            "",
            form("ecc_p384"),
        ),
        (
            "or not (test(/^p256_/) or test(/^p384_/))",
            "or test(/^(ecdh|signed_digits|wipe)::/)",
            form("ecc_ecdh"),
        ),
        (" signed_digits::tests:: ", " ", form("ecc_ecdh")),
        (
            "ecdh::key_is_wiped_on_every_return|a refusing profile\n",
            "",
            form("ecc_ecdh"),
        ),
        (
            "  require 'ecc::verify_codes$' ",
            "  require ",
            form("ecc_c"),
        ),
        (
            "ecc::deprecated_functions_refuse|Cnsa1\n",
            "",
            form("ecc_c"),
        ),
        ("\npart_ecc_c() {\n", "\npart_ecc() {\n", form("ecc_c")),
        (
            "    verify::tests::verify_gate_precedes_the_inputs \\\n",
            "    verify::tests::verify_gate_precedes_the_inputs \\\n    verify::tests::verify_refuses_even_e \\\n",
            form("rsa"),
        ),
        (" verify::kats:: ", " ", form("rsa")),
        ("  for case in Cnsa1 Cnsa2 ", "  for case in ", form("rsa")),
        (
            "\npart_sha() {\n",
            "\npart_sha() {\n  set +e\n",
            "sha holds more than runs: set +e".to_owned(),
        ),
        (
            "  run -p oxicrypt-zeroize --lib\n",
            "  run -p oxicrypt-zeroize --lib ||true\n",
            "base holds more than runs: run -p oxicrypt-zeroize --lib ||true".to_owned(),
        ),
        (
            "  run -p oxicrypt-zeroize --lib\n",
            "  local out=\"$(run -p oxicrypt-zeroize --lib)\"\n",
            "base holds more than runs: local out=\"$(run -p oxicrypt-zeroize --lib)\"".to_owned(),
        ),
        (
            "\npart_xof() {\n",
            "\npart_other() {\n",
            "xof runs nothing".to_owned(),
        ),
    ] {
        let faults = script_faults(&changed(&script, from, to));
        assert_eq!(faults, [expected], "{from} -> {to}");
    }
}

// ----- the Miri job -----

/// The `miri` job for `parts`, comments left out and white space collapsed.
fn miri_job(parts: &[&str]) -> String {
    format!(
        "name: \"Miri: ${{{{ matrix.part }}}}\" runs-on: ubuntu-latest needs: scope \
         if: ${{{{ !cancelled() && (needs.scope.outputs.jobs == '' || \
         contains(needs.scope.outputs.jobs, ',miri,')) }}}} \
         timeout-minutes: 180 strategy: fail-fast: false matrix: part: [{}] steps: - uses: actions/checkout@v4 \
         - id: part env: PARTS: ${{{{ needs.scope.outputs.miri }}}} run: | if [ \"${{{{ needs.scope.result }}}}\" = success ] \\ \
         && [[ \" $PARTS \" != *\" ${{{{ matrix.part }}}} \"* ]]; then \
         echo \"no code of a crate whose tests this part runs changed — skipping (scripts/gate-scope.sh)\" \
         echo \"run=false\" >> \"$GITHUB_OUTPUT\" fi \
         - if: ${{{{ steps.part.outputs.run != 'false' }}}} \
         run: rustup toolchain install nightly --profile minimal --component miri \
         - if: ${{{{ steps.part.outputs.run != 'false' }}}} uses: taiki-e/install-action@nextest \
         - if: ${{{{ steps.part.outputs.run != 'false' }}}} \
         run: scripts/run-miri.sh ${{{{ matrix.part }}}}",
        parts.join(", ")
    )
}

/// The `scope` job, which gives the parts: a scope script that fails or prints
/// no decision fails the job, and only a daily run on a commit that a daily run
/// passed on is narrowed to nothing.
const SCOPE_JOB: &str = r#"    name: gate scope
    runs-on: ubuntu-latest
    outputs:
      packages: ${{ steps.scope.outputs.packages }}
      tests: ${{ steps.scope.outputs.tests }}
      maxwell: ${{ steps.scope.outputs.maxwell }}
      bindings: ${{ steps.scope.outputs.bindings }}
      jobs: ${{ steps.scope.outputs.jobs }}
      miri: ${{ steps.scope.outputs.miri }}
    permissions:
      contents: read
      actions: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: scope
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -o pipefail
          base=""
          if [ "${{ github.event_name }}" = "pull_request" ]; then
            base="${{ github.event.pull_request.base.sha }}"
          elif [ "${{ github.event_name }}" = "schedule" ]; then
            passed="$(gh run list --workflow ci.yml --event schedule --status success \
              --limit 1 --json headSha --jq '.[0].headSha // ""' || true)"
            if [ "$passed" = "${{ github.sha }}" ]; then base="$passed"; fi
          fi
          out="$(./scripts/gate-scope.sh "$base" "${{ github.sha }}")"
          printf '%s\n' "$out"
          grep -Eq '^maxwell=(true|false)$' <<<"$out" \
            || { echo "scripts/gate-scope.sh printed no maxwell= decision" >&2; exit 1; }
          grep -q '^packages=.' <<<"$out" \
            || { echo "scripts/gate-scope.sh printed no packages= decision" >&2; exit 1; }
          grep -q '^tests=.' <<<"$out" \
            || { echo "scripts/gate-scope.sh printed no tests= decision" >&2; exit 1; }
          grep -q '^jobs=,' <<<"$out" \
            || { echo "scripts/gate-scope.sh printed no jobs= decision" >&2; exit 1; }
          grep -q '^miri=' <<<"$out" \
            || { echo "scripts/gate-scope.sh printed no miri= decision" >&2; exit 1; }
          printf '%s\n' "$out" >> "$GITHUB_OUTPUT""#;

/// The lines of the job `name` of `workflow`, comments left out and white
/// space collapsed.
fn job_text(workflow: &str, name: &str) -> String {
    let opening = format!("  {name}:");
    let job: Vec<&str> = workflow
        .lines()
        .skip_while(|line| *line != opening)
        .skip(1)
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .take_while(|line| line.starts_with("   "))
        .collect();
    collapsed(&job.join(" "))
}

/// What keeps the `miri` job of `workflow` from running each of `parts`.
fn job_faults(workflow: &str, parts: &[&str]) -> Vec<&'static str> {
    let mut faults = Vec::new();
    if job_text(workflow, "miri") != miri_job(parts) {
        faults.push("the miri job is not of the form");
    }
    if job_text(workflow, "scope") != collapsed(SCOPE_JOB) {
        faults.push("the scope job is not of the form");
    }
    // A default shell without `-e` lets a step go on after a failed command.
    if workflow.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, _)| key.trim_end().trim_matches(['"', '\'']) == "defaults")
    }) {
        faults.push("the workflow sets defaults");
    }
    faults
}

#[test]
fn miri_job_runs_every_part() {
    let workflow = read_source(WORKFLOW);
    let lines = script_lines(&read_source(MIRI));
    let parts = miri_parts(&lines);
    assert!(parts.len() > 1, "{parts:?}");
    assert_eq!(job_faults(&workflow, &parts), Vec::<&str>::new());

    let form = "the miri job is not of the form";
    let scope_form = "the scope job is not of the form";
    for (from, to, expected) in [
        ("part: [base, ", "part: [", form),
        (" ecc_p256,", "", form),
        (" ecc_p384,", "", form),
        (" ecc_ecdh,", "", form),
        (" ecc_c,", " ecc,", form),
        ("\n  miri:\n", "\n  other:\n", form),
        (
            "\n  miri:\n",
            "\n  miri:\n    continue-on-error: true\n",
            form,
        ),
        (
            "run: scripts/run-miri.sh ${{ matrix.part }}\n",
            "run: scripts/run-miri.sh ${{ matrix.part }} || true\n",
            form,
        ),
        (
            "needs.scope.outputs.miri }}",
            "needs.scope.outputs.kani }}",
            form,
        ),
        (
            "\njobs:\n",
            "\n\"defaults\": { run: { shell: 'bash {0}' } }\n\njobs:\n",
            "the workflow sets defaults",
        ),
        ("outputs.jobs, ',miri,'", "outputs.jobs, ',kani,'", form),
        (
            "      miri: ${{ steps.scope.outputs.miri }}\n",
            "",
            scope_form,
        ),
        (
            "      jobs: ${{ steps.scope.outputs.jobs }}\n",
            "",
            scope_form,
        ),
        (
            "          grep -q '^miri=' <<<\"$out\"",
            "          true || grep -q '^miri=' <<<\"$out\"",
            scope_form,
        ),
        (
            "; then base=\"$passed\"; fi",
            "; then :; fi; base=\"$passed\"",
            scope_form,
        ),
    ] {
        let faults = job_faults(&changed(&workflow, from, to), &parts);
        assert_eq!(faults, [expected], "{from} -> {to}");
    }
}

// ----- what each part is built from -----

type Crates = BTreeSet<String>;

/// The list `name` of `scripts/gate-scope.sh`: each line's name and crates.
fn scope_list(scope: &str, name: &str) -> BTreeMap<String, Crates> {
    scope
        .split_once(&format!("\n{name}='\n"))
        .and_then(|(_, rest)| rest.split_once("\n'\n"))
        .map(|(list, _)| {
            list.lines()
                .filter_map(|line| {
                    let mut words = line.split_whitespace();
                    let name = words.next()?.to_owned();
                    Some((name, words.map(str::to_owned).collect()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The faults of the list `miri_readers` of the scope script `scope`: a part of
/// the Miri script `miri` that turns Miri's isolation off and is not in the
/// list, or the reverse, and a path that the C interface's verification tests,
/// `source`, do not name.
fn reader_faults(scope: &str, miri: &str, source: &str) -> Vec<String> {
    let listed = scope_list(scope, "miri_readers");
    let open: Crates = miri
        .split("\npart_")
        .skip(1)
        .filter(|part| part.contains("-Zmiri-disable-isolation"))
        .filter_map(|part| Some(part.split_once("()")?.0.to_owned()))
        .collect();
    let names: Crates = listed.keys().cloned().collect();
    let mut faults: Vec<String> = open
        .symmetric_difference(&names)
        .map(|part| format!("{part} is not in both"))
        .collect();
    faults.extend(
        listed
            .values()
            .flatten()
            .filter(|path| !source.contains(&format!("/{path}/")))
            .map(|path| format!("no test names {path}")),
    );
    faults
}

/// The parts of the Miri script that open files are those `miri_readers` lists,
/// each with a path that their tests name.
#[test]
fn miri_readers_are_listed() {
    let read = |path: &str| std::fs::read_to_string(repo_root().join(path)).expect(path);
    let scope = read("scripts/gate-scope.sh");
    let miri = read("scripts/run-miri.sh");
    let source = read("crates/oxicrypt-ffi/src/rsa/verify_tests.rs");
    assert_eq!(reader_faults(&scope, &miri, &source), [""; 0]);
    let line = "\nrsa      vendor/nist/";
    for (scope, miri, expected) in [
        (
            changed(&scope, line, "\nrsa      vendor/other/"),
            miri.clone(),
            "no test names",
        ),
        (
            changed(&scope, line, "\necc_c    vendor/nist/"),
            miri.clone(),
            "ecc_c is not in both",
        ),
        (
            scope.clone(),
            changed(
                &miri,
                "\npart_xof() {\n",
                "\npart_xof() {\n  # -Zmiri-disable-isolation\n",
            ),
            "xof is not in both",
        ),
    ] {
        let faults = reader_faults(&scope, &miri, &source);
        assert!(faults.iter().any(|f| f.starts_with(expected)), "{faults:?}");
    }
}

/// The workspace crates that `package` is built from, itself among them, with
/// every feature, target and kind of dependency.
///
/// `$CARGO` is the Cargo that runs this test.
fn built_from(package: &str) -> Crates {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = std::process::Command::new(cargo)
        .current_dir(repo_root())
        .args(["tree", "--locked", "--all-features", "--target", "all"])
        .args(["--edges", "normal,build,dev", "--prefix", "none"])
        .args(["--package", package])
        .output()
        .expect("cargo runs");
    assert!(
        output.status.success(),
        "cargo tree of {package} failed; one cause is a registry cache without the locked \
         packages on a machine that is offline:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let crates: Crates = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|l| l.split(' ').next()?.strip_prefix("oxicrypt-"))
        .map(str::to_owned)
        .collect();
    assert!(
        package
            .strip_prefix("oxicrypt-")
            .is_some_and(|own| crates.contains(own)),
        "cargo tree of {package} does not name it"
    );
    crates
}

/// The files of `oxicrypt-ffi` that hold the functions its Miri tests and its
/// Kani proofs call, and those tests.
const FFI_FILES: [&str; 9] = [
    "aes.rs",
    "drbg.rs",
    "ecc.rs",
    "handle.rs",
    "hash.rs",
    "rbg.rs",
    "rsa.rs",
    "secret_eq.rs",
    "settings_tests.rs",
];
const FFI_DIRS: [&str; 4] = ["aes", "ecc", "hash", "rsa"];

const FFI_SOURCES: &str = "crates/oxicrypt-ffi/src";

/// The words of the code of `text`, which are its names and its keywords.
fn code_words(text: &str) -> BTreeSet<String> {
    blank_comments_and_literals(text)
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .map(str::to_owned)
        .collect()
}

/// The packages of the workspace crates that `texts`, sources of `oxicrypt-ffi`,
/// name, with those that starting the module needs.
fn named_crates(texts: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    texts
        .into_iter()
        .flat_map(|text| code_words(&text))
        .filter(|word| word.starts_with("oxicrypt_"))
        .map(|word| word.replace('_', "-"))
        .filter(|name| repo_root().join("crates").join(name).is_dir())
        .chain(["oxicrypt-module", "oxicrypt-integrity"].map(str::to_owned))
        .collect()
}

/// The packages of the workspace crates that [`FFI_FILES`] and [`FFI_DIRS`]
/// name. `settings_tests.rs` also calls functions of `lib.rs`, which names
/// every module crate: before the module is operational they reach
/// `oxicrypt-module` and `oxicrypt-integrity`, which [`named_crates`] adds.
fn ffi_uses() -> BTreeSet<String> {
    let files = FFI_FILES.map(|file| read_source(&format!("{FFI_SOURCES}/{file}")));
    let dirs = FFI_DIRS.map(|dir| super::read_source_dir(&format!("{FFI_SOURCES}/{dir}")));
    named_crates(files.into_iter().chain(dirs))
}

/// The sources of `oxicrypt-ffi` that name every module crate, so that a
/// function of theirs counts by its own body.
const FFI_WHOLE: [&str; 2] = ["lib.rs", "test_api.rs"];

/// The packages of the crates that the fuzz target of `oxicrypt-ffi` with the
/// source `target` reaches: those that each file defining a function it names
/// names, or that the function does in a file of [`FFI_WHOLE`]. Fails for a
/// function that no file defines.
fn fuzz_uses(target: &str) -> BTreeSet<String> {
    let files: Vec<(bool, String)> = std::fs::read_dir(repo_root().join(FFI_SOURCES))
        .expect("the sources are read")
        .map(|entry| entry.expect("an entry").file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| is_rust(name))
        .map(|name| {
            let text = read_source(&format!("{FFI_SOURCES}/{name}"));
            (FFI_WHOLE.contains(&name.as_str()), text)
        })
        .collect();
    let mut texts = BTreeSet::new();
    for name in code_words(target) {
        if !name.starts_with("oxi_") {
            continue;
        }
        let head = format!("\npub unsafe extern \"C\" fn {name}(");
        let safe = head.replace("unsafe ", "");
        let (whole, text, body) = files
            .iter()
            .find_map(|(whole, text)| {
                let body = text.split_once(&head).or_else(|| text.split_once(&safe))?.1;
                Some((*whole, text, body))
            })
            .unwrap_or_else(|| panic!("no source of oxicrypt-ffi defines {name}"));
        let body = body.split("\n}\n").next().unwrap_or_default();
        texts.insert(if whole { body } else { text.as_str() });
    }
    named_crates(texts.into_iter().map(str::to_owned))
}

/// Each fuzz target of the repository with its package, from the manifests.
fn fuzz_targets() -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(repo_root().join("crates")).expect("the crates are listed") {
        let package = entry.expect("an entry").file_name();
        let package = package.to_string_lossy().into_owned();
        let manifest = format!("crates/{package}/fuzz/Cargo.toml");
        if !repo_root().join(&manifest).exists() {
            continue;
        }
        for table in read_source(&manifest).split("\n[[bin]]\n").skip(1) {
            let name = table
                .lines()
                .find_map(|line| line.strip_prefix("name = \"")?.strip_suffix('"'));
            found.insert(
                name.expect("a target has a name").to_owned(),
                package.clone(),
            );
        }
    }
    found
}

/// The table `targets` of the script `text`: each target with its package.
fn fuzz_table(text: &str) -> BTreeMap<String, String> {
    text.split_once("\ntargets='\n")
        .and_then(|(_, rest)| rest.split_once("\n'\n"))
        .map(|(table, _)| {
            table
                .lines()
                .filter_map(|line| {
                    let mut words = line.split_whitespace().map(str::to_owned);
                    Some((words.next()?, words.next()?))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Where `list` differs from `expected`, in either direction.
fn list_faults(
    list: &BTreeMap<String, Crates>,
    expected: &BTreeMap<String, Crates>,
) -> Vec<String> {
    let names: BTreeSet<&String> = list.keys().chain(expected.keys()).collect();
    names
        .into_iter()
        .filter(|name| list.get(*name) != expected.get(*name))
        .map(|name| {
            format!(
                "{name}: listed {:?}, built from {:?}",
                list.get(name),
                expected.get(name)
            )
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines, reason = "three lists, and a table of faults")]
fn gate_scope_lists_match_cargo() {
    let scope = read_source(SCOPE);
    let mut known: BTreeMap<String, Crates> = BTreeMap::new();
    let mut closure = |packages: &BTreeSet<String>| -> Crates {
        let mut all = Crates::new();
        for package in packages {
            if package == "oxicrypt-ffi" {
                all.insert("ffi".to_owned());
                continue;
            }
            let crates = known
                .entry(package.clone())
                .or_insert_with(|| built_from(package));
            all.extend(crates.iter().cloned());
        }
        all
    };
    let mut ffi = ffi_uses();
    assert!(ffi.contains("oxicrypt-aes"), "{ffi:?}");
    ffi.insert("oxicrypt-ffi".to_owned());

    // Each part, by the packages its commands name.
    let script = read_source(MIRI);
    let lines = script_lines(&script);
    let miri: BTreeMap<String, Crates> = miri_parts(&lines)
        .into_iter()
        .map(|part| {
            let named: Crates = body(&lines, &format!("part_{part}"))
                .iter()
                .flat_map(|l| l.split(' '))
                .filter_map(|word| word.strip_prefix("oxicrypt-"))
                .map(str::to_owned)
                .collect();
            assert!(!named.is_empty(), "{part} names no crate");
            (part.to_owned(), named)
        })
        .collect();
    // Each crate that has a harness, by its first word on the line.
    let kani: BTreeMap<String, Crates> = read_source(KANI)
        .lines()
        .filter(|l| l.starts_with("oxicrypt-") && l.contains("::"))
        .filter_map(|l| l.split(' ').next())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|package| {
            let own = BTreeSet::from([package.to_owned()]);
            let packages = if package == "oxicrypt-ffi" {
                &ffi
            } else {
                &own
            };
            (package.to_owned(), closure(packages))
        })
        .collect();
    // Each target of a fuzz crate. One of `oxicrypt-ffi` by the functions it
    // calls and by the packages its script builds, and one of another package by
    // that package.
    let built = |script: &str| -> BTreeSet<String> {
        script
            .split_whitespace()
            .zip(script.split_whitespace().skip(1))
            .filter(|(option, name)| *option == "-p" && name.starts_with("oxicrypt-"))
            .map(|(_, name)| name.to_owned())
            .collect()
    };
    let runner = built(&read_source("crates/oxicrypt-ffi/fuzz/run-handles.sh"));
    assert!(runner.contains("oxicrypt-integrity-sign"), "{runner:?}");
    let targets = fuzz_targets();
    assert_eq!(fuzz_table(&read_source(FUZZ)), targets);
    let fuzz: BTreeMap<String, Crates> = targets
        .iter()
        .map(|(target, package)| {
            let mut packages = BTreeSet::from([package.clone()]);
            if package == "oxicrypt-ffi" {
                packages.extend(runner.iter().cloned());
                // The target and what it shares with the others.
                for file in [target, "shared"] {
                    let source = format!("crates/{package}/fuzz/fuzz_targets/{file}.rs");
                    packages.extend(fuzz_uses(&read_source(&source)));
                }
            }
            (target.clone(), closure(&packages))
        })
        .collect();
    assert!(!miri.is_empty() && !kani.is_empty() && !fuzz.is_empty());

    for (name, expected) in [
        ("miri_scope", &miri),
        ("kani_scope", &kani),
        ("fuzz_scope", &fuzz),
    ] {
        assert_eq!(
            list_faults(&scope_list(&scope, name), expected),
            Vec::<String>::new(),
            "{name}"
        );
    }

    // A crate left out, one too many, and a line left out.
    for (from, to, name) in [
        ("\nbase      aes-accel ", "\nbase      ", "base"),
        ("\nhmac      hmac\n", "\nhmac      hmac sha\n", "hmac"),
        ("\nxof       xof\n", "\nother     xof\n", "xof"),
        ("\necc_p256  ecdsa\n", "\necc_p256  ecdsa ffi\n", "ecc_p256"),
        ("\necc_p384  ecdsa\n", "\necc_p384  ecdh\n", "ecc_p384"),
        ("\necc_ecdh  ecdh ecdsa\n", "\necc_ecdh  ecdh\n", "ecc_ecdh"),
        ("\necc_c     ffi\n", "\n", "ecc_c"),
    ] {
        let faults = list_faults(&scope_list(&changed(&scope, from, to), "miri_scope"), &miri);
        assert!(
            faults.iter().any(|f| f.starts_with(&format!("{name}: "))),
            "{from} -> {to}: {faults:?}"
        );
    }
    // A target that is in a manifest and in no list, and a call of a function
    // from another family.
    for (from, to, name) in [
        ("\nhash_handles ", "\nother ", "hash_handles"),
        (
            "\naes_handles      aes aes-accel cmac ",
            "\naes_handles      aes aes-accel ",
            "aes_handles",
        ),
        (
            "\nestimators       hmac ",
            "\nestimators       ",
            "estimators",
        ),
    ] {
        let faults = list_faults(&scope_list(&changed(&scope, from, to), "fuzz_scope"), &fuzz);
        assert!(
            faults.iter().any(|f| f.starts_with(&format!("{name}: "))),
            "{from} -> {to}: {faults:?}"
        );
    }
    assert!(fuzz_uses("fn f() { oxi_ml_kem_1024_expand_key(); }").contains("oxicrypt-ml-kem"));
    assert_ne!(
        fuzz_table(&changed(&read_source(FUZZ), "\nestimators ", "\nother ")),
        targets
    );
    assert_eq!(
        list_faults(&scope_list(&scope, "no_scope"), &kani).len(),
        kani.len()
    );
}
