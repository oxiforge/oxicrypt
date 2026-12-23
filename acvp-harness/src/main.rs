//! ACVP harness binary.
//!
//! The binary wraps the [`acvp_harness`] library with a tiny CLI:
//!
//! - `acvp-harness` (no args) — run the
//!   power-up self-tests and print a short summary of the wired-up
//!   KAT inventory. This is what CI runs on every build to prove the
//!   module still boots end to end.
//! - `acvp-harness dispatch <prompt.json> <response.json>` — the
//!   ACVP vector-set dispatcher: parse an ACVP
//!   `internalProjection` slice from `<prompt.json>`, compute
//!   responses, and write them to `<response.json>`.
//! - `acvp-harness dispatch-shs <algorithm> <prompt.rsp> <response.json>`
//!   — the second envelope: parse a CAVP SHS short-message
//!   `.rsp` byte-vector file from `<prompt.rsp>`, dispatch every
//!   record through the named handler (e.g. `SHA-256`, `SHA-512/224`),
//!   and write a JSON response to `<response.json>`. CAVP SHS is the
//!   only path for plain FIPS 180-4 hashing because upstream
//!   `usnistgov/ACVP-Server` ships no top-level `SHA-*` vector
//!   directories at the pinned commit — see §11.4 of the security
//!   policy.
//! - `acvp-harness demo-run --cert <cert.pem> --key <key.pem> --totp-secret <hex>`
//!   — the ACVP transport client: connect to the NIST ACVP demo
//!   server (`demo.acvts.nist.gov`), authenticate via TOTP-signed JWT,
//!   register algorithm capabilities, fetch vector sets, process them
//!   through the local dispatcher, submit responses, and poll for
//!   verdicts. Uses `curl(1)` for HTTPS with mutual TLS, keeping the
//!   zero-third-party-dependencies policy intact. JWT signing and TOTP
//!   generation use the module's own HMAC-SHA-256. Optional
//!   `--algorithm <name>` restricts the session to a single algorithm.
//!   Computed responses are persisted to a per-session directory
//!   (default `acvts-demo/sessions/<tsId>-<vsId>/`) before the first
//!   submit attempt, so a transport failure never loses a compute.
//! - `acvp-harness resubmit <tsId> <vsId> --cert <cert.pem> --totp-secret <b64>`
//!   — replay a cached `response.json` against an existing test
//!   session after a failed submit: re-login via the same cert/TOTP
//!   flow, POST the cached bytes verbatim, poll the verdict, and
//!   advance the session's `submit-status.txt`. Pure replay — it
//!   never recomputes.
//!
//! Each of them takes `--acceleration off|on`, the module's acceleration
//! setting, `off` when the flag is absent. For each vector set it computes a
//! response for, the harness prints the setting and the accelerated
//! implementations that served, `dispatch` and `dispatch-shs` on stdout and
//! `demo-run` on stderr; `acvp_harness::acceleration` gives the form.
//! `resubmit` computes nothing and logs the stored run record, or that there
//! is none for the set.
//!
//! Because this is a user-facing binary it is permitted to emit
//! output to stdout/stderr — the crate root overrides the
//! workspace-wide print-macro lints.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unnecessary_wraps
)]

use acvp_harness::acceleration::{recorded, setting_name, take_flag};
#[cfg(not(test))]
use oxicrypt_module::initialize_with;
use oxicrypt_module::{Acceleration, AlgorithmProfile, Error, KatEntry, acceleration, state};
#[cfg(test)]
use power_up_tests::initialize_with;

#[cfg(test)]
#[path = "../../crates/oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;
mod power_up;

use power_up::POWER_UP_KATS;

/// The integrity self-test and the algorithm self-tests the harness passes to
/// `initialize_with`, in that order.
///
/// The algorithm self-tests are the `KATS` of every approved algorithm crate
/// the harness links, listed in `power_up.rs`. `power_up_tests` reads the
/// harness's resolved dependency graph and fails if a linked algorithm crate
/// is missing, and checks that [`initialize`] passes exactly this pair.
fn power_up_set() -> (&'static [KatEntry], &'static [KatEntry]) {
    (oxicrypt_integrity::KATS, POWER_UP_KATS)
}

/// Initialises the module with [`power_up_set`] under `setting`.
fn initialize(setting: Acceleration) -> Result<(), Error> {
    let (integrity, tests) = power_up_set();
    initialize_with(integrity, tests, AlgorithmProfile::Unrestricted, setting)
}

/// Takes the acceleration flag out of `args` and initialises the module under
/// it. On an error it returns the exit code and what to print.
fn start(args: &mut Vec<String>) -> Result<(), (u8, String)> {
    let setting = take_flag(args).map_err(|e| (2, e))?;
    initialize(setting).map_err(|e| (1, format!("initialization failed: {e}")))
}

/// Process exit codes used by this binary.
///
/// `0` — success.
/// `1` — power-up self-test failed (FIPS module integrity, KAT
///       failure, or other initialization error). The harness will
///       not perform any cryptographic work.
/// `2` — invalid CLI usage (missing required flag, unknown flag,
///       mutually-exclusive flag combination).
/// `3` — runtime failure during a subcommand (network, I/O, parse
///       error, or remote rejection).
fn main() -> std::process::ExitCode {
    // ── LAMA manifest ───────────────────────────────────────────────
    // If the caller passes `--lama`, print the compile-time-embedded
    // YAML manifest and exit immediately — before module
    // initialization, before argument parsing, before anything else.
    // This is the AI-agent equivalent of `--help` for humans.
    // See https://github.com/lamaspec/lama/blob/main/SPEC.md §"Discovery".
    if std::env::args().any(|a| a == "--lama") {
        // The YAML is embedded at compile time via include_str!.
        // The git commit is stamped by build.rs via cargo:rustc-env.
        print!("{}", include_str!("../llm-api.yaml"));
        // Requirement 2: the embedded manifest carries the exact build.
        // A top-level key keeps the output a single YAML document.
        // Quoted: a short SHA is often all digits (~5% of commits), and YAML
        // would then parse it as an integer — with a leading zero, as octal.
        println!("build_commit: \"{}\"", env!("OXICRYPT_COMMIT"));
        return std::process::ExitCode::from(0);
    }

    // This harness is signed from a separate process, not by itself. The
    // standard development workflow is to build it, run
    // `oxicrypt-integrity-sign --sign target/debug/acvp-harness`, and only
    // then execute it.
    //
    // A running executable cannot be WRITTEN — Linux refuses every write-open
    // of a file backing a live process image with `ETXTBSY`, truncating or
    // not — but it can be REPLACED, because `rename` rebinds the directory
    // entry while the process keeps running from its original inode. That is
    // how `oxi --self-sign` works. It is not done here because the harness is
    // built and signed by a pipeline that already has a separate process to
    // hand, where `oxi` is installed by `cargo install`, which has none.
    let mut args: Vec<String> = std::env::args().collect();
    if let Err((code, message)) = start(&mut args) {
        eprintln!("oxicrypt acvp-harness: {message}");
        return std::process::ExitCode::from(code);
    }

    if args.len() >= 2 && args[1] == "dispatch" {
        return run_dispatch_cli(&args);
    }
    if args.len() >= 2 && args[1] == "dispatch-shs" {
        return run_dispatch_shs_cli(&args);
    }
    if args.len() >= 2 && args[1] == "demo-run" {
        return run_demo_cli(&args);
    }
    if args.len() >= 2 && args[1] == "resubmit" {
        return run_resubmit_cli(&args);
    }

    print_self_test_banner();
    std::process::ExitCode::from(0)
}

// CLI parser with many flags; splitting it would add boilerplate without
// clarity. The function is a flat sequence of flag-match arms followed by
// validation and config construction.
#[allow(clippy::too_many_lines)]
fn run_demo_cli(args: &[String]) -> std::process::ExitCode {
    use acvp_harness::transport::{AcvpConfig, HttpBackend};

    // demo-run --cert <cert> --totp-secret <hex>
    //   { --key <key.pem> | --pkcs11-key 'pkcs11:object=...;type=private' }
    //   [--pkcs11-module <path>]
    //   [--http-backend curl|s_client] [--algorithm <name>]
    //   [--server <url>] [--log <path>]
    let mut cert = String::new();
    let mut key = String::new();
    let mut pkcs11_key = String::new();
    let mut pkcs11_module = String::new();
    let mut pkcs11_pin_source = String::new();
    let mut http_backend_explicit: Option<HttpBackend> = None;
    let mut totp_secret = String::new();
    let mut algorithm: Option<String> = None;
    let mut mode: Option<String> = None;
    let mut revision: Option<String> = None;
    let mut paramset: Option<String> = None;
    // Runtime LMS capabilities filter. Also sourced from OXICRYPT_CAPS_FILTER
    // after the arg loop; see the guard below.
    let mut caps_filter: Option<String> = None;
    let mut query_session: Option<String> = None;
    let mut refresh_with: Option<String> = None;
    let mut server = "https://demo.acvts.nist.gov".to_string();
    let mut log_path = "acvp-session.json".to_string();
    let mut sessions_dir = "acvts-demo/sessions".to_string();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--cert" => {
                i += 1;
                if i < args.len() {
                    cert.clone_from(&args[i]);
                }
            }
            "--key" => {
                i += 1;
                if i < args.len() {
                    key.clone_from(&args[i]);
                }
            }
            "--pkcs11-key" => {
                i += 1;
                if i < args.len() {
                    pkcs11_key.clone_from(&args[i]);
                }
            }
            "--pkcs11-module" => {
                i += 1;
                if i < args.len() {
                    pkcs11_module.clone_from(&args[i]);
                }
            }
            "--pkcs11-pin-source" => {
                i += 1;
                if i < args.len() {
                    pkcs11_pin_source.clone_from(&args[i]);
                }
            }
            "--http-backend" => {
                i += 1;
                if i < args.len() {
                    http_backend_explicit = match args[i].as_str() {
                        "curl" => Some(HttpBackend::Curl),
                        "s_client" | "openssl-s_client" => Some(HttpBackend::OpenSslSClient),
                        other => {
                            eprintln!(
                                "oxicrypt acvp-harness demo-run: unknown --http-backend value \
                                 {other:?} (valid: curl, s_client)"
                            );
                            return std::process::ExitCode::from(2);
                        }
                    };
                }
            }
            "--totp-secret" => {
                i += 1;
                if i < args.len() {
                    totp_secret.clone_from(&args[i]);
                }
            }
            "--algorithm" => {
                i += 1;
                if i < args.len() {
                    algorithm = Some(args[i].clone());
                }
            }
            "--mode" => {
                i += 1;
                if i < args.len() {
                    mode = Some(args[i].clone());
                }
            }
            "--revision" => {
                i += 1;
                if i < args.len() {
                    revision = Some(args[i].clone());
                }
            }
            "--paramset" => {
                i += 1;
                if i < args.len() {
                    paramset = Some(args[i].clone());
                }
            }
            "--caps-filter" => {
                i += 1;
                if i < args.len() {
                    caps_filter = Some(args[i].clone());
                }
            }
            "--query-session" => {
                i += 1;
                if i < args.len() {
                    query_session = Some(args[i].clone());
                }
            }
            "--refresh-with" => {
                i += 1;
                if i < args.len() {
                    refresh_with = Some(args[i].clone());
                }
            }
            "--refresh-with-file" => {
                i += 1;
                if i < args.len() {
                    match std::fs::read_to_string(&args[i]) {
                        Ok(s) => refresh_with = Some(s.trim().to_string()),
                        Err(e) => {
                            eprintln!(
                                "oxicrypt acvp-harness demo-run: cannot read --refresh-with-file {:?}: {e}",
                                args[i]
                            );
                            return std::process::ExitCode::from(2);
                        }
                    }
                }
            }
            "--server" => {
                i += 1;
                if i < args.len() {
                    server.clone_from(&args[i]);
                }
            }
            "--log" => {
                i += 1;
                if i < args.len() {
                    log_path.clone_from(&args[i]);
                }
            }
            "--sessions-dir" => {
                i += 1;
                if i < args.len() {
                    sessions_dir.clone_from(&args[i]);
                }
            }
            other => {
                eprintln!("oxicrypt acvp-harness demo-run: unknown flag {other:?}");
                print_demo_run_usage();
                return std::process::ExitCode::from(2);
            }
        }
        i += 1;
    }

    if cert.is_empty() || totp_secret.is_empty() {
        eprintln!("oxicrypt acvp-harness demo-run: --cert and --totp-secret are required");
        print_demo_run_usage();
        return std::process::ExitCode::from(2);
    }

    // Exactly one of --key or --pkcs11-key.
    let have_key = !key.is_empty();
    let have_pkcs11 = !pkcs11_key.is_empty();
    match (have_key, have_pkcs11) {
        (false, false) => {
            eprintln!(
                "oxicrypt acvp-harness demo-run: must supply either --key <file.pem> or \
                 --pkcs11-key <pkcs11:URI>"
            );
            print_demo_run_usage();
            return std::process::ExitCode::from(2);
        }
        (true, true) => {
            eprintln!(
                "oxicrypt acvp-harness demo-run: --key and --pkcs11-key are mutually exclusive"
            );
            return std::process::ExitCode::from(2);
        }
        _ => {}
    }

    // Validate --paramset against the algorithm it accompanies.
    // Currently only SLH-DSA supports per-paramSet filtering; the trait
    // default in `acvp_capabilities_filtered` ignores the flag for
    // other handlers, but accepting it silently would invite confusion.
    if let Some(name) = paramset.as_deref() {
        match algorithm.as_deref() {
            Some("SLH-DSA") => {
                if !acvp_harness::handlers::caps::is_slh_dsa_paramset(name) {
                    eprintln!(
                        "oxicrypt acvp-harness demo-run: --paramset {name:?} is not a known \
                         SLH-DSA parameter set (FIPS 205 §11 Table 2 names only)"
                    );
                    return std::process::ExitCode::from(2);
                }
            }
            Some(other) => {
                eprintln!(
                    "oxicrypt acvp-harness demo-run: --paramset is only supported for \
                     --algorithm SLH-DSA (got --algorithm {other:?})"
                );
                return std::process::ExitCode::from(2);
            }
            None => {
                eprintln!(
                    "oxicrypt acvp-harness demo-run: --paramset requires --algorithm SLH-DSA"
                );
                return std::process::ExitCode::from(2);
            }
        }
    }

    // --caps-filter (or the OXICRYPT_CAPS_FILTER env fallback) scopes the LMS
    // specificCapabilities grid at runtime. It shares the
    // `acvp_capabilities_filtered` seam with --paramset (one filter value
    // reaches every handler), so it is mutually exclusive with --paramset and must
    // name an algorithm OTHER than SLH-DSA — whose filter is an exact paramSet name
    // that would reject an LMS height/width token. Requiring --algorithm also keeps
    // the filter from reaching SLH-DSA's handler at all (it is filtered out first).
    if caps_filter.is_none()
        && let Ok(v) = std::env::var("OXICRYPT_CAPS_FILTER")
    {
        let v = v.trim().to_string();
        if !v.is_empty() {
            caps_filter = Some(v);
        }
    }
    if let Some(spec) = caps_filter.as_deref() {
        if paramset.is_some() {
            eprintln!(
                "oxicrypt acvp-harness demo-run: --caps-filter and --paramset are mutually \
                 exclusive (both set the capabilities filter)"
            );
            return std::process::ExitCode::from(2);
        }
        match algorithm.as_deref() {
            Some("SLH-DSA") => {
                eprintln!(
                    "oxicrypt acvp-harness demo-run: --caps-filter {spec:?} cannot be used with \
                     --algorithm SLH-DSA; use --paramset for SLH-DSA"
                );
                return std::process::ExitCode::from(2);
            }
            Some(_) => {}
            None => {
                eprintln!(
                    "oxicrypt acvp-harness demo-run: --caps-filter requires --algorithm (e.g. \
                     --algorithm LMS) so the filter scopes a single algorithm"
                );
                return std::process::ExitCode::from(2);
            }
        }
    }

    // Default backend: curl for software keys, s_client for hardware keys.
    // (The NIST ACVTS demo CDN filters curl's TLS fingerprint when curl
    // signs CertVerify via PKCS#11; s_client's handshake is accepted.)
    let http_backend = http_backend_explicit.unwrap_or(if have_pkcs11 {
        HttpBackend::OpenSslSClient
    } else {
        HttpBackend::Curl
    });

    let config = AcvpConfig {
        server_url: server,
        cert_path: cert,
        key_path: key,
        pkcs11_uri: if pkcs11_key.is_empty() {
            None
        } else {
            Some(pkcs11_key)
        },
        pkcs11_module_path: if pkcs11_module.is_empty() {
            None
        } else {
            Some(pkcs11_module)
        },
        pkcs11_pin: if pkcs11_pin_source.is_empty() {
            String::new()
        } else {
            // Read PIN from the file once at startup. The file path comes
            // from --pkcs11-pin-source. Trailing whitespace is trimmed
            // (a newline if the file was written with `echo`).
            match std::fs::read_to_string(&pkcs11_pin_source) {
                Ok(s) => s.trim_end().to_string(),
                Err(e) => {
                    eprintln!(
                        "oxicrypt acvp-harness demo-run: cannot read PIN from {pkcs11_pin_source:?}: {e}"
                    );
                    return std::process::ExitCode::from(2);
                }
            }
        },
        http_backend,
        totp_secret,
        filter_algorithm: algorithm,
        filter_mode: mode,
        filter_revision: revision,
        // --caps-filter and --paramset are mutually exclusive (guarded above) and feed
        // the same acvp_capabilities_filtered seam, so either one populates it.
        filter_paramset: paramset.or(caps_filter),
        query_session_url: query_session,
        refresh_with_token: refresh_with,
        log_path,
        sessions_dir,
    };

    if let Err(msg) = acvp_harness::transport::run_demo(&config) {
        eprintln!("oxicrypt acvp-harness: demo-run failed: {msg}");
        return std::process::ExitCode::from(3);
    }
    std::process::ExitCode::from(0)
}

fn print_demo_run_usage() {
    eprintln!("usage: acvp-harness demo-run --cert <cert.pem> --totp-secret <hex>");
    eprintln!("               (--key <key.pem> | --pkcs11-key 'pkcs11:object=...;type=private')");
    eprintln!("               [--pkcs11-module <path>] [--pkcs11-pin-source <path>]");
    eprintln!("               [--http-backend curl|s_client] [--algorithm <name>] [--mode <mode>]");
    eprintln!("               [--revision <rev>]");
    eprintln!("               [--paramset <NAME>] [--server <url>] [--log <path>]");
    eprintln!();
    eprintln!("  --key                 file-based PEM key (default backend: curl)");
    eprintln!("  --pkcs11-key          PKCS#11 URI for hardware key (default backend: s_client)");
    eprintln!("  --pkcs11-module       PKCS#11 provider module .so (default: opensc-pkcs11)");
    eprintln!("  --pkcs11-pin-source   path to a file containing the PIV PIN (avoids tty prompts;");
    eprintln!("                        place on /dev/shm with mode 0600, shred after use)");
    eprintln!("  --http-backend        override transport: curl or s_client");
    eprintln!("  --algorithm <name>    test a single algorithm (e.g. SHA2-256)");
    eprintln!(
        "  --mode <mode>         narrow to one mode for multi-mode algorithms (e.g. sigVer);"
    );
    eprintln!("                        one vector set per session, unless the pair serves several");
    eprintln!("                        ACVP revisions — then add --revision (see below)");
    eprintln!("  --revision <rev>      narrow to one ACVP revision when an (algorithm, mode) pair");
    eprintln!("                        has handlers for several — LMS sigVer serves");
    eprintln!("                        1.0 and SP800-208; without this both register");
    eprintln!("  --paramset <NAME>     for --algorithm SLH-DSA only: restrict to one of the 12");
    eprintln!("                        FIPS 205 §11 Table 2 paramSets (e.g. SLH-DSA-SHA2-128s);");
    eprintln!(
        "                        produces one vector set per session for multi-variant families"
    );
    eprintln!(
        "  --query-session <url> fetch verdict for an existing session (skip register+submit);"
    );
    eprintln!(
        "                        URL may be relative (/acvp/v1/testSessions/...) or absolute"
    );
    eprintln!("  --refresh-with <jwt>  send existing session-bound accessToken at login;");
    eprintln!("                        server re-issues a fresh token with same tsId/vsId scope");
    eprintln!("  --refresh-with-file <path>  same as --refresh-with but read token from file");
    eprintln!("  --server <url>        ACVP server (default: https://demo.acvts.nist.gov)");
    eprintln!("  --log <path>          transcript log path (default: acvp-session.json)");
    eprintln!("  --sessions-dir <dir>  root for per-vector-set persistence dirs");
    eprintln!("                        <dir>/<tsId>-<vsId>/ (default: acvts-demo/sessions);");
    eprintln!("                        prompt + computed response + submit status are written");
    eprintln!("                        there BEFORE the submit attempt, so a failed submit is");
    eprintln!("                        recoverable via `acvp-harness resubmit` without recompute");
    eprintln!("  --acceleration off|on the module's acceleration setting (default: off)");
}

// CLI parser mirroring run_demo_cli's flat flag-match style; the
// resubmit subcommand reuses the demo-run transport flags minus the
// registration-scoping ones (--algorithm/--mode/--paramset have no
// meaning for a replay).
#[allow(clippy::too_many_lines)]
fn run_resubmit_cli(args: &[String]) -> std::process::ExitCode {
    use acvp_harness::transport::{AcvpConfig, HttpBackend};

    // resubmit <tsId> <vsId> --cert <cert> --totp-secret <b64>
    //   { --key <key.pem> | --pkcs11-key 'pkcs11:object=...;type=private' }
    //   [--pkcs11-module <path>] [--pkcs11-pin-source <path>]
    //   [--http-backend curl|s_client] [--server <url>] [--log <path>]
    //   [--sessions-dir <dir>] [--refresh-with <jwt>] [--refresh-with-file <path>]
    if args.len() < 4 {
        eprintln!("oxicrypt acvp-harness resubmit: missing <tsId> <vsId>");
        print_resubmit_usage();
        return std::process::ExitCode::from(2);
    }
    let Ok(ts_id) = args[2].parse::<u64>() else {
        eprintln!(
            "oxicrypt acvp-harness resubmit: <tsId> must be numeric, got {:?}",
            args[2]
        );
        print_resubmit_usage();
        return std::process::ExitCode::from(2);
    };
    let Ok(vs_id) = args[3].parse::<u64>() else {
        eprintln!(
            "oxicrypt acvp-harness resubmit: <vsId> must be numeric, got {:?}",
            args[3]
        );
        print_resubmit_usage();
        return std::process::ExitCode::from(2);
    };

    let mut cert = String::new();
    let mut key = String::new();
    let mut pkcs11_key = String::new();
    let mut pkcs11_module = String::new();
    let mut pkcs11_pin_source = String::new();
    let mut http_backend_explicit: Option<HttpBackend> = None;
    let mut totp_secret = String::new();
    let mut refresh_with: Option<String> = None;
    let mut server = "https://demo.acvts.nist.gov".to_string();
    let mut log_path = "acvp-resubmit.json".to_string();
    let mut sessions_dir = "acvts-demo/sessions".to_string();
    let mut i = 4;
    while i < args.len() {
        match args[i].as_str() {
            "--cert" => {
                i += 1;
                if i < args.len() {
                    cert.clone_from(&args[i]);
                }
            }
            "--key" => {
                i += 1;
                if i < args.len() {
                    key.clone_from(&args[i]);
                }
            }
            "--pkcs11-key" => {
                i += 1;
                if i < args.len() {
                    pkcs11_key.clone_from(&args[i]);
                }
            }
            "--pkcs11-module" => {
                i += 1;
                if i < args.len() {
                    pkcs11_module.clone_from(&args[i]);
                }
            }
            "--pkcs11-pin-source" => {
                i += 1;
                if i < args.len() {
                    pkcs11_pin_source.clone_from(&args[i]);
                }
            }
            "--http-backend" => {
                i += 1;
                if i < args.len() {
                    http_backend_explicit = match args[i].as_str() {
                        "curl" => Some(HttpBackend::Curl),
                        "s_client" | "openssl-s_client" => Some(HttpBackend::OpenSslSClient),
                        other => {
                            eprintln!(
                                "oxicrypt acvp-harness resubmit: unknown --http-backend value \
                                 {other:?} (valid: curl, s_client)"
                            );
                            return std::process::ExitCode::from(2);
                        }
                    };
                }
            }
            "--totp-secret" => {
                i += 1;
                if i < args.len() {
                    totp_secret.clone_from(&args[i]);
                }
            }
            "--refresh-with" => {
                i += 1;
                if i < args.len() {
                    refresh_with = Some(args[i].clone());
                }
            }
            "--refresh-with-file" => {
                i += 1;
                if i < args.len() {
                    match std::fs::read_to_string(&args[i]) {
                        Ok(s) => refresh_with = Some(s.trim().to_string()),
                        Err(e) => {
                            eprintln!(
                                "oxicrypt acvp-harness resubmit: cannot read --refresh-with-file {:?}: {e}",
                                args[i]
                            );
                            return std::process::ExitCode::from(2);
                        }
                    }
                }
            }
            "--server" => {
                i += 1;
                if i < args.len() {
                    server.clone_from(&args[i]);
                }
            }
            "--log" => {
                i += 1;
                if i < args.len() {
                    log_path.clone_from(&args[i]);
                }
            }
            "--sessions-dir" => {
                i += 1;
                if i < args.len() {
                    sessions_dir.clone_from(&args[i]);
                }
            }
            other => {
                eprintln!("oxicrypt acvp-harness resubmit: unknown flag {other:?}");
                print_resubmit_usage();
                return std::process::ExitCode::from(2);
            }
        }
        i += 1;
    }

    if cert.is_empty() || totp_secret.is_empty() {
        eprintln!("oxicrypt acvp-harness resubmit: --cert and --totp-secret are required");
        print_resubmit_usage();
        return std::process::ExitCode::from(2);
    }

    // Exactly one of --key or --pkcs11-key.
    let have_key = !key.is_empty();
    let have_pkcs11 = !pkcs11_key.is_empty();
    match (have_key, have_pkcs11) {
        (false, false) => {
            eprintln!(
                "oxicrypt acvp-harness resubmit: must supply either --key <file.pem> or \
                 --pkcs11-key <pkcs11:URI>"
            );
            print_resubmit_usage();
            return std::process::ExitCode::from(2);
        }
        (true, true) => {
            eprintln!(
                "oxicrypt acvp-harness resubmit: --key and --pkcs11-key are mutually exclusive"
            );
            return std::process::ExitCode::from(2);
        }
        _ => {}
    }

    // Default backend: curl for software keys, s_client for hardware
    // keys — same rationale as demo-run.
    let http_backend = http_backend_explicit.unwrap_or(if have_pkcs11 {
        HttpBackend::OpenSslSClient
    } else {
        HttpBackend::Curl
    });

    let config = AcvpConfig {
        server_url: server,
        cert_path: cert,
        key_path: key,
        pkcs11_uri: if pkcs11_key.is_empty() {
            None
        } else {
            Some(pkcs11_key)
        },
        pkcs11_module_path: if pkcs11_module.is_empty() {
            None
        } else {
            Some(pkcs11_module)
        },
        pkcs11_pin: if pkcs11_pin_source.is_empty() {
            String::new()
        } else {
            match std::fs::read_to_string(&pkcs11_pin_source) {
                Ok(s) => s.trim_end().to_string(),
                Err(e) => {
                    eprintln!(
                        "oxicrypt acvp-harness resubmit: cannot read PIN from {pkcs11_pin_source:?}: {e}"
                    );
                    return std::process::ExitCode::from(2);
                }
            }
        },
        http_backend,
        totp_secret,
        filter_algorithm: None,
        filter_mode: None,
        filter_revision: None,
        filter_paramset: None,
        query_session_url: None,
        refresh_with_token: refresh_with,
        log_path,
        sessions_dir,
    };

    if let Err(msg) = acvp_harness::transport::run_resubmit(&config, ts_id, vs_id) {
        eprintln!("oxicrypt acvp-harness: resubmit failed: {msg}");
        return std::process::ExitCode::from(3);
    }
    std::process::ExitCode::from(0)
}

fn print_resubmit_usage() {
    eprintln!("usage: acvp-harness resubmit <tsId> <vsId> --cert <cert.pem> --totp-secret <b64>");
    eprintln!("               (--key <key.pem> | --pkcs11-key 'pkcs11:object=...;type=private')");
    eprintln!("               [--pkcs11-module <path>] [--pkcs11-pin-source <path>]");
    eprintln!("               [--http-backend curl|s_client] [--server <url>] [--log <path>]");
    eprintln!(
        "               [--sessions-dir <dir>] [--refresh-with <jwt>|--refresh-with-file <path>]"
    );
    eprintln!("               [--acceleration off|on]");
    eprintln!();
    eprintln!("  Replays the cached response.json from <sessions-dir>/<tsId>-<vsId>/ against");
    eprintln!("  the server: re-login (cert + TOTP, refreshing the cached session token),");
    eprintln!("  POST the cached bytes verbatim, poll the verdict, update submit-status.txt.");
    eprintln!("  Pure replay — nothing is recomputed. Use after a demo-run submit failure");
    eprintln!("  left the session directory in status PENDING.");
    eprintln!();
    eprintln!("  --sessions-dir <dir>  persistence root (default: acvts-demo/sessions)");
    eprintln!("  --refresh-with <jwt>  override the cached token.txt for the login refresh");
    eprintln!("  --log <path>          transcript log path (default: acvp-resubmit.json)");
    eprintln!("  --acceleration off|on the setting the module starts under (default: off);");
    eprintln!("                        resubmit computes no vector set, and logs the stored");
    eprintln!("                        run record (run.json), or that there is none for the");
    eprintln!("                        set, and not this setting");
    eprintln!("  (other flags as in demo-run)");
}

fn print_self_test_banner() {
    println!("oxicrypt acvp-harness: module state = {}", state());
    println!("Acceleration setting: {}", setting_name(acceleration()));
    let (integrity, tests) = power_up_set();
    println!(
        "Power-up self-tests passed: {} KAT(s).",
        integrity.len() + tests.len()
    );
    for kat in integrity.iter().chain(tests) {
        println!("  - {}", kat.name);
    }
    let registry = acvp_harness::dispatch::with_default_handlers();
    println!("ACVP dispatch: {} handler(s) registered.", registry.len());
    let shs_registry = acvp_harness::shs::with_default_shs_handlers();
    println!(
        "CAVP SHS dispatch: {} handler(s) registered.",
        shs_registry.len()
    );
    println!("Run `acvp-harness dispatch <prompt.json> <response.json>` for an ACVP vector set,");
    println!(
        "or `acvp-harness dispatch-shs <algorithm> <prompt.rsp> <response.json>` for a CAVP SHS file,"
    );
    println!(
        "or `acvp-harness demo-run --cert <cert> --key <key> --totp-secret <hex>` for an end-to-end ACVP demo session,"
    );
    println!(
        "or `acvp-harness resubmit <tsId> <vsId> --cert <cert> --key <key> --totp-secret <hex>` to replay a cached response after a failed submit."
    );
    println!("`--acceleration off|on` with any of them gives the module's acceleration setting.");
}

fn run_dispatch_cli(args: &[String]) -> std::process::ExitCode {
    if args.len() != 4 {
        eprintln!(
            "usage: acvp-harness dispatch <prompt.json> <response.json> [--acceleration off|on]"
        );
        return std::process::ExitCode::from(2);
    }
    let prompt_path = &args[2];
    let response_path = &args[3];
    if let Err(msg) = run_dispatch(prompt_path, response_path) {
        eprintln!("oxicrypt acvp-harness: dispatch failed: {msg}");
        return std::process::ExitCode::from(3);
    }
    std::process::ExitCode::from(0)
}

fn run_dispatch(prompt_path: &str, response_path: &str) -> Result<(), String> {
    let text =
        std::fs::read_to_string(prompt_path).map_err(|e| format!("read {prompt_path}: {e}"))?;
    let prompt =
        acvp_harness::json::parse(&text).map_err(|e| format!("parse {prompt_path}: {e}"))?;
    let registry = acvp_harness::dispatch::with_default_handlers();
    let (response, run) = recorded(|| acvp_harness::dispatch::process(&prompt, &registry));
    let response = response.map_err(|e| format!("dispatch: {e}"))?;
    let mut out = acvp_harness::json::to_pretty_string(&response);
    out.push('\n');
    std::fs::write(response_path, out).map_err(|e| format!("write {response_path}: {e}"))?;
    println!(
        "oxicrypt acvp-harness: wrote ACVP response to {response_path} ({} test group(s))",
        response
            .get("testGroups")
            .and_then(acvp_harness::json::JsonValue::as_array)
            .map_or(0, <[_]>::len)
    );
    println!("oxicrypt acvp-harness: {run}");
    Ok(())
}

fn run_dispatch_shs_cli(args: &[String]) -> std::process::ExitCode {
    if args.len() != 5 {
        eprintln!(
            "usage: acvp-harness dispatch-shs <algorithm> <prompt.rsp> <response.json> \
             [--acceleration off|on]"
        );
        eprintln!(
            "  algorithm ∈ {{SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256}}"
        );
        return std::process::ExitCode::from(2);
    }
    let algorithm = &args[2];
    let prompt_path = &args[3];
    let response_path = &args[4];
    if let Err(msg) = run_dispatch_shs(algorithm, prompt_path, response_path) {
        eprintln!("oxicrypt acvp-harness: dispatch-shs failed: {msg}");
        return std::process::ExitCode::from(3);
    }
    std::process::ExitCode::from(0)
}

fn run_dispatch_shs(algorithm: &str, prompt_path: &str, response_path: &str) -> Result<(), String> {
    let text =
        std::fs::read_to_string(prompt_path).map_err(|e| format!("read {prompt_path}: {e}"))?;
    let doc = acvp_harness::rsp::parse(&text).map_err(|e| format!("parse {prompt_path}: {e}"))?;
    let registry = acvp_harness::shs::with_default_shs_handlers();
    let (response, run) = recorded(|| acvp_harness::shs::process_shs(algorithm, &doc, &registry));
    let response = response.map_err(|e| format!("dispatch-shs: {e}"))?;
    let mut out = acvp_harness::json::to_pretty_string(&response);
    out.push('\n');
    std::fs::write(response_path, out).map_err(|e| format!("write {response_path}: {e}"))?;
    println!(
        "oxicrypt acvp-harness: wrote CAVP SHS response to {response_path} ({} test case(s))",
        response
            .get("testCases")
            .and_then(acvp_harness::json::JsonValue::as_array)
            .map_or(0, <[_]>::len)
    );
    println!("oxicrypt acvp-harness: {run}");
    Ok(())
}

#[cfg(test)]
#[allow(clippy::panic, clippy::expect_used)]
mod power_up_tests {
    use super::{initialize, isolated, power_up_set, start};
    use oxicrypt_module::{
        Acceleration, AlgorithmProfile, Error, KatEntry, State, acceleration, state,
    };
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, PoisonError};

    /// Linked `oxicrypt-*` crates that publish no algorithm KATs, each
    /// with the reason it is not in the power-up set.
    const NOT_ALGORITHM_CRATES: &[(&str, &str)] = &[
        (
            "oxicrypt_module",
            "the self-test runner and state machine; it implements no algorithm",
        ),
        (
            "oxicrypt_integrity",
            "its KAT is the separate integrity argument to initialize_with",
        ),
        (
            "oxicrypt_imageread",
            "reads the module's own image for the integrity test; it implements no algorithm",
        ),
        (
            "oxicrypt_zeroize",
            "zeroizes secret buffers; it implements no algorithm",
        ),
        (
            "oxicrypt_sha_accel",
            "an accelerated SHA-256 compression; its self-test is an entry of oxicrypt_sha's KATS",
        ),
        (
            "oxicrypt_keccak_accel",
            "an accelerated four-way Keccak permutation; its self-test is an entry of \
             oxicrypt_sha's KATS",
        ),
        (
            "oxicrypt_aes_accel",
            "an accelerated AES block function and GHASH multiplication; their self-tests are \
             entries of oxicrypt_aes's KATS",
        ),
        (
            "oxicrypt_test_vectors",
            "vector data that algorithm crates' KATs read; it implements no algorithm",
        ),
        (
            "oxicrypt_entropy",
            "the SP 800-90B entropy source behind the DRBG seed path; its start-up health \
             tests and conditioner known-answer test run when the seed path first starts the \
             source (SP 800-90B section 4.3), a failure is a module failure, and its \
             conditioning function's algorithm test is oxicrypt_sha's",
        ),
        (
            "oxicrypt_timer",
            "reads the CPU counter for the entropy source; it implements no algorithm",
        ),
        (
            "oxicrypt_platform",
            "the module's own platform calls for the seed path; it implements no algorithm",
        ),
    ];

    /// Each algorithm crate's own `KATS` slice, keyed by the crate's path
    /// as written. `stringify!` takes the key from the same path the slice
    /// is read through, so a key cannot name a different crate's slice.
    macro_rules! kats_by_crate {
        ($($krate:ident),* $(,)?) => {
            &[$((stringify!($krate), $krate::KATS)),*]
        };
    }

    const KATS_BY_CRATE: &[(&str, &[KatEntry])] = kats_by_crate![
        oxicrypt_sha,
        oxicrypt_xof,
        oxicrypt_hmac,
        oxicrypt_kdf,
        oxicrypt_aes,
        oxicrypt_cmac,
        oxicrypt_drbg,
        oxicrypt_ecdsa,
        oxicrypt_eddsa,
        oxicrypt_rsa,
        oxicrypt_ecdh,
        oxicrypt_tls_kdf,
        oxicrypt_dh,
        oxicrypt_ml_kem,
        oxicrypt_ml_dsa,
        oxicrypt_slh_dsa,
        oxicrypt_lms,
        oxicrypt_xmss,
    ];

    /// The names of the integrity and algorithm self-tests the most recent
    /// [`initialize`] passed to the module.
    static PASSED: Mutex<Option<(Vec<&'static str>, Vec<&'static str>)>> = Mutex::new(None);

    fn names(kats: &[KatEntry]) -> Vec<&'static str> {
        kats.iter().map(|k| k.name).collect()
    }

    /// Whether [`initialize_with`] replaces the integrity test, which fails in
    /// an unsigned test binary, by one that passes.
    static INTEGRITY_PASSES: AtomicBool = AtomicBool::new(false);

    /// [`initialize`] calls this in place of
    /// `oxicrypt_module::initialize_with` in this binary's tests. It records
    /// the self-tests it was given, then forwards the call, unchanged but for
    /// [`INTEGRITY_PASSES`].
    pub(super) fn initialize_with(
        integrity: &[KatEntry],
        tests: &[KatEntry],
        profile: AlgorithmProfile,
        setting: Acceleration,
    ) -> Result<(), Error> {
        *PASSED.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((names(integrity), names(tests)));
        let passes = [KatEntry {
            name: "integrity not verifiable in an unsigned test binary",
            run: || Ok(()),
        }];
        let integrity = if INTEGRITY_PASSES.load(Ordering::Relaxed) {
            &passes
        } else {
            integrity
        };
        oxicrypt_module::initialize_with(integrity, tests, profile, setting)
    }

    fn arguments(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_string).collect()
    }

    /// The module runs under the setting of the flag, wherever the flag
    /// stands, and off without it. The subcommand's parser never sees the
    /// flag. Each start-up is a process of its own.
    #[test]
    fn acceleration_flag_gives_the_setting_of_the_module() {
        for (line, setting) in [
            ("acvp-harness", Acceleration::Off),
            ("acvp-harness --acceleration off", Acceleration::Off),
            ("acvp-harness --acceleration on", Acceleration::On),
            ("acvp-harness dispatch p r", Acceleration::Off),
            (
                "acvp-harness --acceleration on dispatch p r",
                Acceleration::On,
            ),
            (
                "acvp-harness dispatch p --acceleration on r",
                Acceleration::On,
            ),
            (
                "acvp-harness dispatch p r --acceleration off",
                Acceleration::Off,
            ),
        ] {
            isolated::isolated_case(
                module_path!(),
                "acceleration_flag_gives_the_setting_of_the_module",
                line,
                || {
                    INTEGRITY_PASSES.store(true, Ordering::Relaxed);
                    let mut args = arguments(line);
                    assert_eq!(start(&mut args), Ok(()));
                    assert_eq!(state(), State::Operational);
                    assert_eq!(acceleration(), setting);
                    let rest = line
                        .replace(" --acceleration on", "")
                        .replace(" --acceleration off", "");
                    assert_eq!(args, arguments(&rest));
                },
            );
        }
    }

    /// Any other use of the flag is a usage error, and the module is not
    /// initialized.
    #[test]
    fn acceleration_flag_refuses_any_other_value() {
        for line in [
            "acvp-harness --acceleration auto",
            "acvp-harness --acceleration ON",
            "acvp-harness --acceleration true dispatch p r",
            "acvp-harness --acceleration",
            "acvp-harness --acceleration=on",
            "acvp-harness --acceleration on --acceleration on",
            "acvp-harness --acceleration off dispatch p r --acceleration on",
        ] {
            isolated::isolated_case(
                module_path!(),
                "acceleration_flag_refuses_any_other_value",
                line,
                || {
                    INTEGRITY_PASSES.store(true, Ordering::Relaxed);
                    let (code, message) =
                        start(&mut arguments(line)).expect_err("the flag is accepted");
                    assert_eq!(code, 2, "{message}");
                    assert!(message.contains("--acceleration"), "{message}");
                    assert_eq!(state(), State::PowerOff);
                },
            );
        }
    }

    /// Every workspace package in this crate's normal-dependency closure with
    /// default features, on every target platform, except this crate
    /// itself, with hyphens mapped to underscores so they compare against
    /// crate paths. A dependency enabled only by a non-default feature is not
    /// read; the entry points have no features. A package from outside the
    /// workspace is not an `oxicrypt` crate and is not returned.
    ///
    /// Read from Cargo's resolved dependency graph, so a dependency declared
    /// in a sub-table, under `[target.*]` or under another name, and a crate
    /// linked only through another dependency, are all included. The `cargo`
    /// that built this test runs it, offline and against the committed
    /// `Cargo.lock`.
    fn linked_packages() -> BTreeSet<String> {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
        let out = std::process::Command::new(cargo)
            .args([
                "tree",
                "--offline",
                "--locked",
                "--manifest-path",
                concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
                "-p",
                env!("CARGO_PKG_NAME"),
                "-e",
                "normal",
                "--target",
                "all",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ])
            .output()
            .expect("cargo tree could not be run");
        assert!(
            out.status.success(),
            "cargo tree failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let root = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
            .canonicalize()
            .expect("the workspace root is readable");
        String::from_utf8(out.stdout)
            .expect("cargo tree printed non-UTF-8")
            .lines()
            .filter(|l| {
                // `name vX.Y.Z (/path/to/package)`; a registry or git
                // package prints no path and is not a workspace crate.
                l.split_once(" (")
                    .and_then(|(_, rest)| rest.split_once(')'))
                    .and_then(|(dir, _)| std::path::Path::new(dir).canonicalize().ok())
                    .is_some_and(|dir| dir.starts_with(&root))
            })
            .filter_map(|l| l.split_whitespace().next())
            .filter(|p| *p != env!("CARGO_PKG_NAME"))
            .map(|p| p.replace('-', "_"))
            .collect()
    }

    /// The harness self-tests with what `power_up_set` returns. Every
    /// approved algorithm crate it links must have all of its KATs in that
    /// set, each exactly once, and nothing else may be in it.
    ///
    /// The linked set is the harness's resolved dependency graph, so
    /// linking an algorithm crate, directly or through another dependency,
    /// without adding its `KATS` to `power_up.rs` fails here. Entries are
    /// attributed to a crate by membership in that crate's own `KATS`
    /// slice, matched by name; names are checked unique across all slices
    /// first so that one crate's entry cannot stand in for another's.
    #[test]
    fn power_up_set_covers_every_linked_algorithm_crate() {
        let linked = linked_packages();
        assert!(
            linked.contains("oxicrypt_module") && linked.len() >= 10,
            "read {linked:?} from cargo tree; the dependency reader is broken"
        );

        let mut all_names = BTreeSet::new();
        for (krate, slice) in KATS_BY_CRATE {
            assert!(!slice.is_empty(), "{krate} publishes an empty KATS slice");
            for kat in *slice {
                assert!(
                    all_names.insert(kat.name),
                    "KAT name {} is not unique across crates",
                    kat.name
                );
            }
        }

        let (integrity, kats) = power_up_set();
        assert_eq!(names(integrity), names(oxicrypt_integrity::KATS));
        let mut run = BTreeSet::new();
        for kat in kats {
            assert!(run.insert(kat.name), "{} runs twice at power-up", kat.name);
        }

        for (krate, reason) in NOT_ALGORITHM_CRATES {
            assert!(!reason.is_empty());
            assert!(
                linked.contains(*krate),
                "the exemption names {krate}, which the harness does not link; remove it"
            );
        }

        let exempt: BTreeSet<&str> = NOT_ALGORITHM_CRATES.iter().map(|(c, _)| *c).collect();
        let mut expected = 0usize;
        let mut not_self_tested = Vec::new();
        for krate in linked.iter().filter(|c| !exempt.contains(c.as_str())) {
            let Some((_, slice)) = KATS_BY_CRATE.iter().find(|(k, _)| k == krate) else {
                panic!(
                    "{krate} is linked but KATS_BY_CRATE has no entry for it; \
                     add its KATS here and to power_up.rs"
                );
            };
            expected += slice.len();
            if slice.iter().any(|k| !run.contains(k.name)) {
                not_self_tested.push(krate.as_str());
            }
        }
        assert!(
            not_self_tested.is_empty(),
            "linked but missing from the harness's power-up set: {not_self_tested:?}"
        );
        assert_eq!(
            kats.len(),
            expected,
            "the harness runs KATs from a crate that is not a linked algorithm crate"
        );
    }

    /// [`initialize`] hands the module exactly the pair `power_up_set`
    /// returns. The integrity test fails in an unsigned test binary, so the
    /// call itself fails; what it passed is recorded first.
    #[test]
    fn initialize_passes_its_power_up_set_to_the_module() {
        let _ = initialize(Acceleration::Off);
        let (integrity, tests) = PASSED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .expect("initialize did not call initialize_with");
        let (want_integrity, want_tests) = power_up_set();
        assert_eq!(integrity, names(want_integrity));
        assert_eq!(tests, names(want_tests));
        assert!(!tests.is_empty());
    }
}
