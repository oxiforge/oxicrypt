#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::vec;
use std::vec::Vec;

use oxicrypt_module::{
    AlgorithmProfile, NotApprovedOutsideWorkspaceSealed, RbgError, State, initialize_with_profile,
    is_operational, state,
};

use super::*;
use crate::p256_keygen::tests::{bytes, small, start_module};
use crate::seam::order_check::steps;

#[path = "../../../oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;

/// The key whose private key is `d`.
pub(crate) fn key_p256(d: [u8; 32]) -> EcdhP256PrivateKey {
    EcdhP256PrivateKey { d }
}

/// The key whose private key is `d`.
pub(crate) fn key_p384(d: [u8; 48]) -> EcdhP384PrivateKey {
    EcdhP384PrivateKey { d }
}

/// The shared secret `z`.
pub(crate) fn secret_p256(z: [u8; 32]) -> SharedSecretP256 {
    SharedSecretP256 { z }
}

/// The shared secret `z`.
pub(crate) fn secret_p384(z: [u8; 48]) -> SharedSecretP384 {
    SharedSecretP384 { z }
}

/// One curve's services, with byte strings for the arrays. A key comes back
/// from `generate` as its bytes.
trait Curve {
    const SERVICE: Service;
    const N: usize;
    const STRENGTH: u32;
    /// `n − 1`, in hexadecimal.
    const N_LESS_1: &str;
    const INITIATOR: (&[u8], &[u8]);
    const RESPONDER: (&[u8], &[u8]);
    const Z: &[u8];

    fn generate<R: Rbg>(rbg: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error>;
    fn shared(d: &[u8], peer: &[u8]) -> Result<Vec<u8>, Error>;
    fn internal(d: &[u8], peer: &[u8]) -> Result<Vec<u8>, Error>;
    fn known_answer() -> Result<(), SelfTestFailure>;
}

struct P256;
struct P384;

macro_rules! curve {
    ($curve:ty, $n:literal, $service:ident, $strength:literal, $n_less_1:expr, $vectors:ident,
     $key:ident, $generate:ident, $shared:ident, $internal:ident, $self_test:ident) => {
        impl Curve for $curve {
            const SERVICE: Service = Service::$service;
            const N: usize = $n;
            const STRENGTH: u32 = $strength;
            const N_LESS_1: &str = $n_less_1;
            const INITIATOR: (&[u8], &[u8]) =
                (&$vectors.initiator_private, &$vectors.initiator_public);
            const RESPONDER: (&[u8], &[u8]) =
                (&$vectors.responder_private, &$vectors.responder_public);
            const Z: &[u8] = &$vectors.shared_secret;

            fn generate<R: Rbg>(rbg: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
                $generate(rbg).map(|(key, q)| (key.d.to_vec(), q.to_vec()))
            }
            fn shared(d: &[u8], peer: &[u8]) -> Result<Vec<u8>, Error> {
                let key = $key(d.try_into().unwrap());
                $shared(key, peer.try_into().unwrap()).map(|z| z.as_bytes().to_vec())
            }
            fn internal(d: &[u8], peer: &[u8]) -> Result<Vec<u8>, Error> {
                $internal(d.try_into().unwrap(), peer.try_into().unwrap()).map(|z| z.to_vec())
            }
            fn known_answer() -> Result<(), SelfTestFailure> {
                $self_test()
            }
        }
    };
}

curve!(
    P256,
    32,
    EcdhP256,
    128,
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
    P256_VECTORS,
    key_p256,
    generate_keypair_p256,
    compute_shared_secret_p256,
    compute_shared_secret_p256_internal,
    self_test
);
curve!(
    P384,
    48,
    EcdhP384,
    192,
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972",
    P384_VECTORS,
    key_p384,
    generate_keypair_p384,
    compute_shared_secret_p384,
    compute_shared_secret_p384_internal,
    self_test_p384
);

/// What a [`Generator`] does when it is asked for output.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Draw {
    /// Gives the output that makes the private key the initiator's.
    Initiator,
    /// The same, and then fails.
    ThenError,
    /// The same, and then the module fails.
    #[cfg(feature = "fault-injection")]
    ThenModuleFailure,
    /// The same, and then the module fails and so does the generator.
    #[cfg(feature = "fault-injection")]
    ThenBothFail,
    /// Gives all ones, which the sampler rejects, and from the second call
    /// on writes them and fails.
    #[cfg(feature = "fault-injection")]
    RejectedThenError,
}

/// A generator of `strength` bits that counts its calls.
struct Generator {
    draw: Draw,
    strength: u32,
    d: Vec<u8>,
    calls: usize,
}

impl Generator {
    fn new<C: Curve>(draw: Draw) -> Self {
        Self {
            draw,
            strength: 256,
            d: C::INITIATOR.0.to_vec(),
            calls: 0,
        }
    }

    fn weak<C: Curve>() -> Self {
        Self {
            strength: C::STRENGTH - 1,
            ..Self::new::<C>(Draw::Initiator)
        }
    }
}

impl NotApprovedOutsideWorkspaceSealed for Generator {}

impl Rbg for Generator {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        self.calls += 1;
        out.copy_from_slice(&self.d);
        // The last byte of neither initiator's key is zero.
        *out.last_mut().unwrap() -= 1;
        match self.draw {
            Draw::Initiator => Ok(()),
            Draw::ThenError => Err(RbgError::ReseedRequired),
            #[cfg(feature = "fault-injection")]
            Draw::ThenModuleFailure => {
                enter_error_state("simulated fault");
                Ok(())
            }
            #[cfg(feature = "fault-injection")]
            Draw::ThenBothFail => {
                enter_error_state("simulated fault");
                Err(RbgError::ReseedRequired)
            }
            #[cfg(feature = "fault-injection")]
            Draw::RejectedThenError => {
                out.fill(0xff);
                if self.calls == 1 {
                    Ok(())
                } else {
                    Err(RbgError::ReseedRequired)
                }
            }
        }
    }

    fn strength_bits(&self) -> u32 {
        self.strength
    }
}

/// The responder's public key made invalid in each way, by name.
fn invalid_peers<C: Curve>() -> Vec<(&'static str, Vec<u8>)> {
    let altered = |alter: fn(&mut Vec<u8>)| {
        let mut peer = C::RESPONDER.1.to_vec();
        alter(&mut peer);
        peer
    };
    vec![
        ("x changed", altered(|q| q[1] ^= 1)),
        ("y changed", altered(|q| *q.last_mut().unwrap() ^= 1)),
        ("compressed form", altered(|q| q[0] = 2)),
        (
            "zero coordinates",
            altered(|q| q.iter_mut().skip(1).for_each(|b| *b = 0)),
        ),
        ("coordinates above p", altered(|q| q[1..].fill(0xff))),
    ]
}

#[test]
fn rfc5903_in_both_directions() {
    fn check<C: Curve>() {
        // Under Miri the service of P-256 once, for the cost of a
        // multiplication. `each_known_answer_test_is_of_its_own_curve`
        // computes both of its directions.
        if cfg!(miri) {
            if C::N == 32 {
                assert_eq!(C::shared(C::INITIATOR.0, C::RESPONDER.1).unwrap(), C::Z);
            }
            return;
        }
        for (d, peer) in [
            (C::INITIATOR.0, C::RESPONDER.1),
            (C::RESPONDER.0, C::INITIATOR.1),
        ] {
            // Whether the service and the testing interface give `z`.
            let gives = |z: &[u8]| {
                [
                    C::shared(d, peer).unwrap() == z,
                    C::internal(d, peer).unwrap() == z,
                ]
            };
            assert_eq!(gives(C::Z), [true; 2]);
            let mut changed = C::Z.to_vec();
            changed[0] ^= 1;
            assert_eq!(gives(&changed), [false; 2]);
        }
    }
    start_module();
    check::<P256>();
    check::<P384>();
}

/// `1 · Q` and `(n − 1) · Q = −Q` have the x-coordinate of `Q`. Zero, `n`
/// and larger values are no private keys.
#[test]
fn the_primitive_takes_private_keys_from_1_to_n_less_1() {
    fn check<C: Curve>(n_less_1: &[u8]) {
        let peer = C::RESPONDER.1;
        let x = &peer[1..=C::N];
        let mut one = vec![0; C::N];
        one[C::N - 1] = 1;
        // Under Miri `n − 1` on P-256 alone, for the cost of a multiplication.
        if !cfg!(miri) {
            assert_eq!(C::internal(&one, peer).unwrap(), x);
        }
        if !cfg!(miri) || C::N == 32 {
            assert_eq!(C::internal(n_less_1, peer).unwrap(), x);
        }

        let mut n = n_less_1.to_vec();
        n[C::N - 1] += 1;
        // `n` alone under Miri, for the cost of the peer key's validation.
        let left_out = if cfg!(miri) { 2 } else { 0 };
        let refused = [vec![0; C::N], vec![0xff; C::N], n];
        for d in refused.into_iter().skip(left_out) {
            assert_eq!(C::internal(&d, peer), Err(Error::InvalidInput), "{d:x?}");
        }
    }
    start_module();
    check::<P256>(&bytes::<32>(P256::N_LESS_1));
    check::<P384>(&bytes::<48>(P384::N_LESS_1));
}

#[test]
fn an_invalid_peer_key_is_refused() {
    fn check<C: Curve>() {
        let peers = invalid_peers::<C>();
        assert_eq!(peers.len(), 5);
        for (what, peer) in peers {
            let d = C::INITIATOR.0;
            assert_eq!(C::shared(d, &peer), Err(Error::InvalidInput), "{what}");
            assert_eq!(C::internal(d, &peer), Err(Error::InvalidInput), "{what}");
        }
        assert!(is_operational());
    }
    start_module();
    check::<P256>();
    check::<P384>();
}

/// The pair is that of a party of RFC 5903 when the generator gives the
/// party's private key less one, so the two parties of the example agree.
#[test]
fn a_generated_pair_is_d_and_its_public_key() {
    fn check<C: Curve>() {
        for (party, peer) in [(C::INITIATOR, C::RESPONDER), (C::RESPONDER, C::INITIATOR)] {
            let mut rbg = Generator::new::<C>(Draw::Initiator);
            rbg.d = party.0.to_vec();
            let (pair, validated) = steps(|| C::generate(&mut rbg));
            let (d, q) = pair.unwrap();
            assert_eq!((d.as_slice(), q.as_slice()), party);
            assert_eq!(rbg.calls, 1);
            // Full validation of the new public key, and of the responder's
            // in the pairwise consistency test.
            assert_eq!(validated, 1234_1234);
            assert_eq!(C::shared(&d, peer.1).unwrap(), C::Z);
        }
    }
    start_module();
    check::<P256>();
    check::<P384>();
}

#[test]
fn the_pairwise_test_compares_the_two_secrets() {
    let point = |q| Point::from_sec1_uncompressed_validated(q).unwrap();
    let v = &P256_VECTORS;
    let own = point(&v.initiator_public);
    assert!(pair_agrees_p256(&v.initiator_private, &own));
    assert!(!pair_agrees_p256(
        &v.initiator_private,
        &point(&v.responder_public)
    ));
    assert!(!pair_agrees_p256(&small(2), &own));
    assert!(!pair_agrees_p256(&small(0), &own));

    let point = |q| Point384::from_sec1_uncompressed_validated(q).unwrap();
    let v = &P384_VECTORS;
    let own = point(&v.initiator_public);
    assert!(pair_agrees_p384(&v.initiator_private, &own));
    assert!(!pair_agrees_p384(
        &v.initiator_private,
        &point(&v.responder_public)
    ));
    assert!(!pair_agrees_p384(&small(2), &own));
    assert!(!pair_agrees_p384(&small(0), &own));
}

/// The generator's strength is read before a draw, and its bound is the
/// curve's own.
#[test]
fn a_generator_below_the_strength_is_refused_before_a_draw() {
    fn check<C: Curve>() {
        let mut rbg = Generator {
            draw: Draw::ThenError,
            ..Generator::weak::<C>()
        };
        assert_eq!(C::generate(&mut rbg), Err(Error::RbgTooWeak));
        assert_eq!(rbg.calls, 0);

        rbg.strength = C::STRENGTH;
        assert_eq!(
            C::generate(&mut rbg),
            Err(Error::Rbg(RbgError::ReseedRequired))
        );
        assert_eq!(rbg.calls, 1);
        assert!(is_operational());
    }
    start_module();
    check::<P256>();
    check::<P384>();
}

/// Each known-answer test fails when any one of its five vectors is another
/// valid value, so both directions are computed and compared. It fails when
/// the altered key is accepted, and it refuses that key at the curve
/// equation.
#[test]
fn a_known_answer_test_reads_every_vector() {
    macro_rules! check {
        ($known_answer:ident, $vectors:ident) => {
            assert_eq!($known_answer(&$vectors), Ok(()));
            let mut vectors = [$vectors, $vectors, $vectors, $vectors, $vectors];
            vectors[0].initiator_private = small(2);
            vectors[1].initiator_public = $vectors.responder_public;
            vectors[2].responder_private = small(2);
            vectors[3].responder_public = $vectors.initiator_public;
            *vectors[4].shared_secret.last_mut().unwrap() ^= 1;
            for (i, altered) in vectors.iter().enumerate() {
                assert_eq!($known_answer(altered), Err(SelfTestFailure), "vector {i}");
            }
        };
    }
    fn refuses_the_altered_key<C: Curve>() {
        let (answer, begun) = steps(C::known_answer);
        assert_eq!(answer, Ok(()));
        // Two validations and the first three steps of a third one: eleven
        // digits, at which the record stays at its largest value.
        assert_eq!(begun, u32::MAX);
        seam::accept_altered_key();
        assert_eq!(C::known_answer(), Err(SelfTestFailure));
        assert_eq!(C::known_answer(), Ok(()));
    }
    start_module();
    // Under Miri one altered vector of P-256, for the cost of each test.
    if cfg!(miri) {
        let mut altered = P256_VECTORS;
        *altered.shared_secret.last_mut().unwrap() ^= 1;
        assert_eq!(known_answer_p256(&altered), Err(SelfTestFailure));
        return;
    }
    check!(known_answer_p256, P256_VECTORS);
    check!(known_answer_p384, P384_VECTORS);
    refuses_the_altered_key::<P256>();
    refuses_the_altered_key::<P384>();
}

/// The private keys are in `[2, n − 2]` and the public keys pass full
/// validation.
#[test]
fn self_test_vectors_are_in_range() {
    /// Arrays of one length compare as the big-endian integers they hold.
    fn in_range<const N: usize>(d: &[u8; N], n_less_1: &[u8; N]) -> bool {
        *d > small(1) && d < n_less_1
    }
    let n_less_1 = bytes(P256::N_LESS_1);
    let v = &P256_VECTORS;
    assert!(in_range(&v.initiator_private, &n_less_1));
    assert!(in_range(&v.responder_private, &n_less_1));
    assert!(!in_range(&small(1), &n_less_1));
    assert!(!in_range(&n_less_1, &n_less_1));
    // Not under Miri, for the cost of each validation, which every shared
    // secret makes as well.
    let public = |keys| if cfg!(miri) { Vec::new() } else { keys };
    for q in public(vec![&v.initiator_public[..], &v.responder_public[..]]) {
        assert!(Point::from_sec1_uncompressed_validated(q.try_into().unwrap()).is_some());
    }

    let n_less_1 = bytes(P384::N_LESS_1);
    let v = &P384_VECTORS;
    assert!(in_range(&v.initiator_private, &n_less_1));
    assert!(in_range(&v.responder_private, &n_less_1));
    for q in public(vec![&v.initiator_public[..], &v.responder_public[..]]) {
        assert!(Point384::from_sec1_uncompressed_validated(q.try_into().unwrap()).is_some());
    }
}

/// A key generation that is refused before its first draw clears the switch,
/// and `disarm` clears every one.
#[test]
fn a_switch_of_the_seam_does_not_stay_armed() {
    fn check<C: Curve>() {
        let mut rbg = Generator::new::<C>(Draw::Initiator);
        // `corrupt_next_pk` puts the initiator's public key in place of the
        // new one, which changes nothing for the initiator's own `d`.
        rbg.d = C::RESPONDER.0.to_vec();
        seam::corrupt_next_pk();
        assert_eq!(
            C::generate(&mut Generator::weak::<C>()),
            Err(Error::RbgTooWeak)
        );
        // The refusal alone under Miri, for the cost of each generation.
        if cfg!(miri) {
            return;
        }
        assert!(C::generate(&mut rbg).is_ok());

        for arm in [
            seam::corrupt_next_pk,
            seam::fail_own_key_validation,
            seam::reject_draws,
        ] {
            arm();
            seam::disarm();
            assert!(C::generate(&mut rbg).is_ok());
        }
        seam::fail_after_shared_secret();
        seam::fail_self_test();
        seam::accept_altered_key();
        seam::disarm();
        assert!(C::generate(&mut rbg).is_ok());
        assert!(C::shared(C::INITIATOR.0, C::RESPONDER.1).is_ok());
        assert_eq!(C::known_answer(), Ok(()));
        assert!(is_operational());
    }
    start_module();
    check::<P256>();
    check::<P384>();
}

// ------------------------------------------------------------------
// Cases with a process of their own
// ------------------------------------------------------------------

/// Set in a child process to its parent and the case it runs.
const CHILD: &str = "OXICRYPT_ECDH_CASE";

/// The profile and the error state are one-way and belong to the process.
/// Runs each of `cases` in a child process that runs `test`, by its full
/// name, alone.
///
/// Panics when [`CHILD`] was left in the environment, as
/// [`isolated::case_from_parent`] says. Miri starts no process: there
/// `scripts/run-miri.sh` sets the variable to the case to run in place.
fn in_own_process(test: &str, cases: &[(&str, fn())]) {
    if let Ok(value) = std::env::var(CHILD) {
        let only = if cfg!(miri) {
            &value
        } else {
            isolated::case_from_parent(CHILD, &value)
        };
        let (_, case) = cases.iter().find(|(name, _)| *name == only).unwrap();
        case();
        return;
    }
    for (name, _) in cases {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(test)
            .args(isolated::CHILD_ARGS)
            .env(CHILD, isolated::value_for_child(name))
            .output()
            .unwrap();
        let stdout = std::string::String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{name} did not pass in its own process:\n{stdout}{}",
            std::string::String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Brings the module to `Operational` under `profile`.
fn start_under(profile: AlgorithmProfile) {
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
}

/// What a service returns in the error state.
const IN_ERROR_STATE: Error = Error::NotOperational {
    current: State::Error,
};

/// Asserts that both services of the curve return `refusal`, for a generator
/// that is too weak and a peer key that is invalid, before they draw or
/// validate anything.
fn refused_at_the_gate<C: Curve>(refusal: Error) {
    let mut rbg = Generator::weak::<C>();
    assert_eq!(C::generate(&mut rbg), Err(refusal));
    assert_eq!(rbg.calls, 0);
    for (what, peer) in invalid_peers::<C>() {
        let (answer, validated) = steps(|| C::shared(C::INITIATOR.0, &peer));
        assert_eq!(answer, Err(refusal), "{what}");
        assert_eq!(validated, 0, "{what}");
    }
}

fn restricted<C: Curve>() -> Error {
    Error::AlgorithmRestricted {
        service: C::SERVICE,
    }
}

/// The module state is checked before the profile, and the profile before
/// the generator and the peer key. CNSA 1.0 admits P-384 and not P-256.
#[test]
fn the_gate_comes_first_and_is_the_curves_own() {
    fn admitted<C: Curve>() {
        // Under Miri the answer to an invalid peer key shows that the curve
        // is admitted, for the cost of a generation.
        if cfg!(miri) {
            for (what, peer) in invalid_peers::<C>() {
                let answer = C::shared(C::INITIATOR.0, &peer);
                assert_eq!(answer, Err(Error::InvalidInput), "{what}");
            }
            return;
        }
        let mut rbg = Generator::new::<C>(Draw::Initiator);
        let (d, _) = C::generate(&mut rbg).unwrap();
        assert_eq!(C::shared(&d, C::RESPONDER.1).unwrap(), C::Z);
    }
    in_own_process(
        "ecdh::tests::the_gate_comes_first_and_is_the_curves_own",
        &[
            ("cnsa 1.0", || {
                start_under(AlgorithmProfile::Cnsa1);
                // A refused key generation clears the switch, so P-384 does
                // not meet it.
                seam::fail_own_key_validation();
                refused_at_the_gate::<P256>(restricted::<P256>());
                admitted::<P384>();
            }),
            ("cnsa 2.0", || {
                start_under(AlgorithmProfile::Cnsa2);
                refused_at_the_gate::<P256>(restricted::<P256>());
                refused_at_the_gate::<P384>(restricted::<P384>());
            }),
            ("cnsa 2.0 in the error state", || {
                start_under(AlgorithmProfile::Cnsa2);
                enter_error_state("simulated fault");
                refused_at_the_gate::<P256>(IN_ERROR_STATE);
                refused_at_the_gate::<P384>(IN_ERROR_STATE);
                assert_eq!(P256::known_answer(), Err(SelfTestFailure));
                assert_eq!(P384::known_answer(), Err(SelfTestFailure));
                assert_eq!(
                    p256_keygen::sample_scalar_internal(&mut Generator::weak::<P256>()),
                    Err(IN_ERROR_STATE)
                );
                assert_eq!(
                    p384_keygen::sample_scalar_internal(&mut Generator::weak::<P384>()),
                    Err(IN_ERROR_STATE)
                );
                for (_, peer) in invalid_peers::<P256>() {
                    assert_eq!(
                        P256::internal(P256::INITIATOR.0, &peer),
                        Err(IN_ERROR_STATE)
                    );
                }
                for (_, peer) in invalid_peers::<P384>() {
                    assert_eq!(
                        P384::internal(P384::INITIATOR.0, &peer),
                        Err(IN_ERROR_STATE)
                    );
                }
            }),
        ],
    );
}

/// Runs `tests` as the power-up self-tests.
fn initialize(tests: &[KatEntry]) -> Result<(), Error> {
    oxicrypt_module::initialize_with_tests(
        &[KatEntry {
            name: "integrity not verifiable in an unsigned test binary",
            run: || Ok(()),
        }],
        tests,
    )
}

/// The testing interface answers during the power-up self-tests, on the
/// thread that runs them. The services do not.
#[test]
fn the_testing_interface_answers_during_the_self_tests() {
    fn check<C: Curve>() {
        assert_eq!(state(), State::SelfTest);
        let (d, peer) = (C::INITIATOR.0, C::RESPONDER.1);
        // Under Miri the answer is that to an invalid peer key, for the cost
        // of a multiplication.
        if cfg!(miri) {
            for (what, peer) in invalid_peers::<C>() {
                assert_eq!(C::internal(d, &peer), Err(Error::InvalidInput), "{what}");
            }
        } else {
            assert_eq!(C::internal(d, peer).unwrap(), C::Z);
        }
        let refusal = Error::NotOperational {
            current: State::SelfTest,
        };
        assert_eq!(C::shared(d, peer), Err(refusal));
    }
    in_own_process(
        "ecdh::tests::the_testing_interface_answers_during_the_self_tests",
        &[("both curves", || {
            let entry = KatEntry {
                name: "the testing interface",
                run: || {
                    check::<P256>();
                    check::<P384>();
                    Ok(())
                },
            };
            assert_eq!(initialize(&[entry]), Ok(()));
        })],
    );
}

#[test]
fn a_failed_known_answer_test_fails_initialization() {
    fn fault(entry: usize) {
        seam::fail_self_test();
        let test = KATS[entry];
        assert_eq!(
            initialize(&[test]),
            Err(Error::SelfTestFailed { test: test.name })
        );
        assert_eq!(state(), State::Error);
    }
    in_own_process(
        "ecdh::tests::a_failed_known_answer_test_fails_initialization",
        &[
            ("no fault", || {
                assert_eq!(KATS.len(), 2);
                assert_eq!(initialize(KATS), Ok(()));
                assert_eq!(state(), State::Operational);
            }),
            ("p256", || fault(0)),
            ("p384", || fault(1)),
        ],
    );
}

#[cfg(feature = "fault-injection")]
pub(super) use counted::key_is_wiped_on_every_return;

#[cfg(feature = "fault-injection")]
mod counted {
    use super::super::seam::{WipedBytes, wiped_by};
    use super::*;

    /// What a call wiped, for the curve it ran on.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Wiped {
        key: usize,
        secret: usize,
        draw: usize,
        public_key: usize,
    }

    /// The counters of `C`. The other curve's must not have moved.
    fn of<C: Curve>(wiped: WipedBytes) -> Wiped {
        let p256 = (wiped.p256_private_key, wiped.p256_shared_secret);
        let p384 = (wiped.p384_private_key, wiped.p384_shared_secret);
        let ((key, secret), other) = if C::N == 32 {
            (p256, p384)
        } else {
            (p384, p256)
        };
        assert_eq!(other, (0, 0));
        Wiped {
            key,
            secret,
            draw: wiped.draw,
            public_key: wiped.public_key,
        }
    }

    /// The shared-secret call on the initiator's key with a valid or an
    /// invalid peer key, and what it wiped. The caller drops a returned
    /// secret before the count.
    fn shared<C: Curve>(valid: bool) -> (Result<Vec<u8>, Error>, Wiped) {
        let mut peer = C::RESPONDER.1.to_vec();
        if !valid {
            *peer.last_mut().unwrap() ^= 1;
        }
        let (answer, wiped) = wiped_by(|| C::shared(C::INITIATOR.0, &peer));
        (answer, of::<C>(wiped))
    }

    pub(in super::super) fn key_is_wiped_on_every_return() {
        fn answered<C: Curve>() {
            start_module();
            // The call wipes its own copy of `Z`, and the caller the answer.
            let both = Wiped {
                key: C::N,
                secret: 2 * C::N,
                ..Wiped::default()
            };
            // Not under Miri, for the cost of a multiplication.
            if !cfg!(miri) {
                assert_eq!(shared::<C>(true), (Ok(C::Z.to_vec()), both));
            }
            let (answer, wiped) = shared::<C>(false);
            assert_eq!(answer, Err(Error::InvalidInput));
            assert_eq!((wiped.key, wiped.secret), (C::N, C::N));
        }
        fn refused_at_the_gate<C: Curve>(refusal: Error) {
            for valid in [true, false] {
                let key_alone = Wiped {
                    key: C::N,
                    ..Wiped::default()
                };
                assert_eq!(shared::<C>(valid), (Err(refusal), key_alone));
            }
        }
        in_own_process(
            "ecdh::key_is_wiped_on_every_return",
            &[
                ("a valid and an invalid peer key", || {
                    answered::<P256>();
                    answered::<P384>();
                }),
                ("a refusing profile", || {
                    start_under(AlgorithmProfile::Cnsa2);
                    refused_at_the_gate::<P256>(restricted::<P256>());
                    refused_at_the_gate::<P384>(restricted::<P384>());
                }),
                ("the error state", || {
                    start_module();
                    enter_error_state("simulated fault");
                    refused_at_the_gate::<P256>(IN_ERROR_STATE);
                    refused_at_the_gate::<P384>(IN_ERROR_STATE);
                }),
                ("p256, a failure during the call", || {
                    refused_after_the_work::<P256>(true);
                }),
                ("p384, a failure during the call", || {
                    refused_after_the_work::<P384>(true);
                }),
            ],
        );
    }

    /// The final state check refuses a held shared secret, or a held
    /// `InvalidInput`, and the key and the secret are wiped.
    fn refused_after_the_work<C: Curve>(valid: bool) {
        start_module();
        let expected = if valid {
            Ok(C::Z.to_vec())
        } else {
            Err(Error::InvalidInput)
        };
        assert_eq!(shared::<C>(valid).0, expected);
        seam::fail_after_shared_secret();
        assert!(is_operational());
        let both = Wiped {
            key: C::N,
            secret: C::N,
            ..Wiped::default()
        };
        assert_eq!(shared::<C>(valid), (Err(IN_ERROR_STATE), both));
        assert_eq!(state(), State::Error);
    }

    /// The same for the testing interface, whose private key is the
    /// caller's.
    fn internal_refused_after_the_work<C: Curve>(valid: bool) {
        start_module();
        let mut peer = C::RESPONDER.1.to_vec();
        if !valid {
            *peer.last_mut().unwrap() ^= 1;
        }
        let expected = if valid {
            Ok(C::Z.to_vec())
        } else {
            Err(Error::InvalidInput)
        };
        assert_eq!(C::internal(C::INITIATOR.0, &peer), expected);
        seam::fail_after_shared_secret();
        assert!(is_operational());
        let (answer, wiped) = wiped_by(|| C::internal(C::INITIATOR.0, &peer));
        let secret_alone = Wiped {
            secret: C::N,
            ..Wiped::default()
        };
        assert_eq!(
            (answer, of::<C>(wiped)),
            (Err(IN_ERROR_STATE), secret_alone)
        );
        assert_eq!(state(), State::Error);
    }

    #[test]
    fn shared_secret_refused_after_error_state() {
        in_own_process(
            "ecdh::tests::counted::shared_secret_refused_after_error_state",
            &[
                ("p256 valid", || refused_after_the_work::<P256>(true)),
                ("p256 invalid", || refused_after_the_work::<P256>(false)),
                ("p384 valid", || refused_after_the_work::<P384>(true)),
                ("p384 invalid", || refused_after_the_work::<P384>(false)),
                ("p256 internal valid", || {
                    internal_refused_after_the_work::<P256>(true);
                }),
                ("p256 internal invalid", || {
                    internal_refused_after_the_work::<P256>(false);
                }),
                ("p384 internal valid", || {
                    internal_refused_after_the_work::<P384>(true);
                }),
                ("p384 internal invalid", || {
                    internal_refused_after_the_work::<P384>(false);
                }),
            ],
        );
    }

    /// A generator that fails after it wrote its output: the output, the
    /// key and the public key are wiped, and the error is returned as it is.
    #[test]
    fn generator_error_wipes_and_stays_operational() {
        fn check<C: Curve>() {
            let mut rbg = Generator::new::<C>(Draw::ThenError);
            let (answer, wiped) = wiped_by(|| C::generate(&mut rbg));
            assert_eq!(answer, Err(Error::Rbg(RbgError::ReseedRequired)));
            let expected = Wiped {
                key: C::N,
                secret: 0,
                draw: C::N,
                public_key: 2 * C::N + 1,
            };
            assert_eq!(of::<C>(wiped), expected);
            assert!(is_operational());

            // The bytes a failed call leaves are out of range as well.
            let mut rbg = Generator::new::<C>(Draw::RejectedThenError);
            let (answer, wiped) = wiped_by(|| C::generate(&mut rbg));
            assert_eq!(answer, Err(Error::Rbg(RbgError::ReseedRequired)));
            assert_eq!(rbg.calls, 2);
            let expected = Wiped {
                draw: 2 * C::N,
                ..expected
            };
            assert_eq!(of::<C>(wiped), expected);
            assert!(is_operational());
        }
        start_module();
        check::<P256>();
        check::<P384>();
    }

    /// A generator's error and a failed conditional test are returned also
    /// when the module has failed meanwhile.
    #[test]
    fn an_error_of_key_generation_precedes_the_final_state_check() {
        fn generator<C: Curve>() {
            start_module();
            let mut rbg = Generator::new::<C>(Draw::ThenBothFail);
            let answer = C::generate(&mut rbg);
            assert_eq!(answer, Err(Error::Rbg(RbgError::ReseedRequired)));
            assert_eq!(state(), State::Error);
        }
        fn conditional<C: Curve>(arm: fn(), reason: &'static str) {
            start_module();
            arm();
            let mut rbg = Generator::new::<C>(Draw::ThenModuleFailure);
            rbg.d = C::RESPONDER.0.to_vec();
            let answer = C::generate(&mut rbg);
            assert_eq!(answer, Err(Error::ConditionalTestFailed { reason }));
            assert_eq!(state(), State::Error);
        }
        in_own_process(
            "ecdh::tests::counted::an_error_of_key_generation_precedes_the_final_state_check",
            &[
                ("p256 generator", generator::<P256>),
                ("p384 generator", generator::<P384>),
                ("p256 pairwise", || {
                    conditional::<P256>(seam::corrupt_next_pk, P256_PAIRWISE_REASON);
                }),
                ("p384 pairwise", || {
                    conditional::<P384>(seam::corrupt_next_pk, P384_PAIRWISE_REASON);
                }),
                ("p256 validation", || {
                    conditional::<P256>(seam::fail_own_key_validation, P256_VALIDATION_REASON);
                }),
                ("p384 validation", || {
                    conditional::<P384>(seam::fail_own_key_validation, P384_VALIDATION_REASON);
                }),
            ],
        );
    }

    #[test]
    fn sixty_four_rejected_draws_are_wiped_and_returned_as_an_error() {
        fn check<C: Curve>() {
            let mut rbg = Generator::new::<C>(Draw::Initiator);
            seam::reject_draws();
            let (answer, wiped) = wiped_by(|| C::generate(&mut rbg));
            assert_eq!(answer, Err(Error::Rbg(RbgError::OutputRejected)));
            let expected = Wiped {
                key: C::N,
                secret: 0,
                draw: 64 * C::N,
                public_key: 2 * C::N + 1,
            };
            assert_eq!(of::<C>(wiped), expected);
            assert_eq!(rbg.calls, 0);
            assert!(is_operational());
            // Not under Miri, for the cost of a generation.
            assert!(cfg!(miri) || C::generate(&mut rbg).is_ok());
        }
        start_module();
        check::<P256>();
        check::<P384>();
    }

    /// A pair that is returned keeps its public key. The call wipes its own
    /// copy of `d` and the two pairwise secrets. The caller drops the key
    /// before the count.
    fn generates<C: Curve>() {
        start_module();
        let mut rbg = Generator::new::<C>(Draw::Initiator);
        let (pair, wiped) = wiped_by(|| C::generate(&mut rbg));
        assert!(pair.is_ok());
        let expected = Wiped {
            key: 2 * C::N,
            secret: 2 * C::N,
            ..Wiped::default()
        };
        assert_eq!(of::<C>(wiped), expected);
    }

    /// The key generation that follows `arm` fails its conditional test
    /// with `reason` after `secrets` pairwise secrets, wipes the pair and
    /// puts the module in its error state.
    fn conditional_failure<C: Curve>(arm: fn(), reason: &'static str, secrets: usize) {
        generates::<C>();
        arm();
        assert!(is_operational());
        let mut rbg = Generator::new::<C>(Draw::Initiator);
        // The initiator's own key would agree with the one the seam puts in
        // place of the new one.
        rbg.d = C::RESPONDER.0.to_vec();
        let (answer, wiped) = wiped_by(|| C::generate(&mut rbg));
        assert_eq!(answer, Err(Error::ConditionalTestFailed { reason }));
        assert_eq!(state(), State::Error);
        let expected = Wiped {
            key: C::N,
            secret: secrets * C::N,
            draw: 0,
            public_key: 2 * C::N + 1,
        };
        assert_eq!(of::<C>(wiped), expected);
    }

    #[test]
    fn a_failed_conditional_test_wipes_the_pair_and_stops_the_module() {
        in_own_process(
            "ecdh::tests::counted::a_failed_conditional_test_wipes_the_pair_and_stops_the_module",
            &[
                ("p256 pairwise", || {
                    conditional_failure::<P256>(
                        seam::corrupt_next_pk,
                        "ECDH P-256 pairwise consistency",
                        2,
                    );
                }),
                ("p384 pairwise", || {
                    conditional_failure::<P384>(
                        seam::corrupt_next_pk,
                        "ECDH P-384 pairwise consistency",
                        2,
                    );
                }),
                ("p256 validation", || {
                    conditional_failure::<P256>(
                        seam::fail_own_key_validation,
                        "ECDH P-256 public-key validation",
                        0,
                    );
                }),
                ("p384 validation", || {
                    conditional_failure::<P384>(
                        seam::fail_own_key_validation,
                        "ECDH P-384 public-key validation",
                        0,
                    );
                }),
            ],
        );
    }

    /// The final state check of key generation refuses a pair that passed
    /// both tests.
    #[test]
    fn a_pair_is_refused_and_wiped_after_the_module_fails() {
        fn check<C: Curve>() {
            generates::<C>();
            let mut rbg = Generator::new::<C>(Draw::ThenModuleFailure);
            let (answer, wiped) = wiped_by(|| C::generate(&mut rbg));
            assert_eq!(answer, Err(IN_ERROR_STATE));
            let expected = Wiped {
                key: C::N,
                secret: 2 * C::N,
                draw: 0,
                public_key: 2 * C::N + 1,
            };
            assert_eq!(of::<C>(wiped), expected);
        }
        in_own_process(
            "ecdh::tests::counted::a_pair_is_refused_and_wiped_after_the_module_fails",
            &[("p256", check::<P256>), ("p384", check::<P384>)],
        );
    }

    /// Each entry of `KATS` names its own curve and computes on the points of
    /// that one alone.
    #[test]
    fn each_known_answer_test_is_of_its_own_curve() {
        let used = || [WipedLimbs::Point, WipedLimbs::Point384].map(|p| crate::wipe::wiped(p) > 0);
        for (entry, curve, expected) in [
            (0, "ECDH-P256 KAT (RFC 5903 §8.1 ", [true, false]),
            (1, "ECDH-P384 KAT (RFC 5903 §8.2 ", [false, true]),
        ] {
            assert!(KATS[entry].name.starts_with(curve), "entry {entry}");
            // Under Miri that of P-256 runs, for the cost of each.
            if cfg!(miri) && entry == 1 {
                continue;
            }
            // The counters are the thread's.
            let on_new_thread = std::thread::spawn(move || {
                start_module();
                assert_eq!((KATS[entry].run)(), Ok(()));
                used()
            });
            assert_eq!(on_new_thread.join().unwrap(), expected, "entry {entry}");
        }
    }

    /// `Z` stays as it is until its holder drops it.
    #[test]
    fn shared_secret_wipes_on_drop() {
        start_module();
        let vectors = &P256_VECTORS;
        let key = key_p256(vectors.initiator_private);
        let z = compute_shared_secret_p256(key, &vectors.responder_public).unwrap();
        assert_eq!(z.as_bytes(), &vectors.shared_secret);
        let ((), wiped) = wiped_by(|| drop(z));
        let expected = WipedBytes {
            p256_shared_secret: 32,
            ..WipedBytes::default()
        };
        assert_eq!(wiped, expected);
        // Under Miri P-256 alone, for the cost of a multiplication.
        if cfg!(miri) {
            return;
        }

        let vectors = &P384_VECTORS;
        let key = key_p384(vectors.initiator_private);
        let z = compute_shared_secret_p384(key, &vectors.responder_public).unwrap();
        assert_eq!(z.as_bytes(), &vectors.shared_secret);
        let ((), wiped) = wiped_by(|| drop(z));
        let expected = WipedBytes {
            p384_shared_secret: 48,
            ..WipedBytes::default()
        };
        assert_eq!(wiped, expected);
    }
}
