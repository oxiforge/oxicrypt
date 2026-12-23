//! Tests of the contract the hash types share.

use crate::common::{
    Counted, Digest, PATTERN, PublicDigest, REFUSING, UNSIGNED_TEST_BINARY, each_counted,
    each_digest, each_public, ensure_initialized, enter, isolated, isolated_case, pattern,
};
use crate::keccak::{Sponge, Sponge4};
use crate::seam::{Checkpoint, Inspect, Run, Wipe, all_calls, calls, fail_module_at, runs, wipes};
use oxicrypt_module::{
    Acceleration, Error, KatEntry, SelfTestFailure, State, acceleration, enter_error_state,
    initialize_with_tests, require_self_test_started_token, state,
};
use std::format;
use std::vec;
use std::vec::Vec;

/// The refusal of a module in its error state.
const FAILED: Error = Error::NotOperational {
    current: State::Error,
};

/// An object of `T` that absorbed the NIST message.
fn fed<T: Digest>() -> T {
    let mut h = T::internal().unwrap();
    h.feed(T::VECTOR.0);
    h
}

/// Writes a digest into its argument, or returns it.
type OutputCall = fn(&mut [u8]) -> Result<Option<Vec<u8>>, Error>;

/// Fails the module at the release checkpoint of each of the four output
/// functions of `T`, each in a process of its own.
fn release_check_cases<T: PublicDigest>(name: &str, count: &mut usize) {
    let mut case = |form: &str, call: OutputCall| {
        isolated_case(module_path!(), name, &format!("{} {form}", T::NAME), || {
            ensure_initialized();
            let mut out = vec![0; T::LEN];
            let start = all_calls();
            let returned = call(&mut out).unwrap();
            let made = all_calls() - start;
            assert!(made > 0);
            assert_eq!(returned.unwrap_or(out), T::VECTOR.1);

            let mut out = vec![PATTERN; T::LEN];
            fail_module_at(Checkpoint::Release);
            let start = all_calls();
            assert_eq!(call(&mut out), Err(FAILED));
            // The check comes after the last compression.
            assert_eq!(all_calls() - start, made);
            assert_eq!(out, vec![PATTERN; T::LEN]);
        });
        *count += 1;
    };
    case("finalize_into", |out| fed::<T>().into(out).map(|()| None));
    case("finalize", |_| fed::<T>().by_value().map(Some));
    case("one-shot", |_| T::one_shot(T::VECTOR.0).map(Some));
    case("one-shot into", |out| {
        T::one_shot_into(T::VECTOR.0, out).map(|()| None)
    });
}

/// During the self-tests, on the thread running them, `finalize_into`
/// refuses at its release check and the by-value `finalize` returns.
fn release_check_in_self_test<T: PublicDigest>() {
    let mut out = vec![PATTERN; T::LEN];
    assert_eq!(
        fed::<T>().into(&mut out),
        Err(Error::NotOperational {
            current: State::SelfTest
        })
    );
    assert_eq!(out, vec![PATTERN; T::LEN]);
    assert_eq!(fed::<T>().by_value().unwrap(), T::VECTOR.1);
}

fn release_check_entry() -> Result<(), SelfTestFailure> {
    assert_eq!(each_public!(release_check_in_self_test()), 10);
    Ok(())
}

#[test]
fn final_state_check() {
    let mut count = 0;
    each_public!(release_check_cases("final_state_check", &mut count));
    assert_eq!(count, 40);

    isolated_case(module_path!(), "final_state_check", "self-test", || {
        initialize_with_tests(
            UNSIGNED_TEST_BINARY,
            &[KatEntry {
                name: "release check in SelfTest",
                run: release_check_entry,
            }],
        )
        .unwrap();
    });
}

/// Outside this crate no sponge exists before the self-tests start: its
/// constructors refuse.
#[test]
fn sponge_absorb_refuses_before_initialization_and_unverified() {
    for (case, current) in REFUSING {
        if current == State::Error {
            continue;
        }
        isolated_case(
            module_path!(),
            "sponge_absorb_refuses_before_initialization_and_unverified",
            case,
            || {
                enter(current);
                let refused = Error::NotOperational { current };
                assert_eq!(Sponge::<136>::new_internal().err(), Some(refused));
                assert_eq!(Sponge4::<136>::new_internal().err(), Some(refused));

                let mut sponge = Sponge::<136>::new();
                sponge.absorb(&pattern(300));
                assert!(sponge.reads_zero());
                let mut out = [PATTERN; 40];
                assert_eq!(sponge.squeeze(&mut out), Err(refused));
                assert_eq!(out, [PATTERN; 40]);

                let mut sponge4 = Sponge4::<136>::new();
                sponge4.absorb_4([&pattern(300); 4]);
                assert!(sponge4.reads_zero());
                assert_eq!(all_calls(), 0);
            },
        );
    }
}

/// Work to do once the module has failed.
type Later = Vec<std::boxed::Box<dyn FnOnce()>>;

/// Absorbs now and queues the finalization by each token form.
fn queue_finalize<T: Digest + 'static>(later: &mut Later) {
    let started = require_self_test_started_token().unwrap();
    let (into, by_value, mut in_place) = (fed::<T>(), fed::<T>(), fed::<T>());
    later.push(std::boxed::Box::new(move || {
        let mut out = vec![0; T::LEN];
        into.into_with(&started, &mut out).unwrap();
        assert_eq!(out, T::VECTOR.1, "{}", T::NAME);
        assert_eq!(by_value.with(&started), T::VECTOR.1, "{}", T::NAME);
        let mut out = vec![0; T::LEN];
        in_place.in_place(&started, &mut out).unwrap();
        assert_eq!(out, T::VECTOR.1, "{}", T::NAME);
    }));
}

#[test]
fn token_forms_read_no_state() {
    isolated(module_path!(), "token_forms_read_no_state", || {
        ensure_initialized();
        let started = require_self_test_started_token().unwrap();
        let mut later = Later::new();
        assert_eq!(each_digest!(queue_finalize(&mut later)), 11);

        let mut expected = [0u8; 40];
        let mut reference = Sponge::<136>::new_with(&started);
        reference.absorb(b"sponge");
        reference.finalize(0x1f);
        reference.squeeze(&mut expected).unwrap();

        let mut sponge = Sponge::<136>::new_with(&started);
        sponge.absorb(b"sponge");
        let mut sponge4 = Sponge4::<136>::new_with(&started);
        sponge4.absorb_4([b"sponge"; 4]);

        enter_error_state("test");
        for finalize in later {
            finalize();
        }
        let mut out = [0u8; 40];
        sponge.finalize(0x1f);
        sponge.squeeze(&mut out).unwrap();
        assert_eq!(out, expected);

        let mut outs = [[0u8; 40]; 4];
        sponge4.finalize_4(0x1f);
        sponge4.squeeze_4(outs.each_mut().map(<[u8; 40]>::as_mut_slice));
        assert_eq!(outs, [expected; 4]);
        assert_eq!(state(), State::Error);
    });
}

/// The digest of `msg` by each token form, split into two updates.
fn token_forms<T: Digest>(msg: &[u8]) -> Vec<u8> {
    let started = require_self_test_started_token().unwrap();
    let mut h = T::internal().unwrap();
    let (head, tail) = msg.split_at(msg.len() / 2);
    h.feed(head);
    h.feed(tail);
    let mut out = vec![0; T::LEN];
    h.clone().into_with(&started, &mut out).unwrap();
    assert_eq!(h.clone().with(&started), out, "{}", T::NAME);
    let mut in_place = vec![0; T::LEN];
    h.in_place(&started, &mut in_place).unwrap();
    assert_eq!(in_place, out, "{}", T::NAME);
    out
}

fn messages<T: Digest>() -> [Vec<u8>; 4] {
    [0, T::BLOCK - 1, T::BLOCK, T::BLOCK + 1].map(pattern)
}

fn forms_agree<T: Digest>() {
    assert_eq!(token_forms::<T>(T::VECTOR.0), T::VECTOR.1, "{}", T::NAME);
    for msg in messages::<T>() {
        token_forms::<T>(&msg);
    }
}

fn public_forms_agree<T: PublicDigest>() {
    let mut inputs = messages::<T>().to_vec();
    inputs.push(T::VECTOR.0.to_vec());
    for msg in inputs {
        let expected = token_forms::<T>(&msg);
        let mut h = T::gated().unwrap();
        let (head, tail) = msg.split_at(msg.len() / 2);
        h.feed(head);
        h.feed(tail);
        assert_eq!(h.clone().by_value().unwrap(), expected, "{}", T::NAME);
        let mut out = vec![0; T::LEN];
        h.into(&mut out).unwrap();
        assert_eq!(out, expected, "{}", T::NAME);
    }
}

/// `finalize_into` on a refused object leaves its output unchanged.
fn refused_writes_nothing<T: PublicDigest>() {
    let started = require_self_test_started_token().unwrap();
    let mut h = fed::<T>();
    h.in_place(&started, &mut vec![0; T::LEN]).unwrap();
    let mut out = vec![PATTERN; T::LEN];
    assert_eq!(h.into(&mut out), Err(Error::InvalidInput), "{}", T::NAME);
    assert_eq!(out, vec![PATTERN; T::LEN]);
}

#[test]
fn finalize_forms_agree() {
    ensure_initialized();
    assert_eq!(each_digest!(forms_agree()), 11);
    assert_eq!(each_public!(public_forms_agree()), 10);
    assert_eq!(each_public!(refused_writes_nothing()), 10);
}

fn in_place_wipes<T: Digest>() {
    let started = require_self_test_started_token().unwrap();
    let mut expected = vec![0; T::LEN];
    fed::<T>().into_with(&started, &mut expected).unwrap();

    let mut h = fed::<T>();
    assert!(!h.reads_zero());
    let mut out = vec![0; T::LEN];
    h.in_place(&started, &mut out).unwrap();
    assert_eq!(out, expected, "{}", T::NAME);
    assert!(h.reads_zero(), "{} after a success", T::NAME);

    let mut out = vec![PATTERN; T::LEN];
    assert_eq!(h.in_place(&started, &mut out), Err(Error::InvalidInput));
    h.feed(b"more");
    assert_eq!(h.in_place(&started, &mut out), Err(Error::InvalidInput));
    assert_eq!(out, vec![PATTERN; T::LEN]);
    assert!(h.reads_zero(), "{} after a refusal", T::NAME);
}

#[test]
fn finalize_in_place_wipes() {
    ensure_initialized();
    assert_eq!(each_digest!(in_place_wipes()), 11);
}

fn one_shots_agree<T: PublicDigest>() {
    let (msg, md) = T::VECTOR;
    let mut out = vec![0; T::LEN];
    T::one_shot_into(msg, &mut out).unwrap();
    assert_eq!(out, md, "{}", T::NAME);
    assert_eq!(T::one_shot(msg).unwrap(), md, "{}", T::NAME);
}

#[test]
fn one_shot_into_matches_by_value() {
    ensure_initialized();
    assert_eq!(each_public!(one_shots_agree()), 10);
}

fn drop_wipes<T: Digest>() {
    let mut h = T::internal().unwrap();
    // Leaves both the chaining value and the buffer in use.
    h.feed(&pattern(T::BLOCK + 9));
    assert!(!h.reads_zero());
    let text = format!("{h:?}");
    assert_eq!(text, format!("{:?}", T::initial()), "{}", T::NAME);
    assert!(text.ends_with(" { .. }"), "{text}");

    let clone = h.clone();
    assert_eq!(clone.chaining(), h.chaining());
    let before = wipes(Wipe::Object);
    drop(h);
    assert_eq!(wipes(Wipe::Object), before + 1, "{}", T::NAME);
    assert!(!clone.reads_zero());
    drop(clone);
    assert_eq!(wipes(Wipe::Object), before + 2, "{} clone", T::NAME);
}

/// The crate forbids the unsafe code that reading a dropped object needs.
/// The wipe counter stands in: the destructor's wipe counts only when the
/// object reads zero after it.
#[test]
fn drop_zeroizes_state() {
    ensure_initialized();
    assert_eq!(each_digest!(drop_wipes()), 11);
}

/// Feeds `lens` in turn and checks what the buffer holds after each.
fn buffer_after<T: Digest>(lens: &[usize]) {
    let started = require_self_test_started_token().unwrap();
    // SHA-3 keeps no buffer: its bytes go straight into the state.
    let has_buffer = !T::initial().buffer().is_empty();
    let compressions = calls(T::FUNCTION);
    let scratch = wipes(T::SCRATCH);
    let portable = runs(Run::PortableCompression);

    let mut h = T::internal().unwrap();
    let total: usize = lens.iter().sum();
    let msg = pattern(total);
    let mut fed = 0;
    for len in lens {
        h.feed(&msg[fed..fed + len]);
        fed += len;
        assert_eq!(h.fill(), fed % T::BLOCK, "{} {lens:?}", T::NAME);
        if has_buffer {
            let mut expected = msg[fed - fed % T::BLOCK..fed].to_vec();
            expected.resize(T::BLOCK, 0);
            assert_eq!(h.buffer(), expected, "{} {lens:?}", T::NAME);
        }
    }
    h.in_place(&started, &mut vec![0; T::LEN]).unwrap();
    assert!(h.buffer().iter().all(|b| *b == 0));

    let made = calls(T::FUNCTION) - compressions;
    assert!(made as usize > total / T::BLOCK);
    // An accelerated compression wipes an aggregate of its own crate.
    let portable = if T::SCRATCH == Wipe::Sha256Scratch {
        runs(Run::PortableCompression) - portable
    } else {
        made
    };
    assert!(portable == made || (portable == 0 && acceleration() == Acceleration::On));
    assert_eq!(
        wipes(T::SCRATCH) - scratch,
        portable,
        "{} {lens:?}",
        T::NAME
    );
}

fn buffer_cases<T: Digest>() {
    let b = T::BLOCK;
    for lens in [
        &[1][..],
        &[b - 1],
        &[b],
        &[b + 1],
        &[3 * b + 5],
        &[1, b - 1],
        &[b - 1, b + 1],
        &[1, 3 * b + 4],
        &[b + 1, 3 * b + 5, b - 1],
    ] {
        buffer_after::<T>(lens);
    }
}

#[test]
fn buffer_holds_only_uncompressed_bytes() {
    ensure_initialized();
    assert_eq!(each_digest!(buffer_cases()), 11);

    // A sponge keeps no rate buffer.
    let mut sponge = Sponge::<136>::new_internal().unwrap();
    let (calls_before, wipes_before) = (
        calls(crate::seam::Function::Keccak),
        wipes(Wipe::KeccakScratch),
    );
    for len in [1, 135, 136, 137, 413] {
        sponge.absorb(&pattern(len));
        assert!(sponge.buffer().is_empty());
    }
    let made = calls(crate::seam::Function::Keccak) - calls_before;
    assert_eq!(made, 6);
    assert_eq!(wipes(Wipe::KeccakScratch) - wipes_before, made);
}

fn preset_reads_back<T: Counted>() {
    let b = T::BLOCK as u64;
    for bytes in [0, 1, b - 1, b, 3 * b + 5, T::BOUND - b] {
        let mut h = T::internal().unwrap();
        h.preset(bytes);
        assert_eq!(h.counted(), bytes, "{}", T::NAME);
        assert_eq!(h.fill() as u64, bytes % b, "{}", T::NAME);
        assert_eq!(h.buffer(), vec![0; T::BLOCK]);
        if bytes < b {
            let suffix = pattern(T::BLOCK + 3);
            let mut fed_zeros = T::internal().unwrap();
            fed_zeros.feed(&vec![0; bytes as usize]);
            fed_zeros.feed(&suffix);
            h.feed(&suffix);
            let started = require_self_test_started_token().unwrap();
            assert_eq!(h.with(&started), fed_zeros.with(&started), "{}", T::NAME);
        }
    }
}

#[test]
fn preset_message_len_matches_fed_zeros() {
    ensure_initialized();
    assert_eq!(each_counted!(preset_reads_back()), 7);
}

/// An algorithm self-test of [`crate::KATS`].
struct Cast {
    /// The name of its vector's row in `vendor/nist/MANIFEST.toml`.
    row: &'static str,
    /// The block length, or the rate.
    block: usize,
    /// The length of the whole digest.
    len: usize,
    msg: &'static [u8],
    md: &'static [u8],
    run: fn(&[u8], &[u8]) -> Result<(), SelfTestFailure>,
}

macro_rules! cast {
    ($row:literal, $type:ty, $run:path) => {
        Cast {
            row: $row,
            block: <$type>::BLOCK,
            len: <$type>::LEN,
            msg: <$type>::VECTOR.0,
            md: <$type>::VECTOR.1,
            run: |msg, md| $run(msg, md.try_into().unwrap()),
        }
    };
}

const CASTS: [Cast; crate::ALGORITHM_SELF_TESTS] = [
    cast!("SHA_1", crate::Sha1, crate::sha1::vector_self_test),
    cast!("SHA_224", crate::Sha224, crate::sha224::vector_self_test),
    cast!("SHA_256", crate::Sha256, crate::sha256::vector_self_test),
    cast!("SHA_384", crate::Sha384, crate::sha384::vector_self_test),
    cast!("SHA_512", crate::Sha512, crate::sha512::vector_self_test),
    cast!(
        "SHA_512_224",
        crate::Sha512_224,
        crate::sha512_t::vector_self_test_224
    ),
    cast!(
        "SHA_512_256",
        crate::Sha512_256,
        crate::sha512_t::vector_self_test_256
    ),
    cast!(
        "SHA3_224",
        crate::sha3::Sha3_224,
        crate::sha3::vector_self_test::<144, 28>
    ),
    cast!(
        "SHA3_256",
        crate::sha3::Sha3_256,
        crate::sha3::vector_self_test::<136, 32>
    ),
    cast!(
        "SHA3_384",
        crate::sha3::Sha3_384,
        crate::sha3::vector_self_test::<104, 48>
    ),
    cast!(
        "SHA3_512",
        crate::sha3::Sha3_512,
        crate::sha3::vector_self_test::<72, 64>
    ),
];

/// Each message is split inside a block. Its second part completes that block
/// and ends inside another, and one of the two parts holds a whole block
/// besides. Each expected value is a whole digest.
#[test]
fn cast_shapes() {
    let split = crate::CAST_SPLIT;
    for cast in &CASTS {
        let held = split % cast.block;
        assert_ne!(held, 0, "{}", cast.row);
        let past = cast.msg.len() - split;
        let past = past.checked_sub(cast.block - held).unwrap();
        assert_ne!(past % cast.block, 0, "{}", cast.row);
        assert!(split / cast.block + past / cast.block > 0, "{}", cast.row);
        assert_eq!(cast.md.len(), cast.len, "{}", cast.row);
    }
}

#[test]
fn cast_fails_on_any_flipped_byte() {
    ensure_initialized();
    for cast in &CASTS {
        assert_eq!((cast.run)(cast.msg, cast.md), Ok(()), "{}", cast.row);
        // Under Miri the first and the last byte, in every function.
        let step = if cfg!(miri) { cast.md.len() - 1 } else { 1 };
        for at in (0..cast.md.len()).step_by(step) {
            let mut md = cast.md.to_vec();
            md[at] ^= 0x01;
            assert_eq!(
                (cast.run)(cast.msg, &md),
                Err(SelfTestFailure),
                "{} byte {at}",
                cast.row
            );
        }
        // A message the split does not divide.
        assert_eq!((cast.run)(b"short", cast.md), Err(SelfTestFailure));
    }
}

/// The value after `key` and up to `end` in `text`.
fn field<'a>(text: &'a str, key: &str, end: char) -> &'a str {
    let (_, rest) = text.split_once(key).unwrap();
    rest.split(end).next().unwrap().trim()
}

/// Each compiled vector is the case of the vendored NIST file its manifest
/// row names, and the entry of [`crate::KATS`] at its place is named after
/// that row.
#[test]
fn cast_constants_are_the_generated_vectors() {
    let nist = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/nist");
    let read = |file: &str| std::fs::read_to_string(nist.join(file)).unwrap();
    let manifest = read("MANIFEST.toml");
    assert!(crate::KATS.len() >= CASTS.len());
    for (cast, kat) in CASTS.iter().zip(crate::KATS) {
        let row = manifest
            .lines()
            .find(|line| line.starts_with(&format!("{} = ", cast.row)))
            .unwrap();
        // `SHA_512_224` is the row of SHA-512/224.
        let algorithm = cast.row.replacen('_', "-", 1).replace('_', "/");
        let (source, msg, md) = if row.contains("len_bits") {
            let bits = field(row, "len_bits = ", ',');
            assert_eq!(bits.parse(), Ok(cast.msg.len() * 8), "{}", cast.row);
            let path = field(row, "file = \"", '"');
            let (_, stem) = path.trim_end_matches(".rsp").rsplit_once('/').unwrap();
            let file = read(path).replace('\r', "");
            let case = file
                .split_once(&format!("\nLen = {bits}\n"))
                .map(|(_, case)| case)
                .unwrap();
            (
                format!("CAVP {stem} Len={bits}"),
                field(case, "Msg = ", '\n').to_lowercase(),
                field(case, "MD = ", '\n').to_lowercase(),
            )
        } else {
            let dir = field(row, "dir = \"", '"');
            let file = read(&format!(
                "acvp-server/gen-val/json-files/{dir}/kat-slice.json"
            ));
            let group = field(row, "tgId = ", ',');
            assert_eq!(field(&file, "\"tgId\": ", ','), group, "{}", cast.row);
            let id = field(row, "tcId = ", ',');
            assert_eq!(field(&file, "\"tcId\": ", ','), id, "{}", cast.row);
            assert_eq!(
                field(&file, "\"len\": ", ',').parse(),
                Ok(cast.msg.len() * 8)
            );
            (
                format!("ACVP-Server {dir} tcId {id}"),
                field(&file, "\"msg\": \"", '"').to_lowercase(),
                field(&file, "\"md\": \"", '"').to_lowercase(),
            )
        };
        assert_eq!(kat.name, format!("{algorithm} KAT (NIST {source})"));
        assert_eq!(crate::common::hex(&msg), cast.msg, "{}", cast.row);
        assert_eq!(crate::common::hex(&md), cast.md, "{}", cast.row);
    }
}
