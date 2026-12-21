//! Large-data (`LDT`) groups of the SHA-1, SHA-2 and SHA-3 handlers.
//!
//! Each prompt has the `largeMsg` shape of `draft-ietf-acvp-sub-sha`
//! §6.3 and `draft-ietf-acvp-sub-sha3` §6.3. The group test uses full
//! lengths near 1 MiB, the ignored tests 8 GiB.
//!
//! The expected digests come from Python's `hashlib`. Near 1 MiB, for
//! content `c` and `n` bytes, each is
//! `hashlib.new(name, (c * (n // len(c) + 1))[:n]).hexdigest()`; at
//! 8 GiB the same message is fed to `update` in 64 MiB chunks.

#![allow(clippy::unwrap_used, clippy::panic)]

use acvp_harness::{dispatch, ensure_initialized, json};

/// `DE26` repeated to 8,388,608 bits, a whole number of repeats.
const WHOLE: (&str, u64, u64) = ("DE26", 16, 8_388_608);
/// `A1B2C3` repeated to 8,388,616 bits, which ends two bytes into a repeat.
const CUT: (&str, u64, u64) = ("A1B2C3", 24, 8_388_616);

/// Algorithm, revision, digest of [`WHOLE`], digest of [`CUT`].
const CASES: [(&str, &str, &str, &str); 11] = [
    (
        "SHA-1",
        "1.0",
        "814AD579CF29249B5C07AD0A48962EE30CC413D1",
        "180731B98A3680D4A4B5D09BC91355520344BBB1",
    ),
    (
        "SHA2-224",
        "1.0",
        "9622977B0B82BFFC6126F6C3527183BE97C4E716702674A8AA05B3D0",
        "F061E74E7CAEF30D36FD439F46D1DAF66483C68D3D8EA4BB606B0BE5",
    ),
    (
        "SHA2-256",
        "1.0",
        "597EA658D71260A9D5CAE09B1CB81C7CCF2975966FD84837373EC66124C63077",
        "29268128C25A911A6997FA1DBF7AB9F2C47EA1414542A35F9A67198D58C134CE",
    ),
    (
        "SHA2-384",
        "1.0",
        "FD5BFEC0509753501787902F14DD9D5F50D76E79AF0EA4F42EF2343D0F81E814A8AC914FCB6094E334C43218ED42F047",
        "10317786B06D85E0DCF7460542A81C5D990BFD380129EBC938258BD87BD3942B74A4EDEF4A7BECB60A0E4AEA3A938C34",
    ),
    (
        "SHA2-512",
        "1.0",
        "327058F331C0657D7541D1466E30672246C6D0019AA68058935CABC805A101559C4D48758FF054AB1CBD0D6F154A46B865DA8E1887D919E5B318CBE0488D1AFE",
        "DF06D6025FE8DC2777012F786DA73AAC4C7265D5B8F263750132B0C8E99750A7B6AA7DAC5406868853170C5E018D69D199975708965E17D7690C20D74F5C0AF4",
    ),
    (
        "SHA2-512/224",
        "1.0",
        "F5634AF856C27F3A01F397AB7B67FF81E2B98C05362945CB4D8E1DC4",
        "2B465C392BEAE5E73D522E13F134C4E62D237AE0B8D6922045338493",
    ),
    (
        "SHA2-512/256",
        "1.0",
        "08DB97466677BAFAF0DC968A274F21F39D616B7758F2D81CA0C28D7B12207041",
        "916406CF832ADB22DE4D460633BCA3539A2E49D018B40028B4B11E938E6CB3F9",
    ),
    (
        "SHA3-224",
        "2.0",
        "9ADA392A49C75C40245AF49DB5A1A8552063884E9443961D02639667",
        "732F1E1BE7176FDD297723449FE4E505D3DB713B04652D165F638104",
    ),
    (
        "SHA3-256",
        "2.0",
        "418B3F4AB1B1A0ABE15F1BE8B93FE1B9526AEC338EBBC162D013D5B50639CC6F",
        "E428E7741D45278E1B9F69402EEE8FC69DBC3240AFF7AE693FDEAF2357428427",
    ),
    (
        "SHA3-384",
        "2.0",
        "45614E4E982758854FDDF382DE9E461A43EA36DCECE5A19928B5A5262B1956B188864C3EBBBEA8BAAD72596BE5DF23F2",
        "E854CA66FB1491AF165FB31DB53F489E100388553A9746A3355874BEB8B51F8F809B0193EE34F7CB8B48F7702CA64250",
    ),
    (
        "SHA3-512",
        "2.0",
        "0D96265846426661FF71F1CF3B695D914CE4EBD258CE3FA6C9F70C20E75A887B4CC7A3369C08DFE09C2BACADDF0B96E1DAA5AF1DBFF5DB42047D31F55253CBB4",
        "A8AC392AF05C3836168300E7A8C65E933C4EF9AFEF3576A87CEE21B583F6823A8A89B9D38C372C310060461C3682B6EDCB7F87D4AFF12743BB32050D0A4036F4",
    ),
];

fn case(tc_id: u32, (content, content_bits, full_bits): (&str, u64, u64)) -> String {
    format!(
        r#"{{"tcId":{tc_id},"largeMsg":{{"content":"{content}","contentLength":{content_bits},"fullLength":{full_bits},"expansionTechnique":"repeating"}}}}"#
    )
}

/// Dispatches one LDT group and compares the whole response.
fn assert_answers(algorithm: &str, revision: &str, cases: &[((&str, u64, u64), &str)]) {
    ensure_initialized().unwrap();
    let mut tests = Vec::new();
    let mut answers = Vec::new();
    for (tc_id, (message, md)) in (1..).zip(cases) {
        tests.push(case(tc_id, *message));
        answers.push(format!(r#"{{"tcId":{tc_id},"md":"{md}"}}"#));
    }
    let prompt = json::parse(&format!(
        r#"{{"algorithm":"{algorithm}","revision":"{revision}","testGroups":[{{"tgId":3,"testType":"LDT","tests":[{}]}}]}}"#,
        tests.join(",")
    ))
    .unwrap();
    let response = dispatch::process(&prompt, &dispatch::with_default_handlers())
        .unwrap_or_else(|e| panic!("{algorithm}: dispatch failed: {e}"));
    assert_eq!(
        json::to_compact_string(&response),
        format!(
            r#"{{"algorithm":"{algorithm}","revision":"{revision}","testGroups":[{{"tgId":3,"tests":[{}]}}]}}"#,
            answers.join(",")
        ),
        "{algorithm}"
    );
}

#[test]
fn every_hash_answers_a_large_data_group() {
    for (algorithm, revision, whole, cut) in CASES {
        assert_answers(algorithm, revision, &[(WHOLE, whole), (CUT, cut)]);
    }
}

/// `DE26` repeated to 8 GiB, the longest message a session sends.
const EIGHT_GIB: (&str, u64, u64) = ("DE26", 16, 8 << 33);

#[test]
#[ignore = "holds an 8 GiB message in memory; run in release"]
fn sha_1_at_8_gib() {
    let md = "8F61AFDA72BCE24AD3F60128EDD5ABE1570531F0";
    assert_answers("SHA-1", "1.0", &[(EIGHT_GIB, md)]);
}

#[test]
#[ignore = "holds an 8 GiB message in memory; run in release"]
fn sha2_512_at_8_gib() {
    let md = "5025C2A9B967B0BA01F5B2B0166AAE2F121FDC231DDE496F582E232753066722CAB471D237375608528E7FC3908683EE6E2E7C2D9E3FA7C3BA0664D5D56796D0";
    assert_answers("SHA2-512", "1.0", &[(EIGHT_GIB, md)]);
}

#[test]
#[ignore = "holds an 8 GiB message in memory; run in release"]
fn sha2_256_at_8_gib() {
    let md = "A09EE212B6FA076E0B556F4BEB4809D1E2E5B108AF8859C82EF482D67E16465C";
    assert_answers("SHA2-256", "1.0", &[(EIGHT_GIB, md)]);
}

#[test]
#[ignore = "holds an 8 GiB message in memory; run in release"]
fn sha3_512_at_8_gib() {
    let md = "480E0E4E1B7666B166C6BB3AFDA7384D1EC2E9F8E465C72A13B62B675EAEAA207B05944CB411B7D5F7EB316EB0981DAC5630D1BB10EA9BEBA08973911F8236EB";
    assert_answers("SHA3-512", "2.0", &[(EIGHT_GIB, md)]);
}
