//! The comparisons that [`super`] finds, each with its kind and its reason.

use super::{Entry, Kind};

type Compared = &'static [&'static str];

/// Where the operands of a known-answer comparison come from.
const KNOWN_ANSWER: &str = "One side is computed by a self-test from inputs fixed in the source, \
     the other is the answer fixed in the source.";

/// A comparison of a self-test with its known answer.
const fn known(file: &'static str, function: &'static str, compared: Compared) -> Entry {
    public(file, function, compared, KNOWN_ANSWER)
}

const fn public(
    file: &'static str,
    function: &'static str,
    compared: Compared,
    reason: &'static str,
) -> Entry {
    Entry {
        file,
        function,
        compared,
        kind: Kind::Public,
        reason,
    }
}

const fn number(
    file: &'static str,
    function: &'static str,
    compared: Compared,
    reason: &'static str,
) -> Entry {
    Entry {
        file,
        function,
        compared,
        kind: Kind::Number,
        reason,
    }
}

const fn not_moved(
    (family, document): (&'static str, Option<&'static str>),
    file: &'static str,
    function: &'static str,
    compared: Compared,
    reason: &'static str,
) -> Entry {
    Entry {
        file,
        function,
        compared,
        kind: Kind::NotMoved { family, document },
        reason,
    }
}

// The families whose comparisons are not moved, as §12.3 of the Security
// Policy names them, each with the document that moves them.
const RSA: (&str, Option<&str>) = ("RSA", None);
const ECDH: (&str, Option<&str>) = ("ECDH", None);
const EDDSA: (&str, Option<&str>) = ("EdDSA", None);
const ML_KEM: (&str, Option<&str>) = ("ML-KEM", None);
const ML_DSA: (&str, Option<&str>) = ("ML-DSA", None);
const SLH_DSA: (&str, Option<&str>) = ("SLH-DSA", None);

const AES_SELF_TESTS: &str = "crates/oxicrypt-aes/src/implementations.rs";
const AES_KAT: &str = "crates/oxicrypt-aes/src/kat.rs";
const CMAC_KAT: &str = "crates/oxicrypt-cmac/src/kat.rs";
const DRBG_KAT: &str = "crates/oxicrypt-drbg/src/kat.rs";
const ECDH_LIB: &str = "crates/oxicrypt-ecdh/src/lib.rs";
const ED25519: &str = "crates/oxicrypt-eddsa/src/ed25519.rs";
const EDWARDS: &str = "crates/oxicrypt-eddsa/src/edwards.rs";
const COLLECTION: &str = "crates/oxicrypt-entropy/src/collection.rs";
const RAW: &str = "crates/oxicrypt-entropy/src/raw.rs";
const IMAGEREAD: &str = "crates/oxicrypt-imageread/src/lib.rs";
const ACQUIRE: &str = "crates/oxicrypt-integrity/src/acquire.rs";
const KEY_RECORD: &str = "crates/oxicrypt-integrity/src/key.rs";
const SLOT: &str = "crates/oxicrypt-integrity/src/slot.rs";
const TRIE: &str = "crates/oxicrypt-integrity/src/trie.rs";
const VERIFY: &str = "crates/oxicrypt-integrity/src/verify.rs";
const KDF: &str = "crates/oxicrypt-kdf/src/lib.rs";
const ML_DSA_CAST: &str = "crates/oxicrypt-ml-dsa/src/cast.rs";
const ML_KEM_CAST: &str = "crates/oxicrypt-ml-kem/src/cast.rs";
const MODULE: &str = "crates/oxicrypt-module/src/lib.rs";
const OAEP: &str = "crates/oxicrypt-rsa/src/oaep.rs";
const SLH_DSA_CAST: &str = "crates/oxicrypt-slh-dsa/src/cast.rs";
const SLH_DSA_IMPL: &str = "crates/oxicrypt-slh-dsa/src/slh_dsa_impl.rs";
const TLS_KDF: &str = "crates/oxicrypt-tls-kdf/src/lib.rs";
const XOF: &str = "crates/oxicrypt-xof/src/lib.rs";

const LIMBS: Compared = &["acc |= self.limbs[i] ^ other.limbs[i]", "fn ct_eq"];
const FIELD_ELEMENT: &str = "Two field elements, limb by limb. Through `is_zero` it finds the point \
     at infinity in scalar multiplication, where the coordinate is computed from the private key \
     or the nonce and is secret. It also serves the check of a public key and the point addition \
     of signature verification. Those values are public, but for the signature that the pairwise \
     consistency test of a new key makes, verifies and does not release.";
const SCALAR: &str = "Two scalars modulo the group order, limb by limb. Through `is_zero` it tests \
     the private key and the nonce, which are secret, and `r` and `s` of a signature being made, \
     which are secret until it is released. Signature verification tests its `r` and `s` with it \
     and compares `r` with the one it computes. Those are public, but for the signature that the \
     pairwise consistency test of a new key makes, verifies and does not release.";
const RSA_CHECK: &str = "Two big integers, limb by limb. It compares the input of an RSA private \
     operation by the Chinese remainder theorem with the one computed back from the result. The \
     value computed back is secret, because after a fault it can reveal a prime.";
const RSA_CHECK_2048: &str = "Two big integers, limb by limb. It compares the input of an RSA \
     private operation by the Chinese remainder theorem with the one computed back from the \
     result. The value computed back is secret, because after a fault it can reveal a prime. The \
     range check of a ciphertext also uses it, on public values.";
const TEST_INVERSE: &str = "Two big integers, limb by limb. Outside tests only `modinv_odd` calls \
     it, which only tests call, so it compares no secret of the module.";
const WITNESSES: &str = "Big integers of the Miller-Rabin test: a witness drawn from the random bit \
     generator against 0 and 1, and its powers modulo the candidate for a prime against 1 and one \
     less than the candidate. The witness is not released. The candidate and the powers are \
     secret, and the derived `==` and `!=` compare them.";
const PRIMES: &str = "Two big integers: the primes of an RSA key, which must differ. They are \
     secret, and the derived `!=` compares them.";
const SAMPLES: &str = "Single noise samples, each a number of eight bits, against an earlier \
     one. They are secret, and the test branches on the result.";
const IMAGE_BYTES: &str = "Bytes of the module's own file and of its loaded image, which anyone \
     who has the file can read.";
const MARKER: &str = "Bytes of a signed record of the module's image against a marker fixed in \
     the source.";
const KEY_MARKER: &str = "Bytes of a file or of the loaded image against the markers of the \
     record that holds the public verifying key. The tool that signs the module searches the \
     whole file for them.";
const SLOT_FIELDS: &str = "Addresses, offsets, lengths and kinds from the signed record of the \
     module's image. They describe the public file.";
const SYMBOLS: &str = "Names of libraries and symbols and offsets, from the export tables of \
     system libraries and the signed record of the module's image.";
const DATASET: &str = "Names and paths of the files of a collected dataset, which its manifest \
     publishes.";
const JSON: &str = "The text of a dataset's metadata file and of its schema, against words \
     fixed in the source and against each other.";

/// The table, in the order of the paths.
pub(super) const TABLE: &[Entry] = &[
    // ----- AES -----
    known(
        AES_SELF_TESTS,
        "block_matches",
        &["bytes != block.ciphertext", "bytes == block.recovered"],
    ),
    known(
        AES_SELF_TESTS,
        "gcm_matches",
        &[
            "back == vector.recovered",
            "ct != vector.ciphertext",
            "tag != vector.tag",
        ],
    ),
    known(
        AES_KAT,
        "self_test_ecb_aes128",
        &["blk != ONE_BLOCK_CT128", "blk != ONE_BLOCK_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ecb_aes192",
        &["blk != ONE_BLOCK_CT192", "blk != ONE_BLOCK_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ecb_aes256",
        &["blk != ONE_BLOCK_CT256", "blk != ONE_BLOCK_PT"],
    ),
    known(
        AES_KAT,
        "self_test_cbc_aes128",
        &["ct != CBC128_CT", "back != SP38A_PT"],
    ),
    known(
        AES_KAT,
        "self_test_cbc_aes192",
        &["ct != CBC192_CT", "back != SP38A_PT"],
    ),
    known(
        AES_KAT,
        "self_test_cbc_aes256",
        &["ct != CBC256_CT", "back != SP38A_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ctr_aes128",
        &["ct != CTR128_CT", "back != SP38A_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ctr_aes192",
        &["ct != CTR192_CT", "back != SP38A_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ctr_aes256",
        &["ct != CTR256_CT", "back != SP38A_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ctr_aes256_prefix",
        &["ct[..] != CTR256_CT[..CTR_PREFIX_LEN]", "back[..] != *pt"],
    ),
    known(
        AES_KAT,
        "self_test_gcm_aes128",
        &["ct != GCM128_CT", "tag != GCM128_TAG", "back != GCM_PT"],
    ),
    known(
        AES_KAT,
        "self_test_gcm_aes192",
        &["ct != GCM192_CT", "tag != GCM192_TAG", "back != GCM_PT"],
    ),
    known(
        AES_KAT,
        "self_test_gcm_aes256",
        &["ct != GCM256_CT", "tag != GCM256_TAG", "back != GCM_PT"],
    ),
    known(
        AES_KAT,
        "self_test_gcm_aes256_case16",
        &[
            "ct != GCM256_C16_CT",
            "tag != GCM256_C16_TAG",
            "back != GCM256_C16_PT",
        ],
    ),
    public(
        AES_KAT,
        "self_test_gcm_aes256_rejected_tag",
        &["out != [0xa5u8; 60]"],
        "The output buffer of a self-test, which must still hold the fill the source gives it.",
    ),
    known(
        AES_KAT,
        "self_test_kw_aes128_pt128",
        &["ct != RFC3394_41_CT", "back != RFC3394_PT_128"],
    ),
    known(
        AES_KAT,
        "self_test_kw_aes192_pt128",
        &["ct != RFC3394_42_CT", "back != RFC3394_PT_128"],
    ),
    known(
        AES_KAT,
        "self_test_kw_aes256_pt128",
        &["ct != RFC3394_43_CT", "back != RFC3394_PT_128"],
    ),
    known(
        AES_KAT,
        "self_test_kw_aes192_pt192",
        &["ct != RFC3394_44_CT", "back != RFC3394_PT_192"],
    ),
    known(
        AES_KAT,
        "self_test_kw_aes256_pt192",
        &["ct != RFC3394_45_CT", "back != RFC3394_PT_192"],
    ),
    known(
        AES_KAT,
        "self_test_kw_aes256_pt256",
        &["ct != RFC3394_46_CT", "back != RFC3394_PT_256"],
    ),
    known(
        AES_KAT,
        "self_test_kw_inverse_aes256",
        &["ct != ACVP_KW_INV_CT", "back != ACVP_KW_INV_PT"],
    ),
    public(
        AES_KAT,
        "self_test_kw_inverse_rejected_icv",
        &["out != [0u8; 104]"],
        "The output buffer of a self-test on a fixed input, which must be all zero.",
    ),
    known(
        AES_KAT,
        "self_test_kwp_aes192_7",
        &["ct != RFC5649_CT_7", "scratch[..mli] != RFC5649_PT_7[..]"],
    ),
    known(
        AES_KAT,
        "self_test_kwp_aes192_20",
        &["ct != RFC5649_CT_20", "scratch[..mli] != RFC5649_PT_20[..]"],
    ),
    known(
        AES_KAT,
        "self_test_kwp_inverse_aes256",
        &[
            "ct != ACVP_KWP_INV_CT",
            "scratch[..mli] != ACVP_KWP_INV_PT[..]",
        ],
    ),
    known(
        AES_KAT,
        "self_test_ccm_aes128",
        &["ct != CCM_VPT128_CT", "pt != CCM_VPT128_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ccm_aes192",
        &["ct != CCM_VPT192_CT", "pt != CCM_VPT192_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ccm_aes256",
        &["ct != CCM_VPT256_CT", "pt != CCM_VPT256_PT"],
    ),
    known(
        AES_KAT,
        "self_test_ccm_aes256_nonce7",
        &["ct != CCM_VNT256_CT", "pt != CCM_VNT256_PT"],
    ),
    public(
        AES_KAT,
        "self_test_ccm_aes256_rejected_tag",
        &["out != [0xa5u8; 24]"],
        "The output buffer of a self-test, which must still hold the fill the source gives it.",
    ),
    known(AES_KAT, "xts_known_answer", &["output != *expected"]),
    known(
        AES_KAT,
        "tls13_seal_known_answer",
        &["record[..] != *vector.record"],
    ),
    known(
        AES_KAT,
        "tls13_open_known_answer",
        &[
            "content_type != vector.content_type",
            "*content != *vector.content",
            "*rest != [0u8; 1]",
        ],
    ),
    known(
        AES_KAT,
        "tls12_seal_known_answer",
        &["record[..] != *vector.record"],
    ),
    known(
        AES_KAT,
        "tls12_open_known_answer",
        &[
            "content_type != vector.content_type",
            "*content != *vector.content",
        ],
    ),
    Entry {
        file: "crates/oxicrypt-aes/src/kw.rs",
        function: "kwp_icv_fault",
        compared: &["fault |= aiv[k] ^ KWP_IV_PREFIX[k]"],
        kind: Kind::Reviewed {
            document: "prd/aes.md",
        },
        reason: "In one pass it tests the four fixed bytes of the recovered integrity value, the \
                 range of the length in the other four, and the padding. The recovered value and \
                 the padding are decrypted and secret.",
    },
    public(
        "crates/oxicrypt-aes/src/record_key.rs",
        "require_usable",
        &["self.direction != Some(direction)"],
        "Whether a record key was set to seal or to open, against the call made on it: two \
         values of an enumeration, which hold no bytes.",
    ),
    // ----- AES-CMAC -----
    known(CMAC_KAT, "kat_aes128_example2", &["got == D1_EX2_TAG"]),
    known(CMAC_KAT, "kat_aes128_40_bytes", &["got == D1_EX3_TAG"]),
    known(CMAC_KAT, "kat_aes192_example2", &["got == D2_EX2_TAG"]),
    known(CMAC_KAT, "kat_aes192_40_bytes", &["got == D2_EX3_TAG"]),
    known(CMAC_KAT, "kat_aes256_example2", &["got == D3_EX2_TAG"]),
    known(CMAC_KAT, "kat_aes256_40_bytes", &["got == D3_EX3_TAG"]),
    // ----- Diffie-Hellman -----
    known(
        "crates/oxicrypt-dh/src/lib.rs",
        "self_test",
        &["z1 != KAT_Z", "z2 != KAT_Z"],
    ),
    // ----- DRBG -----
    known(DRBG_KAT, "$name", &["*out != *v.expected"]),
    known(DRBG_KAT, "run_aes128_df", &["out != AES128_DF_EXPECTED"]),
    known(DRBG_KAT, "run_aes192_df", &["out != AES192_DF_EXPECTED"]),
    known(DRBG_KAT, "run_aes256_df", &["out != AES256_DF_EXPECTED"]),
    known(DRBG_KAT, "run_hash_sha256", &["out != SHA256_EXPECTED"]),
    known(DRBG_KAT, "run_hash_sha384", &["out != SHA384_EXPECTED"]),
    known(DRBG_KAT, "run_hash_sha512", &["out != SHA512_EXPECTED"]),
    known(
        DRBG_KAT,
        "run_hmac_sha256",
        &["out != HMAC_SHA256_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_hmac_sha384",
        &["out != HMAC_SHA384_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_hmac_sha512",
        &["out != HMAC_SHA512_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_aes128_df_pr",
        &["out != AES128_DF_PR_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_aes192_df_pr",
        &["out != AES192_DF_PR_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_aes256_df_pr",
        &["out != AES256_DF_PR_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_hash_sha256_pr",
        &["out != HASH_SHA256_PR_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_hash_sha384_pr",
        &["out != HASH_SHA384_PR_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_hash_sha512_pr",
        &["out != HASH_SHA512_PR_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_hmac_sha256_pr",
        &["out != HMAC_SHA256_PR_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_hmac_sha384_pr",
        &["out != HMAC_SHA384_PR_EXPECTED"],
    ),
    known(
        DRBG_KAT,
        "run_hmac_sha512_pr",
        &["out != HMAC_SHA512_PR_EXPECTED"],
    ),
    public(
        "crates/oxicrypt-drbg/src/seed.rs",
        "select",
        &["row.arch == arch", "row.os == os"],
        "Names of a processor architecture and an operating system, from a table in the source \
         and from the build target.",
    ),
    // ----- ECDH -----
    not_moved(
        ECDH,
        ECDH_LIB,
        "pairwise_consistency_p256",
        &["z_a == z_b"],
        "Two shared secrets computed with a new private key.",
    ),
    not_moved(
        ECDH,
        ECDH_LIB,
        "pairwise_consistency_p384",
        &["z_a == z_b"],
        "Two shared secrets computed with a new private key.",
    ),
    known(ECDH_LIB, "self_test", &["z1 != KAT_Z", "z2 != KAT_Z"]),
    known(
        ECDH_LIB,
        "self_test_p384",
        &["z1 != KAT_P384_Z", "z2 != KAT_P384_Z"],
    ),
    // ----- ECDSA -----
    known(
        "crates/oxicrypt-ecdsa/src/p256_ecdsa.rs",
        "self_test",
        &["pk != KAT_PUBLIC_KEY", "sig != KAT_SIGNATURE"],
    ),
    number(
        "crates/oxicrypt-ecdsa/src/p256_field.rs",
        "ct_eq",
        LIMBS,
        FIELD_ELEMENT,
    ),
    number(
        "crates/oxicrypt-ecdsa/src/p256_scalar.rs",
        "ct_eq",
        LIMBS,
        SCALAR,
    ),
    known(
        "crates/oxicrypt-ecdsa/src/p384_ecdsa.rs",
        "self_test",
        &["pk != KAT_PUBLIC_KEY", "sig != KAT_SIGNATURE"],
    ),
    number(
        "crates/oxicrypt-ecdsa/src/p384_field.rs",
        "ct_eq",
        LIMBS,
        FIELD_ELEMENT,
    ),
    number(
        "crates/oxicrypt-ecdsa/src/p384_scalar.rs",
        "ct_eq",
        LIMBS,
        SCALAR,
    ),
    public(
        "crates/oxicrypt-ecdsa/src/seam.rs",
        "self_test_answer",
        &["armed == signature"],
        "Both sides are values of an enum that says which of a self-test's two signatures is \
         verified. No shipped build compiles the module.",
    ),
    // ----- Ed25519 -----
    known(
        ED25519,
        "self_test",
        &[
            "handle.public_key != KAT_PUBLIC_KEY",
            "pk != KAT_PUBLIC_KEY",
            "sig != KAT_SIGNATURE",
        ],
    ),
    not_moved(
        EDDSA,
        ED25519,
        "verify_internal",
        &["sb.compress() == rhs.compress()"],
        "The encodings of two points computed from the signature, the public key and the message. \
         The pairwise consistency test of a new key and of a key made from a seed also verifies a \
         signature here, and does not release it. Signing is deterministic, and a signature made \
         with a fault is not shown to be public.",
    ),
    not_moved(
        EDDSA,
        EDWARDS,
        "ct_eq",
        &["fn ct_eq"],
        "Two points, by the encodings of field elements that the `ct_eq` of the field compares. \
         Only tests call it.",
    ),
    not_moved(
        EDDSA,
        EDWARDS,
        "decompress",
        &["x.is_negative() != sign_bit", "y.to_bytes() != y_bytes"],
        "An encoded point and what is decoded from it. Signature verification passes the public \
         key and the first half of the signature, which in the pairwise consistency test is not \
         released and not shown to be public.",
    ),
    not_moved(
        EDDSA,
        "crates/oxicrypt-eddsa/src/field.rs",
        "ct_eq",
        &["diff |= a[i] ^ b[i]", "fn ct_eq"],
        "The encodings of two field elements, 32 bytes each. `decompress` calls it on values \
         computed from the public key and from the first half of the signature.",
    ),
    // ----- the entropy source -----
    public(
        COLLECTION,
        "collect_dataset_files",
        &[
            "name == MANIFEST_FILE",
            "name == SESSION_FILE",
            "path.strip_prefix(root)",
        ],
        DATASET,
    ),
    public(
        COLLECTION,
        "collect_one_boundary",
        &["characterization_capture_len(&dir) == Some(u64::from(count))"],
        "The length of a file that an earlier run wrote against the number of samples that the \
         plan of this run asks for.",
    ),
    public(
        COLLECTION,
        "is_done",
        &["h == hash"],
        "Hashes of the description of a run: the platform, the timer, the counts and the claimed \
         entropy. The session file of the tool holds those of the runs it has finished.",
    ),
    public(
        COLLECTION,
        "parse_grid_claim",
        &["lhs == rhs"],
        "Two products of numbers from the command line and from a table in the source.",
    ),
    public(COLLECTION, "write_manifest", &["a.1.cmp(&b.1)"], DATASET),
    known(
        "crates/oxicrypt-entropy/src/conditioner.rs",
        "kat_against",
        &["hasher.finalize()? == *expected"],
    ),
    number(
        "crates/oxicrypt-entropy/src/health.rs",
        "feed",
        &["sample == reference", "self.last == Some(sample)"],
        SAMPLES,
    ),
    public(RAW, "get", &["k == key"], JSON),
    number(
        RAW,
        "observe",
        &["sample == reference", "self.last == Some(sample)"],
        "Single samples of a dataset, each a number of eight bits, against an earlier one. The \
         tool writes them to files, so they are not secret.",
    ),
    public(
        RAW,
        "parse_bool",
        &[
            "self.bytes.get(self.pos..self.pos.saturating_add(4)) == Some(b\"true\")",
            "self.bytes.get(self.pos..self.pos.saturating_add(5)) == Some(b\"false\")",
        ],
        JSON,
    ),
    public(
        RAW,
        "parse_null",
        &["self.bytes.get(self.pos..self.pos.saturating_add(4)) == Some(b\"null\")"],
        JSON,
    ),
    public(
        RAW,
        "validate_node",
        &["a == value", "value != expected"],
        JSON,
    ),
    number(
        "crates/oxicrypt-entropy/src/timer.rs",
        "record",
        &["s == d"],
        "Two time differences, each a number of 64 bits. Those of the test that reads the timer \
         back to back are not secret. Those of the noise source, which is measured in the same \
         way when it is constructed, are raw noise and are treated as secret. The search stops at \
         the first equal value.",
    ),
    // ----- HMAC -----
    known(
        "crates/oxicrypt-hmac/src/lib.rs",
        "vector_self_test",
        &["out == *mac"],
    ),
    // ----- the integrity test -----
    public(
        IMAGEREAD,
        "loaded_image",
        &[".to_bytes() == path"],
        "File paths of the images that the operating system has loaded.",
    ),
    public(
        IMAGEREAD,
        "read_self",
        &["got != wanted", "got != wanted", "status != KERN_SUCCESS"],
        "The status of a system call, and the number of bytes it read against the number asked \
         for.",
    ),
    public(
        ACQUIRE,
        "image_file",
        &["p != path"],
        "File paths of the module's image.",
    ),
    public(
        ACQUIRE,
        "locate_image_paged",
        &["m.path.as_deref() != Some(path.as_str())"],
        "File paths that the operating system lists for the process.",
    ),
    public(
        ACQUIRE,
        "locate_slice",
        &["buf != slot", "file_header != header"],
        IMAGE_BYTES,
    ),
    public(
        ACQUIRE,
        "mapped_bytes_in",
        &["m.path.as_deref() == Some(path.as_str())"],
        "File paths that the operating system lists for the process.",
    ),
    public(
        ACQUIRE,
        "places_like_the_image",
        &["run_delta == delta"],
        "Two distances between addresses and file offsets of the module's image.",
    ),
    public(
        KEY_RECORD,
        "find_key_record",
        &[
            "bytes.get(f..f.saturating_add(16)) == Some(KEY_RECORD_FOOTER_MAGIC.as_slice())",
            "bytes.get(i..i.saturating_add(16)) != Some(KEY_RECORD_HEADER_MAGIC.as_slice())",
        ],
        KEY_MARKER,
    ),
    public(
        KEY_RECORD,
        "parse_key_record",
        &[
            "bytes.get(..16) != Some(KEY_RECORD_HEADER_MAGIC.as_slice())",
            "bytes.get(KEY_RECORD_SIZE.saturating_sub(16)..) \
             != Some(KEY_RECORD_FOOTER_MAGIC.as_slice())",
        ],
        KEY_MARKER,
    ),
    public(
        SLOT,
        "combined",
        &[
            "kind == next_kind",
            "self.file_end() != Some(next.file_off)",
            "self.meta == next.meta",
            "self.rva_end() != Some(next.rva)",
        ],
        SLOT_FIELDS,
    ),
    public(
        SLOT,
        "decode_records",
        &["by_ordinal != symbol.is_empty()"],
        SLOT_FIELDS,
    ),
    public(
        SLOT,
        "is_unsigned_template",
        &[
            "bytes.get(..16) == Some(SLOT_HEADER_MAGIC.as_slice())",
            "bytes.get(OFF_FTR..) == Some(SLOT_FOOTER_MAGIC.as_slice())",
        ],
        MARKER,
    ),
    public(
        SLOT,
        "pack",
        &[
            "(last.len, last.meta, last.run & RUN_RELATIVE) \
             == (unit.len, unit.meta, unit.run & RUN_RELATIVE)",
            "e.file_off.checked_add(e.len) == Some(next.file_off)",
            "e.rva.checked_add(e.len) == Some(next.rva)",
            "last.ends() == Some((unit.rva, unit.file_off))",
        ],
        SLOT_FIELDS,
    ),
    public(
        SLOT,
        "parse",
        &[
            "a != b",
            "bytes.get(OFF_FTR..SLOT_SIZE) != Some(SLOT_FOOTER_MAGIC.as_slice())",
            "bytes.get(OFF_HDR..OFF_HDR.saturating_add(16)) != Some(SLOT_HEADER_MAGIC.as_slice())",
            "packed != wires",
            "q == r",
            "strtab_off != table_end",
            "used == next_record",
        ],
        "Fields, names and markers of the signed record of the module's image, against each other \
         and against constants in the source. They describe the public file.",
    ),
    public(
        TRIE,
        "find",
        &["l.as_slice() == library", "n.as_slice() == name"],
        SYMBOLS,
    ),
    public(
        TRIE,
        "lookup",
        &["rest.starts_with(edge)", "visited.contains(&node)"],
        SYMBOLS,
    ),
    public(
        TRIE,
        "read_image",
        &[
            "name.starts_with(b\"__LINKEDIT\\0\")",
            "name.starts_with(b\"__TEXT\\0\")",
        ],
        "The names of segments in the load commands of a loaded system library, against names \
         fixed in the source.",
    ),
    public(
        VERIFY,
        "stub_reaches",
        &["code == JMP_RIP_INDIRECT"],
        "Two bytes of a loaded system library's code against an instruction fixed in the source.",
    ),
    public(
        VERIFY,
        "verify",
        &["parsed.fields.key_id != fp"],
        "The hash of the public verifying key against the one in the signed record.",
    ),
    // ----- key derivation -----
    known(
        KDF,
        "$name",
        &["slice == key_out", "slice == key_out", "slice == key_out"],
    ),
    known(KDF, "hkdf_kat_check", &["out[..] == *expected"]),
    known(KDF, "pbkdf2_self_test_sha224", &["mk == v::DERIVED_KEY"]),
    // ----- LMS -----
    public(
        "crates/oxicrypt-lms/src/lms_impl.rs",
        "verify_internal_unguarded",
        &["diff |= computed_root[i] ^ expected_root[i]"],
        "The root computed from the signature and the message against the one in the public key. \
         The module has no LMS private key.",
    ),
    // ----- ML-DSA -----
    known(
        ML_DSA_CAST,
        "$with",
        &[
            "sha256(&[&pk, &sk])? != v::REJ_KEY_HASH",
            "sha256(&[&sig])? == v::REJ_SIG_HASH",
        ],
    ),
    known(ML_DSA_CAST, "keygen_with", &["sk == v::KEYGEN_SK"]),
    known(ML_DSA_CAST, "sign_with", &["sig == v::SIGN_SIG"]),
    not_moved(
        ML_DSA,
        "crates/oxicrypt-ml-dsa/src/ml_dsa_impl.rs",
        "ml_dsa_verify",
        &["ctilde.0 == ctilde_prime.0"],
        "The commitment hash in the signature against the one computed from the signature, the \
         public key and the message. The pairwise consistency test of a new key and of a key made \
         from a seed also verifies a signature here, and does not release it. Signing is \
         deterministic, and a signature made with a fault is not shown to be public.",
    ),
    // ----- ML-KEM -----
    known(
        ML_KEM_CAST,
        "decaps_implicit_rejection_with",
        &["decaps(&v::REJECT_DK, &v::REJECT_C).map_err(|_| SelfTestFailure)? == v::REJECT_K"],
    ),
    known(
        ML_KEM_CAST,
        "decaps_with",
        &["decaps(&v::DECAPS_DK, &v::DECAPS_C).map_err(|_| SelfTestFailure)? == v::DECAPS_K"],
    ),
    known(
        ML_KEM_CAST,
        "encaps_with",
        &["c == v::ENCAPS_C", "k == v::ENCAPS_K"],
    ),
    known(
        ML_KEM_CAST,
        "keygen_with",
        &["dk == v::KEYGEN_DK", "ek.as_slice() == expected_ek"],
    ),
    not_moved(
        ML_KEM,
        "crates/oxicrypt-ml-kem/src/field.rs",
        "ct_bytes_eq",
        &["diff |= a[i] ^ b[i]", "fn ct_bytes_eq"],
        "Decapsulation compares the received ciphertext with the re-encrypted one, whose \
         difference must stay secret. The pairwise consistency test compares two shared secrets \
         with it, and the check of a decapsulation key a hash held in that key.",
    ),
    // ----- the module -----
    public(
        MODULE,
        "<item>",
        &["d == slot"],
        "Numbers of the service list, compared when the crate is compiled.",
    ),
    public(
        MODULE,
        "implementation_status",
        &[
            "first.name == entry.name",
            "other.algorithm == entry.algorithm",
        ],
        "Names of algorithms and implementations, fixed in the source.",
    ),
    public(
        MODULE,
        "require_self_test_started",
        &["caller_owner_id().map(self_test_word) == Some(word)"],
        "The module's state word, which holds the number of the thread that runs the self-tests.",
    ),
    public(
        "crates/oxicrypt-platform/src/spin.rs",
        "lock",
        &["recorded != marked", "recorded == current"],
        "Process numbers.",
    ),
    // ----- RSA -----
    number(
        "crates/oxicrypt-rsa/src/bigint1024.rs",
        "ct_eq",
        LIMBS,
        TEST_INVERSE,
    ),
    number(
        "crates/oxicrypt-rsa/src/bigint2048.rs",
        "ct_eq",
        LIMBS,
        RSA_CHECK_2048,
    ),
    number(
        "crates/oxicrypt-rsa/src/bigint_impl.rs",
        "ct_eq",
        LIMBS,
        RSA_CHECK,
    ),
    number(
        "crates/oxicrypt-rsa/src/keygen.rs",
        "generate_2048_internal",
        &["q_try != p"],
        PRIMES,
    ),
    number(
        "crates/oxicrypt-rsa/src/keygen.rs",
        "miller_rabin",
        &[
            "cand != U1024::ZERO",
            "cand != one",
            "x == n_minus_1_ct",
            "x == n_minus_1_ct",
            "x == one",
            "x == one",
        ],
        WITNESSES,
    ),
    number(
        "crates/oxicrypt-rsa/src/keygen_impl.rs",
        "$gen",
        &["q_try != p"],
        PRIMES,
    ),
    number(
        "crates/oxicrypt-rsa/src/keygen_impl.rs",
        "miller_rabin",
        &[
            "cand != $half::ZERO",
            "cand != one",
            "x == n_minus_1_ct",
            "x == n_minus_1_ct",
            "x == one",
            "x == one",
        ],
        WITNESSES,
    ),
    known(
        "crates/oxicrypt-rsa/src/lib.rs",
        "self_test",
        &[
            "produced != KAT_SIG_BYTES",
            "pss_produced != KAT_PSS_SIG_BYTES",
        ],
    ),
    not_moved(
        RSA,
        OAEP,
        "ct_eq_u8",
        &["fn ct_eq_u8", "let x = a ^ b"],
        "OAEP decryption compares each octet of the decrypted padding with 0 and with 1.",
    ),
    not_moved(
        RSA,
        OAEP,
        "emsa_oaep_decode",
        &["bad |= db[i] ^ lhash[i]"],
        "The label hash recovered by decryption against the one of the caller's label.",
    ),
    not_moved(
        RSA,
        OAEP,
        "emsa_oaep_decode_n",
        &["bad |= db[i] ^ lhash[i]"],
        "The label hash recovered by decryption against the one of the caller's label.",
    ),
    not_moved(
        RSA,
        "crates/oxicrypt-rsa/src/pkcs1_v15.rs",
        "ct_eq",
        &["acc |= a[i] ^ b[i]", "fn ct_eq"],
        "Signature verification compares encoded messages and hash values with it. It also checks \
         signatures the module makes with a new key and does not release, and an RSA signature \
         made with a fault can reveal the key, so the operands are not shown to be public.",
    ),
    // ----- the hash functions -----
    known(
        "crates/oxicrypt-sha/src/implementations.rs",
        "matches",
        &[
            "outs.each_ref() == self.outs",
            "state.map(u32::to_be_bytes) == *words",
        ],
    ),
    public(
        "crates/oxicrypt-sha/src/seam.rs",
        "reach",
        &["armed.get() == Some(checkpoint)"],
        "Names of the points at which a test build makes a call fail.",
    ),
    known(
        "crates/oxicrypt-sha/src/sha1.rs",
        "vector_self_test",
        &["digest == *md"],
    ),
    known(
        "crates/oxicrypt-sha/src/sha224.rs",
        "vector_self_test",
        &["digest == *md"],
    ),
    public(
        "crates/oxicrypt-sha/src/sha256.rs",
        "vector_self_test",
        &["digest == *md"],
        "The digest of a message against an expected one, both given by the caller. The function \
         is public and hidden from the documentation. Its one caller in the module is the \
         self-test, which passes values fixed in the source.",
    ),
    known(
        "crates/oxicrypt-sha/src/sha3.rs",
        "vector_self_test",
        &["digest == *md"],
    ),
    known(
        "crates/oxicrypt-sha/src/sha384.rs",
        "vector_self_test",
        &["digest == *md"],
    ),
    known(
        "crates/oxicrypt-sha/src/sha512.rs",
        "vector_self_test",
        &["digest == *md"],
    ),
    known(
        "crates/oxicrypt-sha/src/sha512_t.rs",
        "vector_self_test_224",
        &["digest == *md"],
    ),
    known(
        "crates/oxicrypt-sha/src/sha512_t.rs",
        "vector_self_test_256",
        &["digest == *md"],
    ),
    // ----- SLH-DSA -----
    known(
        SLH_DSA_CAST,
        "$keygen_with",
        &["pk == v::KEYGEN_PK", "sk == v::KEYGEN_SK"],
    ),
    known(
        SLH_DSA_CAST,
        "$sign_with",
        &["sign(&v::SIG_SK, &v::SIG_MSG).map_err(|_| SelfTestFailure)? == v::SIG"],
    ),
    public(
        SLH_DSA_IMPL,
        "ht_verify",
        &["*root == *pk_root"],
        "The root computed from the signature and the message against the one in the public key.",
    ),
    not_moved(
        SLH_DSA,
        SLH_DSA_IMPL,
        "pairwise_bytes_equal",
        &["acc |= x ^ y", "fn pairwise_bytes_equal"],
        "The pairwise consistency test compares the public key with the copy of it read from the \
         private key.",
    ),
    // ----- TLS key derivation -----
    known(
        TLS_KDF,
        "tls12_kat_compare",
        &[
            "*key_block != *expected_key_block",
            "*master_secret != *expected_master_secret",
        ],
    ),
    known(
        TLS_KDF,
        "tls13_self_test",
        &[
            "via_derive != TLS13_KAT_EXPECTED",
            "via_expand != TLS13_KAT_EXPECTED",
        ],
    ),
    // ----- XMSS -----
    public(
        "crates/oxicrypt-xmss/src/lib.rs",
        "verify_internal_unguarded",
        &["diff |= computed_root[i] ^ expected_root[i]"],
        "The root computed from the signature and the message against the one in the public key. \
         The module has no XMSS private key.",
    ),
    // ----- the extendable-output functions -----
    known(
        XOF,
        "self_test_cshake128",
        &["out == KAT_CSHAKE128_EXPECTED"],
    ),
    known(
        XOF,
        "self_test_cshake256",
        &["out == KAT_CSHAKE256_EXPECTED"],
    ),
    known(XOF, "self_test_kmac128", &["tag == KAT_KMAC128_EXPECTED"]),
    known(XOF, "self_test_kmac256", &["tag == KAT_KMAC256_EXPECTED"]),
    known(
        XOF,
        "self_test_kmacxof128",
        &["out == KAT_KMACXOF128_EXPECTED"],
    ),
    known(
        XOF,
        "self_test_kmacxof256",
        &["out == KAT_KMACXOF256_EXPECTED"],
    ),
    known(
        XOF,
        "self_test_parallelhash128",
        &["out == KAT_PH128_EXPECTED"],
    ),
    known(
        XOF,
        "self_test_parallelhash256",
        &["out == KAT_PH256_EXPECTED"],
    ),
    known(
        XOF,
        "self_test_tuplehash128",
        &["out == KAT_TUPLEHASH128_EXPECTED"],
    ),
    known(
        XOF,
        "self_test_tuplehash256",
        &["out == KAT_TUPLEHASH256_EXPECTED"],
    ),
    known(XOF, "vector_self_test_128", &["out == *expected"]),
    known(XOF, "vector_self_test_256", &["out == *expected"]),
];
