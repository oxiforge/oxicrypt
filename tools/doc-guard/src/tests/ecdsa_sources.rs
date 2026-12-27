//! What the C header documents of the ECDSA verification functions, against
//! the codes and the order of `prd/ecdh-ecdsa.md`.

use super::hash_sources::{changed, collapsed};
use super::{FFI_HEADER, header_contract, read_source, returns_bullets};

/// Each function with the bullet of the inputs it refuses. A message too long
/// for SHA-384 does not fit in `msg_len`, so the P-384 bullet names none.
const FUNCTIONS: [(&str, &str); 2] = [
    (
        "oxi_ecdsa_p256_verify",
        "`InvalidInput = 5`: the public key fails validation, `r` or `s` is outside \
         `[1, n-1]`, or the message is longer than 2^61 − 1 bytes (unproven: no test hashes \
         one of 2^61 bytes here).",
    ),
    (
        "oxi_ecdsa_p384_verify",
        "`InvalidInput = 5`: the public key fails validation, or `r` or `s` is outside \
         `[1, n-1]`.",
    ),
];

const PARAMS: &str = "const uint8_t *public_key_ptr, const uint8_t *msg_ptr, \
                      uintptr_t msg_len, const uint8_t *sig_ptr";

/// Each bullet of the return codes of a function that refuses `inputs`, in
/// the order it checks.
const fn codes(inputs: &str) -> [&str; 8] {
    [
        "`NullPointer = 10`: `public_key_ptr` or `sig_ptr` is NULL.",
        "`InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`, `msg_len` exceeds \
         `SIZE_MAX / 2`, or a range runs past the end of the address space.",
        "`NotOperational = 1`: the module is not operational.",
        "`AlgorithmRestricted = 6`: the active profile does not admit the service.",
        "`NotOperational = 1`: the module leaves the operational state during the verification, \
         whichever answer it was.",
        inputs,
        "`TagMismatch = 22`: the signature does not verify.",
        "`Ok = 0`: the signature is valid.",
    ]
}

const ORDER: &str = "Returns the first of, in this order:";

/// What keeps the comment of each function in `header` from being its
/// [`codes`] under [`ORDER`].
fn header_faults(header: &str) -> Vec<String> {
    let mut faults = Vec::new();
    for (name, inputs) in FUNCTIONS {
        let Some((comment, params)) = header_contract(header, name) else {
            faults.push(format!("{name}: no one declaration with a comment"));
            continue;
        };
        if collapsed(params) != PARAMS {
            faults.push(format!("{name}: takes ({params})"));
        }
        if !collapsed(comment).contains(ORDER) {
            faults.push(format!("{name}: does not say `{ORDER}`"));
        }
        let stated = returns_bullets(comment);
        if stated != codes(inputs) {
            faults.push(format!("{name}: states {stated:?}"));
        }
    }
    faults
}

#[test]
fn ecdsa_verify_header_contracts() {
    let header = read_source(FFI_HEADER);
    assert_eq!(header_faults(&header), Vec::<String>::new());

    let null = " - `NullPointer = 10`: `public_key_ptr` or `sig_ptr` is NULL.\n";
    let range = " - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,\n   \
                 `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the\n   \
                 address space.\n";
    let left = " - `NotOperational = 1`: the module leaves the operational state during\n   \
                the verification, whichever answer it was.\n";
    let key = " - `InvalidInput = 5`: the public key fails validation";
    // Each change, and what the one fault it causes says.
    let changes = [
        (
            key.to_owned(),
            key.replace("InvalidInput = 5", "TagMismatch = 22"),
            "states",
        ),
        (left.to_owned(), String::new(), "states"),
        (format!("{null}{range}"), format!("{range}{null}"), "states"),
        (
            " - `Ok = 0`: the signature is valid.\n".to_owned(),
            " - `Ok = 0`: the signature is valid.\n - `Busy = 32`: another call runs.\n".to_owned(),
            "states",
        ),
        (
            ORDER.to_owned(),
            "Returns one of:".to_owned(),
            "does not say",
        ),
    ];
    for (name, _) in FUNCTIONS {
        let (comment, _) = header_contract(&header, name).unwrap();
        for (from, to, expected) in &changes {
            let faults = header_faults(&changed(&header, comment, &changed(comment, from, to)));
            assert!(
                matches!(&faults[..], [fault] if fault.starts_with(&format!("{name}: {expected}"))),
                "{name}, {from}: {faults:?}"
            );
        }
        let renamed = changed(&header, &format!("int {name}("), "int oxi_other(");
        assert_eq!(
            header_faults(&renamed),
            [format!("{name}: no one declaration with a comment")]
        );
    }
}
