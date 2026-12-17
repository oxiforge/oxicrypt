# DRBG CAVP traceability

This document records the exact vendored source of every power-up
known-answer test currently wired into `oxicrypt-drbg` under the
`KATS` inventory exported by `crates/oxicrypt-drbg/src/kat.rs`.

Each row identifies the vector by:

 - the SP 800-90A mechanism and configuration exercised,
 - the vendored `.rsp` file under `vendor/nist/cavp-drbg/`,
 - the CAVS section header and `COUNT` index inside that file,
 - the starting line number of the test block in the vendored file.

All vectors are drawn from the NIST CAVP DRBG Validation System
(DRBGVS) test set `drbgtestvectors`, families
`drbgvectors_no_reseed/` (non-PR value-level KATs),
`drbgvectors_pr_true/` (prediction-resistance KATs per
SP 800-90A §9.3) and `drbgvectors_pr_false/` (KATs with an explicit
reseed). The vendored `.rsp` files live under
`vendor/nist/cavp-drbg/no_reseed/`,
`vendor/nist/cavp-drbg/pr_true/` and
`vendor/nist/cavp-drbg/pr_false/`. The `pr_false/` files are the
members of `drbgvectors_pr_false.zip` of the same names, extracted
unchanged.

## Vendored source files

| File                                          | SHA-256                                                            |
| --------------------------------------------- | ------------------------------------------------------------------ |
| `vendor/.../no_reseed/CTR_DRBG.rsp`           | `93676a5cb2dd890edbd2b43386e6c627123f35333de0b09d9fb107578ca7f5d2` |
| `vendor/.../no_reseed/Hash_DRBG.rsp`          | `3b1c535abe7d56b5883e413fe2d62359e02a1bcf80097d19276f75a0c5b75939` |
| `vendor/.../no_reseed/HMAC_DRBG.rsp`          | `9fdd7f11dbbe75e0a7e19c6ae57660008dd4e74672ebb67119cab287c7aa5a79` |
| `vendor/.../pr_true/CTR_DRBG.rsp`             | `66ff3e16a93b74896d180d683e0057ed2eb5943443693963064ac245bad46f0c` |
| `vendor/.../pr_true/Hash_DRBG.rsp`            | `d0f1bb75d8745849baa3e72eaa58d729be2b713d0d250bcf23ce90380ca62da4` |
| `vendor/.../pr_true/HMAC_DRBG.rsp`            | `806f71be8d100702450191d847bbfe3c405f31cdaca219eee6918cb77a7a2f55` |
| `vendor/.../pr_false/CTR_DRBG.rsp`            | `53570f503b4de7fcfc3b26abee7288759c1e4e62f9830f2a2bb364c7eb0b3508` |
| `vendor/.../pr_false/Hash_DRBG.rsp`           | `9431681ff9646ca77aa513605c59d9ea77dccb16a1ad18ecc65dec3c5878b66c` |
| `vendor/.../pr_false/HMAC_DRBG.rsp`           | `4b7d03d4fb48c738c76baf09bd67d054514682f4fee36ff8741bec2ccd77b8d4` |
| `vendor/.../pr_false/Readme.txt`              | `27450316c6b69948a52988cd3380e29de5037c575f0717745d99c47d1d1d306f` |

## KAT inventory

### CTR_DRBG (SP 800-90A §10.2)

All three CTR_DRBG KATs use the derivation function, the only CTR_DRBG
variant the module runs, and `PredictionResistance = False`,
`PersonalizationStringLen = 0`, and `AdditionalInputLen = 0`.
Each test drives one `Instantiate` call followed by two `Generate`
calls, matching the CAVS test block layout.

| KAT name (as reported by harness)                                          | Mechanism          | Variant   | `EntropyInputLen` | `NonceLen` | `ReturnedBitsLen` | Source section       | `COUNT` | First line |
| -------------------------------------------------------------------------- | ------------------ | --------- | ----------------- | ---------- | ----------------- | -------------------- | ------- | ---------- |
| `CTR_DRBG AES-128 use df KAT (NIST CAVP DRBGVS CTR_DRBG.rsp Count=0)`      | CTR_DRBG / AES-128 | `use df`  | 128               | 64         | 512               | `[AES-128 use df]`   | 0       | 2056       |
| `CTR_DRBG AES-192 use df KAT (NIST CAVP DRBGVS CTR_DRBG.rsp Count=0)`      | CTR_DRBG / AES-192 | `use df`  | 192               | 128        | 512               | `[AES-192 use df]`   | 0       | 4104       |
| `CTR_DRBG AES-256 use df KAT (NIST CAVP DRBGVS CTR_DRBG.rsp Count=0)`      | CTR_DRBG / AES-256 | `use df`  | 256               | 128        | 512               | `[AES-256 use df]`   | 0       | 6152       |

The three CTR_DRBG KAT vectors are embedded directly in
`crates/oxicrypt-drbg/src/kat.rs` as `AES{128,192,256}_DF_*`
byte arrays. The CAVS block defines `EntropyInput`, `Nonce`,
`PersonalizationString`, two `AdditionalInput` strings (one per
Generate call), and a single `ReturnedBits` field that carries the
output of the *second* Generate call. The harness therefore runs
two back-to-back `generate_df(None, &mut out)` calls and
compares only the second against `ReturnedBits`, exactly matching
CAVS semantics.

### Hash_DRBG (SP 800-90A §10.1.1)

All three Hash_DRBG KATs use `PredictionResistance = False`,
`PersonalizationStringLen = 0`, and `AdditionalInputLen = 0`. Each
test drives `Instantiate` + two `Generate` calls; the harness
compares the output of the second Generate against
`ReturnedBits`, matching the CAVS block layout.

| KAT name (as reported by harness)                                   | Digest    | `EntropyInputLen` | `NonceLen` | `ReturnedBitsLen` | Source section | `COUNT` | First line |
| ------------------------------------------------------------------- | --------- | ----------------- | ---------- | ----------------- | -------------- | ------- | ---------- |
| `Hash_DRBG SHA-256 KAT (NIST CAVP DRBGVS Hash_DRBG.rsp Count=0)`   | SHA-256   | 256               | 128        | 1024              | `[SHA-256]`    | 0       | 4104       |
| `Hash_DRBG SHA-384 KAT (NIST CAVP DRBGVS Hash_DRBG.rsp Count=0)`   | SHA-384   | 256               | 128        | 1536              | `[SHA-384]`    | 0       | 6152       |
| `Hash_DRBG SHA-512 KAT (NIST CAVP DRBGVS Hash_DRBG.rsp Count=0)`   | SHA-512   | 256               | 128        | 2048              | `[SHA-512]`    | 0       | 8200       |

### HMAC_DRBG (SP 800-90A §10.1.2)

All three HMAC_DRBG KATs use `PredictionResistance = False`,
`PersonalizationStringLen = 0`, and `AdditionalInputLen = 0`. Each
test drives `Instantiate` + two `Generate` calls; the harness
compares the output of the second Generate against
`ReturnedBits`.

| KAT name (as reported by harness)                                    | HMAC         | `EntropyInputLen` | `NonceLen` | `ReturnedBitsLen` | Source section | `COUNT` | First line |
| -------------------------------------------------------------------- | ------------ | ----------------- | ---------- | ----------------- | -------------- | ------- | ---------- |
| `HMAC_DRBG SHA-256 KAT (NIST CAVP DRBGVS HMAC_DRBG.rsp Count=0)`    | HMAC-SHA-256 | 256               | 128        | 1024              | `[SHA-256]`    | 0       | 4104       |
| `HMAC_DRBG SHA-384 KAT (NIST CAVP DRBGVS HMAC_DRBG.rsp Count=0)`    | HMAC-SHA-384 | 256               | 128        | 1536              | `[SHA-384]`    | 0       | 6152       |
| `HMAC_DRBG SHA-512 KAT (NIST CAVP DRBGVS HMAC_DRBG.rsp Count=0)`    | HMAC-SHA-512 | 256               | 128        | 2048              | `[SHA-512]`    | 0       | 8200       |

## Prediction-resistance KATs (SP 800-90A §9.3)

Nine additional CAVP KATs exercise the SP 800-90A §9.3
prediction-resistance path via the `generate_pr` / `generate_df_pr`
wrappers on each DRBG. All use `PredictionResistance = True`,
`PersonalizationStringLen = 0`, and `AdditionalInputLen = 0`.

The CAVS record for a PR test contains two `(AdditionalInput,
EntropyInputPR)` pairs per `COUNT`, one per PR-Generate call. Each
PR-Generate first runs `Reseed(entropy_input, additional_input)`
and then `Generate(NULL)` (per §9.3.1 process step 7). With
`AdditionalInputLen = 0` both additional inputs are empty. The
harness calls the `*_pr` wrapper twice per test and compares only
the second call's output against `ReturnedBits`, matching CAVS
semantics.

| KAT name (as reported by harness)                                                | Mechanism              | Variant   | `EntropyInputLen` | `NonceLen` | `ReturnedBitsLen` | Source section       | `COUNT` | First line |
| -------------------------------------------------------------------------------- | ---------------------- | --------- | ----------------- | ---------- | ----------------- | -------------------- | ------- | ---------- |
| `CTR_DRBG AES-128 use df PR KAT (NIST CAVP DRBGVS pr_true CTR_DRBG.rsp Count=0)` | CTR_DRBG / AES-128     | `use df`  | 128               | 64         | 512               | `[AES-128 use df]`   | 0       | 2536       |
| `CTR_DRBG AES-192 use df PR KAT (NIST CAVP DRBGVS pr_true CTR_DRBG.rsp Count=0)` | CTR_DRBG / AES-192     | `use df`  | 192               | 128        | 512               | `[AES-192 use df]`   | 0       | 5064       |
| `CTR_DRBG AES-256 use df PR KAT (NIST CAVP DRBGVS pr_true CTR_DRBG.rsp Count=0)` | CTR_DRBG / AES-256     | `use df`  | 256               | 128        | 512               | `[AES-256 use df]`   | 0       | 7592       |
| `Hash_DRBG SHA-256 PR KAT (NIST CAVP DRBGVS pr_true Hash_DRBG.rsp Count=0)`      | Hash_DRBG / SHA-256    |     —     | 256               | 128        | 1024              | `[SHA-256]`          | 0       | 5064       |
| `Hash_DRBG SHA-384 PR KAT (NIST CAVP DRBGVS pr_true Hash_DRBG.rsp Count=0)`      | Hash_DRBG / SHA-384    |     —     | 256               | 128        | 1536              | `[SHA-384]`          | 0       | 7592       |
| `Hash_DRBG SHA-512 PR KAT (NIST CAVP DRBGVS pr_true Hash_DRBG.rsp Count=0)`      | Hash_DRBG / SHA-512    |     —     | 256               | 128        | 2048              | `[SHA-512]`          | 0       | 10120      |
| `HMAC_DRBG SHA-256 PR KAT (NIST CAVP DRBGVS pr_true HMAC_DRBG.rsp Count=0)`      | HMAC_DRBG / SHA-256    |     —     | 256               | 128        | 1024              | `[SHA-256]`          | 0       | 5064       |
| `HMAC_DRBG SHA-384 PR KAT (NIST CAVP DRBGVS pr_true HMAC_DRBG.rsp Count=0)`      | HMAC_DRBG / SHA-384    |     —     | 256               | 128        | 1536              | `[SHA-384]`          | 0       | 7592       |
| `HMAC_DRBG SHA-512 PR KAT (NIST CAVP DRBGVS pr_true HMAC_DRBG.rsp Count=0)`      | HMAC_DRBG / SHA-512    |     —     | 256               | 128        | 2048              | `[SHA-512]`          | 0       | 10120      |

The `use df` path exercises both the Block_Cipher_df derivation
function (via Instantiate) and the CTR_DRBG_Update / Generate state
machine, so the PR reseed path is covered for every AES key size. The
module runs CTR_DRBG only with the derivation function, so no power-up
test covers the `no df` variant.

## Personalization and additional-input KATs (SP 800-90A §11.3.2 to §11.3.4)

SP 800-90A §11.3.2 to §11.3.4 require the instantiate, generate and
reseed self-tests to use a representative personalization string and
additional input. Two KATs per DRBG supply both, all with
`PredictionResistance = False`:

- The `no_reseed` KAT drives `Instantiate(EntropyInput, Nonce,
  PersonalizationString)` and two `Generate` calls, each with its
  `AdditionalInput`.
- The `pr_false` KAT drives the same `Instantiate`, then
  `Reseed(EntropyInputReseed, AdditionalInputReseed)`, then two
  `Generate` calls with additional input.

Both compare the second `Generate`'s output against `ReturnedBits`.
Each vector is `COUNT = 0` of the first section of its file whose
`PersonalizationStringLen` and `AdditionalInputLen` are both non-zero;
the file repeats that section header four times with different data.
`PersonalizationStringLen` and `AdditionalInputLen` are 128 bits for
AES-128 and 256 bits for every other DRBG. The test
`kat_vectors_match_cavp_files` in `crates/oxicrypt-drbg/src/kat.rs`
checks each section line, the section's lengths and every field of the
record against the vendored file.

| KAT name (as reported by harness) | `EntropyInputLen` | `NonceLen` | `ReturnedBitsLen` | Source file | Source section | `COUNT` | First line |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `CTR_DRBG AES-128 use df personalization and additional input KAT (NIST CAVP DRBGVS no_reseed CTR_DRBG.rsp Count=0)` | 128 | 64 | 512 | `no_reseed/CTR_DRBG.rsp` | `[AES-128 use df]` | 0 | 2440 |
| `CTR_DRBG AES-192 use df personalization and additional input KAT (NIST CAVP DRBGVS no_reseed CTR_DRBG.rsp Count=0)` | 192 | 128 | 512 | `no_reseed/CTR_DRBG.rsp` | `[AES-192 use df]` | 0 | 4488 |
| `CTR_DRBG AES-256 use df personalization and additional input KAT (NIST CAVP DRBGVS no_reseed CTR_DRBG.rsp Count=0)` | 256 | 128 | 512 | `no_reseed/CTR_DRBG.rsp` | `[AES-256 use df]` | 0 | 6536 |
| `Hash_DRBG SHA-256 personalization and additional input KAT (NIST CAVP DRBGVS no_reseed Hash_DRBG.rsp Count=0)` | 256 | 128 | 1024 | `no_reseed/Hash_DRBG.rsp` | `[SHA-256]` | 0 | 4488 |
| `Hash_DRBG SHA-384 personalization and additional input KAT (NIST CAVP DRBGVS no_reseed Hash_DRBG.rsp Count=0)` | 256 | 128 | 1536 | `no_reseed/Hash_DRBG.rsp` | `[SHA-384]` | 0 | 6536 |
| `Hash_DRBG SHA-512 personalization and additional input KAT (NIST CAVP DRBGVS no_reseed Hash_DRBG.rsp Count=0)` | 256 | 128 | 2048 | `no_reseed/Hash_DRBG.rsp` | `[SHA-512]` | 0 | 8584 |
| `HMAC_DRBG SHA-256 personalization and additional input KAT (NIST CAVP DRBGVS no_reseed HMAC_DRBG.rsp Count=0)` | 256 | 128 | 1024 | `no_reseed/HMAC_DRBG.rsp` | `[SHA-256]` | 0 | 4488 |
| `HMAC_DRBG SHA-384 personalization and additional input KAT (NIST CAVP DRBGVS no_reseed HMAC_DRBG.rsp Count=0)` | 256 | 128 | 1536 | `no_reseed/HMAC_DRBG.rsp` | `[SHA-384]` | 0 | 6536 |
| `HMAC_DRBG SHA-512 personalization and additional input KAT (NIST CAVP DRBGVS no_reseed HMAC_DRBG.rsp Count=0)` | 256 | 128 | 2048 | `no_reseed/HMAC_DRBG.rsp` | `[SHA-512]` | 0 | 8584 |
| `CTR_DRBG AES-128 use df reseed KAT (NIST CAVP DRBGVS pr_false CTR_DRBG.rsp Count=0)` | 128 | 64 | 512 | `pr_false/CTR_DRBG.rsp` | `[AES-128 use df]` | 0 | 3010 |
| `CTR_DRBG AES-192 use df reseed KAT (NIST CAVP DRBGVS pr_false CTR_DRBG.rsp Count=0)` | 192 | 128 | 512 | `pr_false/CTR_DRBG.rsp` | `[AES-192 use df]` | 0 | 5538 |
| `CTR_DRBG AES-256 use df reseed KAT (NIST CAVP DRBGVS pr_false CTR_DRBG.rsp Count=0)` | 256 | 128 | 512 | `pr_false/CTR_DRBG.rsp` | `[AES-256 use df]` | 0 | 8066 |
| `Hash_DRBG SHA-256 reseed KAT (NIST CAVP DRBGVS pr_false Hash_DRBG.rsp Count=0)` | 256 | 128 | 1024 | `pr_false/Hash_DRBG.rsp` | `[SHA-256]` | 0 | 5538 |
| `Hash_DRBG SHA-384 reseed KAT (NIST CAVP DRBGVS pr_false Hash_DRBG.rsp Count=0)` | 256 | 128 | 1536 | `pr_false/Hash_DRBG.rsp` | `[SHA-384]` | 0 | 8066 |
| `Hash_DRBG SHA-512 reseed KAT (NIST CAVP DRBGVS pr_false Hash_DRBG.rsp Count=0)` | 256 | 128 | 2048 | `pr_false/Hash_DRBG.rsp` | `[SHA-512]` | 0 | 10594 |
| `HMAC_DRBG SHA-256 reseed KAT (NIST CAVP DRBGVS pr_false HMAC_DRBG.rsp Count=0)` | 256 | 128 | 1024 | `pr_false/HMAC_DRBG.rsp` | `[SHA-256]` | 0 | 5538 |
| `HMAC_DRBG SHA-384 reseed KAT (NIST CAVP DRBGVS pr_false HMAC_DRBG.rsp Count=0)` | 256 | 128 | 1536 | `pr_false/HMAC_DRBG.rsp` | `[SHA-384]` | 0 | 8066 |
| `HMAC_DRBG SHA-512 reseed KAT (NIST CAVP DRBGVS pr_false HMAC_DRBG.rsp Count=0)` | 256 | 128 | 2048 | `pr_false/HMAC_DRBG.rsp` | `[SHA-512]` | 0 | 10594 |

## SP 800-90A §11.3 health tests

Three additional entries in the DRBG KAT inventory are synthetic
error-path health tests, not from CAVP. SP 800-90A §11.3 does not
require them: "The testing of the error handling capability is not
required during the conduct of health tests. However, errors
encountered during health testing shall be handled as discussed in
Section 11.4.2." They are additional assurance, and each exercises four
behaviours: generate-before-instantiate → `DrbgError::Uninstantiated`, normal
`Instantiate` + `Generate` success, forced reseed-counter ceiling →
`DrbgError::ReseedRequired`, and post-`Uninstantiate` access →
`DrbgError::Uninstantiated`. Entropy inputs for these tests are
arbitrary (`0x5a` / `0xa5` byte patterns) because value-level
correctness is covered by the CAVP KATs above.

| KAT name                                                       | Mechanism              | Spec section |
| -------------------------------------------------------------- | ---------------------- | ------------ |
| `CTR_DRBG (AES-128 use df) SP 800-90A §11.3 health test`      | CTR_DRBG / AES-128 df  | §11.3        |
| `Hash_DRBG (SHA-256) SP 800-90A §11.3 health test`            | Hash_DRBG / SHA-256    | §11.3        |
| `HMAC_DRBG (SHA-256) SP 800-90A §11.3 health test`            | HMAC_DRBG / SHA-256    | §11.3        |

These live in `crates/oxicrypt-drbg/src/health.rs` and are wired into
the power-up KAT path alongside the CAVP KATs so that FIPS 140-3 IG
10.3.A's "known-answer tests run at power-up" requirement covers
both the value-level KATs and the §11.3 error-path tests in a
single initialization call.

## Gaps / open items

- **Larger `COUNT` indices.** Only `COUNT = 0` is currently wired
  per configuration. FIPS 140-3 IG 10.3.A requires one KAT per
  approved security function, not one per vector, so the current
  coverage satisfies the IG; additional counts would improve
  assurance but are not compliance-driven.
