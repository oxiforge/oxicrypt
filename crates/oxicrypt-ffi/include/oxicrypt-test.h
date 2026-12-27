/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * oxicrypt test interface: functions that simulate failures, for testing a
 * caller's handling of them. They exist only in a library built with the
 * fault-injection feature; a release library does not export them.
 */

#ifndef OXICRYPT_TEST_H
#define OXICRYPT_TEST_H

#include "oxicrypt.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Simulates a fixed entropy source: later seed draws are served from seed[0..len) in order. Requires the fault-injection feature. */
void oxi_test_set_seed_stream(const uint8_t *seed, uintptr_t len);

/* Simulates another thread using the handle: on non-zero takes the hold for this process, 0 releases it. The handle is NULL or live, and no call is using it. Requires the fault-injection feature. */
void oxi_test_hold_busy(OxiDrbg *h, int on);

/* As oxi_test_hold_busy, for a hash handle. Requires the fault-injection feature. */
void oxi_test_hold_hash(OxiHash *h, int on);

/* As oxi_test_hold_busy, for an HMAC handle. Requires the fault-injection feature. */
void oxi_test_hold_hmac(OxiHmac *h, int on);

/* As oxi_test_hold_busy, for a SHAKE handle. Requires the fault-injection feature. */
void oxi_test_hold_shake(OxiShake *h, int on);

/* As oxi_test_hold_busy, for a TLS 1.3 record key handle. Requires the fault-injection feature. */
void oxi_test_hold_tls13_key(OxiAesTls13Key *k, int on);

/* As oxi_test_hold_busy, for a TLS 1.2 record key handle. Requires the fault-injection feature. */
void oxi_test_hold_tls12_key(OxiAesTls12Key *k, int on);

/* Sets the sequence number of a TLS 1.3 record key, so that a test reaches the key's limit without the records before it. On a seal key this repeats IVs. Requires the fault-injection feature. */
void oxi_test_set_tls13_sequence(OxiAesTls13Key *k, uint64_t sequence);

/* As oxi_test_set_tls13_sequence, for a TLS 1.2 record key handle. Requires the fault-injection feature. */
void oxi_test_set_tls12_sequence(OxiAesTls12Key *k, uint64_t sequence);

/* Simulates a pairwise consistency test failure in the next key generation of each of ML-DSA, ML-KEM, ECDSA, ECDH and RSA (on non-zero arms all five, 0 disarms them): each returns 3 and the module enters its error state. For ECDH it is the next key generation on the calling thread. Ed25519 is not armed: no C function runs the Ed25519 pairwise consistency test. SLH-DSA is not armed: oxi_test_corrupt_next_pk_slh_dsa arms it. Requires the fault-injection feature. */
void oxi_test_corrupt_next_key(int on);

/* Simulates a pairwise consistency test failure in the next ML-DSA key generation or key expansion of any parameter set: it returns 3 and the module enters its error state. Requires the fault-injection feature. */
void oxi_test_corrupt_next_pk_ml_dsa(void);

/* Simulates a pairwise consistency test failure in the next ML-KEM key generation or key expansion of any parameter set: it returns 3 and the module enters its error state. Requires the fault-injection feature. */
void oxi_test_corrupt_next_dk_ml_kem(void);

/* Simulates a pairwise consistency test failure in the next ECDSA key generation of either curve: it returns 3 and the module enters its error state. Requires the fault-injection feature. */
void oxi_test_corrupt_next_pk_ecdsa(void);

/* Simulates a pairwise consistency test failure in the next ECDH key generation of either curve on the calling thread: it returns 3 and the module enters its error state. Requires the fault-injection feature. */
void oxi_test_corrupt_next_pk_ecdh(void);

/* Simulates a pairwise consistency test failure in the next RSA key generation of any modulus size: it returns 3 and the module enters its error state. Requires the fault-injection feature. */
void oxi_test_corrupt_next_pk_rsa(void);

/* Simulates a pairwise consistency test failure in the next SLH-DSA key generation of any parameter set, through a _keygen_rbg or a seed-taking _keygen function: which 0 disarms, 1 corrupts the public key inside PK.seed, 2 inside PK.root; that call returns 3 and the module enters its error state. Arming one corruption disarms the other. Returns 0, or 5 for any other which, which changes nothing. Requires the fault-injection feature. */
int oxi_test_corrupt_next_pk_slh_dsa(int which);

/* Simulates an entropy source failure: the module enters its error state. Requires the fault-injection feature. */
void oxi_test_poison_entropy(void);

/* Simulates an on-demand health test failure: the next oxi_entropy_on_demand_test returns 33 and the module enters its error state. Requires the fault-injection feature. */
void oxi_test_fail_next_on_demand(void);

/* Reports whether the last handle allocation the module wiped and released, a DRBG, AES key, ECDH key, hash, HMAC or SHAKE handle, read as all zero after its wipe and before release: 1 yes, 0 no, -1 none released since the last call, which each call clears. Requires the fault-injection feature. */
int oxi_test_last_freed_bytes_zero(void);

/* Simulates an allocation failure: the next DRBG handle constructor, a _new_rbg or a typed _new, or the next ECDH key generation, whichever asks for memory first, returns 255 and writes nothing to *out. Requires the fault-injection feature. */
void oxi_test_fail_next_alloc(void);

/* Simulates a module failure at the end of an AES mode, CMAC or CMAC-key function: the module enters its error state after the next such function's last computation, for oxi_aes_cmac_verify the comparison, and before its final state check, so that call returns 1. Requires the fault-injection feature. */
void oxi_test_fail_before_final_check(void);

/* Simulates a seed path held too long: the seed-path draw that follows the next skip draws returns Busy, so the call that made it returns 32 and the module stays operational. An instantiate draws twice: skip 0 fails its first draw, 1 its second. A negative skip arms nothing. Requires the fault-injection feature. */
void oxi_test_fail_next_draw_busy(int skip);

/* Simulates an entropy failure: the seed-path draw that follows the next skip draws puts the module in its error state, so the call that made it returns 33. An instantiate draws twice: skip 0 fails its first draw, 1 its second. A negative skip arms nothing. Requires the fault-injection feature. */
void oxi_test_fail_next_draw_entropy(int skip);

/* Holds the next DRBG generate at the DRBG's re-check of the module state, made after its last computation and before it returns (not the later re-check before the copy to the caller), until oxi_test_release_parked or until it has spun 2^32 times, whichever comes first (on non-zero arms, 0 disarms). Requires the fault-injection feature. */
void oxi_test_park_before_output(int on);

/* Releases a generate held at its output check and disarms the hold. Requires the fault-injection feature. */
void oxi_test_release_parked(void);

/* Reports whether a generate is held at its output check: 1 yes, 0 no. Requires the fault-injection feature. */
int oxi_test_is_parked(void);

#ifdef __cplusplus
}
#endif

#endif /* OXICRYPT_TEST_H */
