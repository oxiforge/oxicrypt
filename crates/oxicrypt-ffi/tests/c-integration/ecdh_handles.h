/* One curve's ECDH key handles, through the C interface: two keys agree on
 * the shared secret, the shared-secret call takes the handle whatever it
 * answers once it has found the handle to be the curve's, and a handle of
 * another type is left alone.
 *
 * The including file defines ECDH_TEST, the name of the test; ECDH_CURVE,
 * p256 or p384; ECDH_OTHER, the other of the two; ECDH_KEY and
 * ECDH_OTHER_KEY, the handle types of the two curves; ECDH_PUB, ECDH_Z and
 * ECDH_OTHER_PUB, the lengths of the curve's public key and shared secret
 * and of the other curve's public key.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define JOIN3(a, b, c) a##b##c
#define FN(curve, name) JOIN3(oxi_ecdh_, curve, name)
#define NEW FN(ECDH_CURVE, _private_key_new_generate_rbg)
#define SECRET FN(ECDH_CURVE, _private_key_shared_secret)
#define FREE FN(ECDH_CURVE, _private_key_free)
#define OTHER_NEW FN(ECDH_OTHER, _private_key_new_generate_rbg)
#define OTHER_SECRET FN(ECDH_OTHER, _private_key_shared_secret)

#define FILL 0xA5

static int failures;

static void expect(const char *check, int rc, int want) {
    if (rc != want) {
        fprintf(stderr, "%s, %s: rc=%d, expected %d\n", ECDH_TEST, check, rc, want);
        failures++;
    }
}

static void require(const char *check, int holds) {
    if (!holds) {
        fprintf(stderr, "%s: not so: %s\n", ECDH_TEST, check);
        failures++;
    }
}

static int all_fill(const uint8_t *b, size_t len) {
    for (size_t i = 0; i < len; i++)
        if (b[i] != FILL) return 0;
    return 1;
}

static ECDH_KEY *new_key(OxiDrbg *drbg, uint8_t public_key[ECDH_PUB]) {
    ECDH_KEY *key = NULL;
    expect("key generation", NEW(drbg, public_key, &key), OXI_RESULT_OK);
    require("key generation writes a handle", key != NULL);
    require("the public key is uncompressed", public_key[0] == 0x04);
    return key;
}

/* A refusal that ends the handle: *key becomes NULL and `z`, where the call
 * was given it, keeps its fill. */
static void expect_consumed(const char *check, ECDH_KEY *key, const uint8_t *peer, uint8_t *out,
                            const uint8_t z[ECDH_Z], int want) {
    expect(check, SECRET(&key, peer, out), want);
    require("*key is NULL after a refusal", key == NULL);
    require("a refusal writes no shared secret", all_fill(z, ECDH_Z));
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    OxiDrbg *drbg = NULL;
    if (oxi_hmac_drbg_sha384_new_rbg(&drbg) != 0 || oxi_drbg_instantiate(drbg, NULL, 0) != 0) {
        fprintf(stderr, "HMAC_DRBG-SHA-384 setup failed\n");
        return 2;
    }

    uint8_t public_a[ECDH_PUB], public_b[ECDH_PUB], z_a[ECDH_Z], z_b[ECDH_Z];
    memset(z_a, FILL, sizeof z_a);
    ECDH_KEY *a = new_key(drbg, public_a);
    ECDH_KEY *b = new_key(drbg, public_b);
    expect("shared secret of A", SECRET(&a, public_b, z_a), OXI_RESULT_OK);
    expect("shared secret of B", SECRET(&b, public_a, z_b), OXI_RESULT_OK);
    require("both handles are NULL after use", a == NULL && b == NULL);
    require("both parties hold the same secret", memcmp(z_a, z_b, sizeof z_a) == 0);
    require("the secret was written", !all_fill(z_a, sizeof z_a));

    /* A used key is gone: the next call has no handle. */
    memset(z_a, FILL, sizeof z_a);
    expect("a second use", SECRET(&a, public_b, z_a), OXI_RESULT_NULL_POINTER);
    expect("NULL key", SECRET(NULL, public_b, z_a), OXI_RESULT_NULL_POINTER);
    require("neither writes a secret", all_fill(z_a, sizeof z_a));

    uint8_t unused[ECDH_PUB], invalid[ECDH_PUB];
    memcpy(invalid, public_b, sizeof invalid);
    invalid[ECDH_PUB - 1] ^= 1;
    expect_consumed("a peer key off the curve", new_key(drbg, unused), invalid, z_a, z_a,
                    OXI_RESULT_INVALID_INPUT);
    expect_consumed("NULL peer key", new_key(drbg, unused), NULL, z_a, z_a,
                    OXI_RESULT_NULL_POINTER);
    expect_consumed("NULL output", new_key(drbg, unused), public_b, NULL, z_a,
                    OXI_RESULT_NULL_POINTER);

    /* A handle of the other curve and an AES key are refused and stay live. */
    uint8_t other_public[ECDH_OTHER_PUB], other_z[ECDH_Z + ECDH_OTHER_PUB];
    ECDH_OTHER_KEY *other = NULL;
    expect("key generation, other curve", OTHER_NEW(drbg, other_public, &other), OXI_RESULT_OK);
    ECDH_KEY *wrong = (ECDH_KEY *)(void *)other;
    expect("a handle of the other curve", SECRET(&wrong, public_b, z_a), OXI_RESULT_INVALID_INPUT);
    require("the other curve's handle stays in place", wrong == (ECDH_KEY *)(void *)other);
    FREE(wrong);
    expect("the other curve's own function", OTHER_SECRET(&other, other_public, other_z),
           OXI_RESULT_OK);
    static const uint8_t aes_bytes[32] = {7};
    OxiAesGcmKey *aes = NULL;
    expect("AES key", oxi_aes_gcm_key_new(aes_bytes, sizeof aes_bytes, &aes), OXI_RESULT_OK);
    wrong = (ECDH_KEY *)(void *)aes;
    expect("an AES key handle", SECRET(&wrong, public_b, NULL), OXI_RESULT_INVALID_INPUT);
    require("the AES handle stays in place", wrong == (ECDH_KEY *)(void *)aes);
    uint64_t count = 1;
    expect("the AES key still answers", oxi_aes_gcm_key_invocations(aes, &count), OXI_RESULT_OK);
    oxi_aes_gcm_key_free(aes);
    require("no refusal wrote a secret", all_fill(z_a, sizeof z_a));

    /* Key generation without a pointer writes nothing. */
    uint8_t public_key[ECDH_PUB];
    memset(public_key, FILL, sizeof public_key);
    ECDH_KEY *none = NULL;
    expect("NULL DRBG", NEW(NULL, public_key, &none), OXI_RESULT_NULL_POINTER);
    expect("NULL public key", NEW(drbg, NULL, &none), OXI_RESULT_NULL_POINTER);
    expect("NULL out", NEW(drbg, public_key, NULL), OXI_RESULT_NULL_POINTER);
    require("no refused call wrote", none == NULL && all_fill(public_key, sizeof public_key));

    /* An unused key is released by its free function, and NULL is a no-op. */
    FREE(new_key(drbg, unused));
    FREE(NULL);
    oxi_drbg_free(drbg);

    if (failures != 0) {
        fprintf(stderr, "%s: %d checks failed\n", ECDH_TEST, failures);
        return 3;
    }
    printf("%s: OK\n", ECDH_TEST);
    return 0;
}
