/* One table over the hash family of oxicrypt.h: the ten digests, the seven
 * HMAC functions and the two SHAKE functions, each with its one-shot
 * function and its constructor behind one signature and, for an HMAC, its
 * one-shot verification, and the update, output and free functions of the
 * three handle types. oxi_hmac_verify, the one other function on a handle,
 * is called by its name.
 *
 * A wrapper passes on the arguments its function takes and drops the
 * others: the key for a digest or SHAKE, the output length for a digest or
 * a MAC. `len` is the digest or MAC length, or SHAKE_LEN for SHAKE; `block`
 * is the block length or the rate.
 */

#ifndef HASH_FAMILY_H
#define HASH_FAMILY_H

#include "oxicrypt.h"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* An output longer than either SHAKE rate. */
#define SHAKE_LEN 200
#define MAX_SHAKE ((uintptr_t)65536)
#define PROFILE_UNRESTRICTED 0
/* The profile that admits SHA-384 and HMAC-SHA-384 alone of the family. */
#define PROFILE_CNSA1 2

enum { HASH, HMAC, SHAKE, TYPES };

typedef struct {
    const char *update_name, *output_name, *free_name;
    int (*update)(void *h, const uint8_t *data, uintptr_t len);
    /* The finalize or squeeze function. */
    int (*output)(void *h, uint8_t *out, uintptr_t cap);
    void (*release)(void *h);
} type_ops;

typedef struct {
    const char *name, *new_name;
    int type;
    uintptr_t len, block;
    int in_cnsa1;
    int (*one_shot)(const uint8_t *key, uintptr_t key_len, const uint8_t *data,
                    uintptr_t data_len, uint8_t *out, uintptr_t out_len);
    int (*new_handle)(const uint8_t *key, uintptr_t key_len, void **out);
    /* The one-shot verification of a received MAC. NULL but for an HMAC. */
    const char *verify_name;
    int (*verify)(const uint8_t *key, uintptr_t key_len, const uint8_t *data,
                  uintptr_t data_len, const uint8_t *mac);
} algorithm;

#define TYPE_OPS(update_fn, output_fn, free_fn, type)                                    \
    static int call_##update_fn(void *h, const uint8_t *data, uintptr_t len) {           \
        return update_fn((type *)h, data, len);                                          \
    }                                                                                    \
    static int call_##output_fn(void *h, uint8_t *out, uintptr_t cap) {                  \
        return output_fn((type *)h, out, cap);                                           \
    }                                                                                    \
    static void call_##free_fn(void *h) { free_fn((type *)h); }

TYPE_OPS(oxi_hash_update, oxi_hash_finalize, oxi_hash_free, OxiHash)
TYPE_OPS(oxi_hmac_update, oxi_hmac_finalize, oxi_hmac_free, OxiHmac)
TYPE_OPS(oxi_shake_update, oxi_shake_squeeze, oxi_shake_free, OxiShake)

#define TYPE_ROW(update_fn, output_fn, free_fn)                                          \
    { #update_fn, #output_fn, #free_fn, call_##update_fn, call_##output_fn, call_##free_fn }

static const type_ops OPS[TYPES] = {
    TYPE_ROW(oxi_hash_update, oxi_hash_finalize, oxi_hash_free),
    TYPE_ROW(oxi_hmac_update, oxi_hmac_finalize, oxi_hmac_free),
    TYPE_ROW(oxi_shake_update, oxi_shake_squeeze, oxi_shake_free),
};

#define DIGEST(sym)                                                                      \
    static int one_##sym(const uint8_t *key, uintptr_t key_len, const uint8_t *data,     \
                         uintptr_t data_len, uint8_t *out, uintptr_t out_len) {          \
        (void)key, (void)key_len, (void)out_len;                                         \
        return sym(data, data_len, out);                                                 \
    }                                                                                    \
    static int new_##sym(const uint8_t *key, uintptr_t key_len, void **out) {            \
        (void)key, (void)key_len;                                                        \
        return sym##_new((OxiHash **)out);                                               \
    }
#define MAC(sym)                                                                         \
    static int one_##sym(const uint8_t *key, uintptr_t key_len, const uint8_t *data,     \
                         uintptr_t data_len, uint8_t *out, uintptr_t out_len) {          \
        (void)out_len;                                                                   \
        return sym(key, key_len, data, data_len, out);                                   \
    }                                                                                    \
    static int new_##sym(const uint8_t *key, uintptr_t key_len, void **out) {            \
        return sym##_new(key, key_len, (OxiHmac **)out);                                 \
    }
#define XOF(sym)                                                                         \
    static int one_##sym(const uint8_t *key, uintptr_t key_len, const uint8_t *data,     \
                         uintptr_t data_len, uint8_t *out, uintptr_t out_len) {          \
        (void)key, (void)key_len;                                                        \
        return sym(data, data_len, out, out_len);                                        \
    }                                                                                    \
    static int new_##sym(const uint8_t *key, uintptr_t key_len, void **out) {            \
        (void)key, (void)key_len;                                                        \
        return sym##_new((OxiShake **)out);                                              \
    }

DIGEST(oxi_sha224)
DIGEST(oxi_sha256)
DIGEST(oxi_sha384)
DIGEST(oxi_sha512)
DIGEST(oxi_sha512_224)
DIGEST(oxi_sha512_256)
DIGEST(oxi_sha3_224)
DIGEST(oxi_sha3_256)
DIGEST(oxi_sha3_384)
DIGEST(oxi_sha3_512)
MAC(oxi_hmac_sha256)
MAC(oxi_hmac_sha384)
MAC(oxi_hmac_sha512)
MAC(oxi_hmac_sha3_224)
MAC(oxi_hmac_sha3_256)
MAC(oxi_hmac_sha3_384)
MAC(oxi_hmac_sha3_512)
XOF(oxi_shake128)
XOF(oxi_shake256)

#define ROW(sym, type, len, block, in_cnsa1)                                             \
    { #sym, #sym "_new", type, len, block, in_cnsa1, one_##sym, new_##sym, NULL, NULL }
#define MAC_ROW(sym, len, block, in_cnsa1)                                               \
    {                                                                                    \
        #sym, #sym "_new", HMAC, len, block, in_cnsa1, one_##sym, new_##sym,             \
            #sym "_verify", sym##_verify                                                 \
    }

static const algorithm ALGORITHMS[] = {
    ROW(oxi_sha224, HASH, 28, 64, 0),
    ROW(oxi_sha256, HASH, 32, 64, 0),
    ROW(oxi_sha384, HASH, 48, 128, 1),
    ROW(oxi_sha512, HASH, 64, 128, 0),
    ROW(oxi_sha512_224, HASH, 28, 128, 0),
    ROW(oxi_sha512_256, HASH, 32, 128, 0),
    ROW(oxi_sha3_224, HASH, 28, 144, 0),
    ROW(oxi_sha3_256, HASH, 32, 136, 0),
    ROW(oxi_sha3_384, HASH, 48, 104, 0),
    ROW(oxi_sha3_512, HASH, 64, 72, 0),
    MAC_ROW(oxi_hmac_sha256, 32, 64, 0),
    MAC_ROW(oxi_hmac_sha384, 48, 128, 1),
    MAC_ROW(oxi_hmac_sha512, 64, 128, 0),
    MAC_ROW(oxi_hmac_sha3_224, 28, 144, 0),
    MAC_ROW(oxi_hmac_sha3_256, 32, 136, 0),
    MAC_ROW(oxi_hmac_sha3_384, 48, 104, 0),
    MAC_ROW(oxi_hmac_sha3_512, 64, 72, 0),
    ROW(oxi_shake128, SHAKE, SHAKE_LEN, 168, 0),
    ROW(oxi_shake256, SHAKE, SHAKE_LEN, 136, 0),
};
#define N_ALGORITHMS (sizeof(ALGORITHMS) / sizeof(ALGORITHMS[0]))
#undef TYPE_OPS
#undef TYPE_ROW
#undef DIGEST
#undef MAC
#undef XOF
#undef ROW
#undef MAC_ROW

/* An HMAC key of 32 bytes. */
static const uint8_t FAMILY_KEY[32] = {
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
    0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
    0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
};

static int failures;

static inline void expect(const char *name, const char *check, int rc, int want) {
    if (rc != want) {
        fprintf(stderr, "%s, %s: rc=%d, expected %d\n", name, check, rc, want);
        failures++;
    }
}

/* Every byte of `buf` holds `fill`. */
static inline void expect_unwritten(const char *name, const char *check, const uint8_t *buf,
                                    size_t len, uint8_t fill) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != fill) {
            fprintf(stderr, "%s, %s: byte %zu written\n", name, check, i);
            failures++;
            return;
        }
    }
}

static inline void expect_equal(const char *name, const char *check, const uint8_t *got,
                                const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
        fprintf(stderr, "%s, %s: wrong output\n", name, check);
        failures++;
    }
}

/* The one-shot output over `data`, under FAMILY_KEY for HMAC. */
static inline void one_shot(const algorithm *a, const uint8_t *data, uintptr_t len,
                            uint8_t *out) {
    expect(a->name, "one-shot", a->one_shot(FAMILY_KEY, 32, data, len, out, a->len), 0);
}

/* A new handle, under FAMILY_KEY for HMAC. */
static inline void *new_handle(const algorithm *a) {
    void *h = NULL;
    expect(a->new_name, "constructor", a->new_handle(FAMILY_KEY, 32, &h), 0);
    return h;
}

/* Prints the verdict and returns the exit code of a test. */
static inline int verdict(const char *test) {
    if (failures != 0) {
        fprintf(stderr, "%s: %d checks failed\n", test, failures);
        return 2;
    }
    printf("%s: OK (%zu algorithms)\n", test, N_ALGORITHMS);
    return 0;
}

#endif
