/* One table over the DRBG handles of oxicrypt.h: the nine typed handles
 * and an OxiDrbg for each of the nine DRBGs, each driven through the same
 * function pointers.
 *
 * `new_handle` passes its argument to the constructor unchanged, so a
 * constructor that writes nothing leaves the caller's pointer as it was.
 * `strength` is NULL for a typed handle, which has no strength function.
 * `max_perso` and `max_additional` are the longest personalization string
 * and additional input the DRBG accepts from the module: its input bound
 * less the 48 bytes of entropy input and nonce, or the 32 bytes of reseed
 * entropy input, the module draws, and for Hash_DRBG's additional input
 * also the reseed's `0x01 || V` prefix of 1 + seedlen bytes.
 */

#ifndef DRBG_HANDLES_H
#define DRBG_HANDLES_H

#include "oxicrypt.h"
#include <stdint.h>

typedef struct {
    const char *name;
    int typed;
    int (*new_handle)(void **h);
    int (*instantiate)(void *h, const uint8_t *perso, uintptr_t perso_len);
    int (*reseed)(void *h, const uint8_t *additional, uintptr_t additional_len);
    int (*generate)(void *h, const uint8_t *additional, uintptr_t additional_len,
                    uint8_t *out, uintptr_t out_len);
    int (*strength)(void *h, uint32_t *bits);
    void (*free_handle)(void *h);
    uintptr_t max_perso;
    uintptr_t max_additional;
} handle_ops;

/* The library function the last typed instantiate, reseed or generate
 * wrapper called, recorded from the pointer it called through, so a test
 * can name the function a row reaches rather than the one it was meant to
 * reach. */
static void (*drbg_last_called)(void);

#define TYPED_HANDLE_OPS(prefix, type, gen)                                                 \
    static int prefix##_typed_new(void **h) { return oxi_##prefix##_new((type **)h); }      \
    static int prefix##_typed_instantiate(void *h, const uint8_t *p, uintptr_t n) {         \
        int (*f)(type *, const uint8_t *, uintptr_t) = oxi_##prefix##_instantiate_from_module; \
        drbg_last_called = (void (*)(void))f;                                               \
        return f((type *)h, p, n);                                                          \
    }                                                                                       \
    static int prefix##_typed_reseed(void *h, const uint8_t *a, uintptr_t n) {              \
        int (*f)(type *, const uint8_t *, uintptr_t) = oxi_##prefix##_reseed_from_module;   \
        drbg_last_called = (void (*)(void))f;                                               \
        return f((type *)h, a, n);                                                          \
    }                                                                                       \
    static int prefix##_typed_generate(void *h, const uint8_t *a, uintptr_t an, uint8_t *o, \
                                       uintptr_t on) {                                      \
        int (*f)(type *, const uint8_t *, uintptr_t, uint8_t *, uintptr_t) =                \
            oxi_##prefix##_##gen;                                                           \
        drbg_last_called = (void (*)(void))f;                                               \
        return f((type *)h, a, an, o, on);                                                  \
    }                                                                                       \
    static void prefix##_typed_free(void *h) { oxi_##prefix##_free((type *)h); }

#define RBG_HANDLE_OPS(prefix)                                                              \
    static int prefix##_rbg_new(void **h) { return oxi_##prefix##_new_rbg((OxiDrbg **)h); }

TYPED_HANDLE_OPS(hmac_drbg_sha256, OxiHmacDrbgSha256, generate)
TYPED_HANDLE_OPS(hmac_drbg_sha384, OxiHmacDrbgSha384, generate)
TYPED_HANDLE_OPS(hmac_drbg_sha512, OxiHmacDrbgSha512, generate)
TYPED_HANDLE_OPS(hash_drbg_sha256, OxiHashDrbgSha256, generate)
TYPED_HANDLE_OPS(hash_drbg_sha384, OxiHashDrbgSha384, generate)
TYPED_HANDLE_OPS(hash_drbg_sha512, OxiHashDrbgSha512, generate)
TYPED_HANDLE_OPS(ctr_drbg_aes128, OxiCtrDrbgAes128, generate_df)
TYPED_HANDLE_OPS(ctr_drbg_aes192, OxiCtrDrbgAes192, generate_df)
TYPED_HANDLE_OPS(ctr_drbg_aes256, OxiCtrDrbgAes256, generate_df)

RBG_HANDLE_OPS(hmac_drbg_sha256)
RBG_HANDLE_OPS(hmac_drbg_sha384)
RBG_HANDLE_OPS(hmac_drbg_sha512)
RBG_HANDLE_OPS(hash_drbg_sha256)
RBG_HANDLE_OPS(hash_drbg_sha384)
RBG_HANDLE_OPS(hash_drbg_sha512)
RBG_HANDLE_OPS(ctr_drbg_aes128)
RBG_HANDLE_OPS(ctr_drbg_aes192)
RBG_HANDLE_OPS(ctr_drbg_aes256)

static int rbg_instantiate(void *h, const uint8_t *p, uintptr_t n) {
    return oxi_drbg_instantiate((OxiDrbg *)h, p, n);
}
static int rbg_reseed(void *h, const uint8_t *a, uintptr_t n) {
    return oxi_drbg_reseed((OxiDrbg *)h, a, n);
}
static int rbg_generate(void *h, const uint8_t *a, uintptr_t an, uint8_t *o, uintptr_t on) {
    return oxi_drbg_generate((OxiDrbg *)h, a, an, o, on);
}
static int rbg_strength(void *h, uint32_t *bits) {
    return oxi_drbg_strength_bits((const OxiDrbg *)h, bits);
}
static void rbg_free(void *h) { oxi_drbg_free((OxiDrbg *)h); }

#define TYPED_ROW(prefix, label, perso, add)                                                \
    {"typed " label, 1, prefix##_typed_new, prefix##_typed_instantiate,                     \
     prefix##_typed_reseed, prefix##_typed_generate, NULL, prefix##_typed_free, perso, add}
#define RBG_ROW(prefix, label, perso, add)                                                  \
    {"OxiDrbg " label, 0, prefix##_rbg_new, rbg_instantiate, rbg_reseed, rbg_generate,     \
     rbg_strength, rbg_free, perso, add}

static const handle_ops HANDLES[] = {
    TYPED_ROW(hmac_drbg_sha256, "HMAC_DRBG-SHA-256", 720, 736),
    TYPED_ROW(hmac_drbg_sha384, "HMAC_DRBG-SHA-384", 720, 736),
    TYPED_ROW(hmac_drbg_sha512, "HMAC_DRBG-SHA-512", 720, 736),
    TYPED_ROW(hash_drbg_sha256, "Hash_DRBG-SHA-256", 720, 680),
    TYPED_ROW(hash_drbg_sha384, "Hash_DRBG-SHA-384", 720, 624),
    TYPED_ROW(hash_drbg_sha512, "Hash_DRBG-SHA-512", 720, 624),
    TYPED_ROW(ctr_drbg_aes128, "CTR_DRBG-AES-128", 144, 160),
    TYPED_ROW(ctr_drbg_aes192, "CTR_DRBG-AES-192", 144, 160),
    TYPED_ROW(ctr_drbg_aes256, "CTR_DRBG-AES-256", 144, 160),
    RBG_ROW(hmac_drbg_sha256, "HMAC_DRBG-SHA-256", 720, 736),
    RBG_ROW(hmac_drbg_sha384, "HMAC_DRBG-SHA-384", 720, 736),
    RBG_ROW(hmac_drbg_sha512, "HMAC_DRBG-SHA-512", 720, 736),
    RBG_ROW(hash_drbg_sha256, "Hash_DRBG-SHA-256", 720, 680),
    RBG_ROW(hash_drbg_sha384, "Hash_DRBG-SHA-384", 720, 624),
    RBG_ROW(hash_drbg_sha512, "Hash_DRBG-SHA-512", 720, 624),
    RBG_ROW(ctr_drbg_aes128, "CTR_DRBG-AES-128", 144, 160),
    RBG_ROW(ctr_drbg_aes192, "CTR_DRBG-AES-192", 144, 160),
    RBG_ROW(ctr_drbg_aes256, "CTR_DRBG-AES-256", 144, 160),
};

#define N_HANDLES (sizeof(HANDLES) / sizeof(HANDLES[0]))

/* The longest personalization string or additional input any DRBG
 * accepts, plus one. */
#define LONGEST_INPUT 737

#endif /* DRBG_HANDLES_H */
