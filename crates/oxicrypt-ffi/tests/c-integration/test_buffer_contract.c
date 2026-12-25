/* Pointer and length contract of every oxi_aes_* function and every digest,
 * HMAC and SHAKE function in oxicrypt.h that returns int.
 *
 * The table at the end names each AES function by hand, and hash_family.h
 * those of the hash family. Each row drives the refusals oxicrypt.h states
 * for its signature, in the buffer contracts that open its AES functions
 * (the documentation of oxi_aes_gcm_key_new) and its hash functions, and in
 * the function's own documentation:
 *
 *   - a NULL handle, NULL key bytes whatever their length, or a NULL
 *     pointer to a buffer of fixed size (an IV, salt, counter, data unit
 *     number, tag, MAC, `content_type_out`, `written`, the DRBG handle, the
 *     `out` of a constructor, _key_invocations or _key_records_left) returns
 *     NullPointer = 10, and so does a NULL output of the hash family or of a
 *     TLS record function, or a NULL record to open, one of length 0
 *     included;
 *   - any other NULL pointer with a non-zero length returns
 *     InvalidInput = 5;
 *   - a length above SIZE_MAX / 2 (isize::MAX), or a range that runs past
 *     the top of the address space, returns InvalidInput = 5;
 *   - an output that shares a byte with an input, with another output or
 *     with a handle, and an input that shares a byte with a handle, return
 *     InvalidInput = 5;
 *   - a _key_new given a 15-byte key, or a tag length, MAC length, data
 *     unit length, count, limit or key its documentation refuses, an HMAC
 *     function given a 13-byte key, and oxi_hmac_verify given a MAC one
 *     byte short, returns InvalidInput = 5;
 *   - an HMAC verification given a MAC that lies in the data, which is no
 *     fault of the call, compares it: TagMismatch = 22.
 *
 * Every refusal runs twice, with the outputs filled 0xA5 and then 0x5A,
 * and fails if any byte of an output, of an input or of the first 16 bytes
 * of a handle changed: a written byte equal to one fill cannot equal both.
 *
 * Each row ends with the same call on valid arguments, which returns 0,
 * and prints row=<function name>. The Makefile compares the sorted list of
 * those names with the functions of each family oxicrypt.h declares, so a
 * function without a row, a row run twice or a row for a function the
 * header does not declare fails the run.
 */

#include "hash_family.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ISIZE_MAX ((uintptr_t)(SIZE_MAX / 2))
#define HUGE_LEN (ISIZE_MAX + 1)
/* A range of 8 or more bytes from here ends past the top of the address
 * space. */
#define WRAP_PTR ((uint8_t *)(uintptr_t)(UINTPTR_MAX - 7))
/* The same for a pointer-sized or 8-byte output, on 32- and 64-bit
 * targets. */
#define WRAP_WORD_PTR ((void *)(uintptr_t)(UINTPTR_MAX - 3))
/* A range of ISIZE_MAX bytes from here ends at UINTPTR_MAX, above every
 * buffer and handle of this process on a 64-bit target. */
#define TOP_HALF_PTR ((const uint8_t *)(uintptr_t)(UINTPTR_MAX - ISIZE_MAX))

static const uint8_t KEY[32] = {
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
    0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
    0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
};
static const uint8_t NONCE[13] = { 0x12, 0x16, 0x42, 0xc4, 0x21, 0x8b, 0x39 };
static const uint8_t SETUP_PT[32] = { 0xd1, 0x5f, 0x98, 0xf2 };

/* Inputs are read from `in` and outputs written to `out`; an overlap is
 * built by moving one pointer into another's range. The unions keep
 * `written`, a count and the handle pointer of a _key_new aligned. */
static union {
    uint8_t b[128];
    uint64_t q[16];
    void *p[16];
} in, out;

#define I_DATA (in.b)
#define I_NONCE (in.b + 48)
#define I_AAD (in.b + 64)
#define I_IV (in.b + 80)
#define I_TAG (in.b + 96)
#define I_TAG2 (in.b + 112)
/* A received HMAC of up to 64 bytes. */
#define I_MAC (in.b + 64)
#define O_DATA (out.b)
#define O_IV (out.b + 64)
#define O_TAG (out.b + 80)
#define O_WORD ((void *)(out.b + 112))

static OxiDrbg *drbg;
static OxiAesGcmKey *gcm;
static OxiAesCcmKey *ccm;
static OxiAesCbcKey *cbc;
static OxiAesCtrKey *ctr;
static OxiAesXtsKey *xts;
static OxiAesKwKey *kw;
static OxiAesCmacKey *cmac;
static OxiAesTls13Key *tls13, *tls13_opener;
static OxiAesTls12Key *tls12, *tls12_opener;
/* The handle a row of the hash family drives. */
static void *hash_handle;

#define HANDLES 13
#define HANDLE_PREFIX 16
static const uint8_t FILLS[2] = { 0xA5, 0x5A };
static uint8_t in_before[sizeof(in.b)];
static uint8_t handles_before[HANDLES][HANDLE_PREFIX];

static const uint8_t *handle_bytes(size_t i) {
    const void *h[HANDLES] = { gcm,   ccm,          cbc,   ctr,          xts,  kw, cmac,
                               tls13, tls13_opener, tls12, tls12_opener, drbg, hash_handle };
    return h[i] != NULL ? h[i] : KEY;
}

static void arm_begin(uint8_t fill) {
    memset(out.b, fill, sizeof(out.b));
    memcpy(in_before, in.b, sizeof(in.b));
    for (size_t i = 0; i < HANDLES; i++) {
        memcpy(handles_before[i], handle_bytes(i), HANDLE_PREFIX);
    }
}

static void arm_end(const char *name, const char *check, uint8_t fill) {
    for (size_t i = 0; i < sizeof(out.b); i++) {
        if (out.b[i] != fill) {
            fprintf(stderr, "%s, %s (fill 0x%02X): out byte %zu written\n", name, check, fill, i);
            failures++;
            break;
        }
    }
    if (memcmp(in.b, in_before, sizeof(in.b)) != 0) {
        fprintf(stderr, "%s, %s (fill 0x%02X): an input changed\n", name, check, fill);
        failures++;
    }
    for (size_t i = 0; i < HANDLES; i++) {
        if (memcmp(handle_bytes(i), handles_before[i], HANDLE_PREFIX) != 0) {
            fprintf(stderr, "%s, %s (fill 0x%02X): handle %zu changed\n", name, check, fill, i);
            failures++;
        }
    }
}

/* Runs `call` under each fill and checks its code and that nothing was
 * written. */
#define CHECK(check, want, call)                                                         \
    do {                                                                                 \
        for (size_t f_ = 0; f_ < sizeof(FILLS); f_++) {                                  \
            arm_begin(FILLS[f_]);                                                        \
            expect(n, check, (call), (want));                                            \
            arm_end(n, check, FILLS[f_]);                                                \
        }                                                                                \
    } while (0)

static int row_done(const char *name) {
    printf("row=%s\n", name);
    return 1;
}

#define NUL OXI_RESULT_NULL_POINTER
#define INV OXI_RESULT_INVALID_INPUT
#define LEN OXI_RESULT_LENGTH_MISMATCH
#define SMALL OXI_RESULT_BUFFER_TOO_SMALL

#define KEY_OUT(type) ((type **)O_WORD)

/* The arms every _key_new takes. The variable arguments are those between
 * `key_len` and `out`, with a trailing comma, or empty. */
#define KEY_NEW_ARMS(sym, type, ...)                                                     \
    CHECK("NULL out", NUL, sym(KEY, 32, __VA_ARGS__ NULL));                              \
    CHECK("NULL key, length 32", NUL, sym(NULL, 32, __VA_ARGS__ KEY_OUT(type)));         \
    CHECK("NULL key, length 0", NUL, sym(NULL, 0, __VA_ARGS__ KEY_OUT(type)));           \
    CHECK("15-byte key", INV, sym(KEY, 15, __VA_ARGS__ KEY_OUT(type)));                  \
    CHECK("key wraps the address space", INV, sym(WRAP_PTR, 16, __VA_ARGS__ KEY_OUT(type))); \
    CHECK("out wraps the address space", INV, sym(KEY, 32, __VA_ARGS__ WRAP_WORD_PTR));  \
    CHECK("key length SIZE_MAX / 2 + 1", INV, sym(KEY, HUGE_LEN, __VA_ARGS__ KEY_OUT(type))); \
    CHECK("out over key", INV, sym(I_DATA, 32, __VA_ARGS__ (type **)(void *)I_DATA))

#define KEY_NEW_CONTROL(sym, type, free_fn, ...)                                         \
    do {                                                                                 \
        expect(n, "valid (control)", sym(KEY, 32, __VA_ARGS__ KEY_OUT(type)), 0);        \
        free_fn(*KEY_OUT(type));                                                         \
    } while (0)

static int row_oxi_aes_gcm_key_new(void) {
    const char *n = "oxi_aes_gcm_key_new";
    KEY_NEW_ARMS(oxi_aes_gcm_key_new, OxiAesGcmKey, );
    KEY_NEW_CONTROL(oxi_aes_gcm_key_new, OxiAesGcmKey, oxi_aes_gcm_key_free, );
    return row_done(n);
}

static int row_oxi_aes_gcm_key_new_with_count(void) {
    const char *n = "oxi_aes_gcm_key_new_with_count";
    KEY_NEW_ARMS(oxi_aes_gcm_key_new_with_count, OxiAesGcmKey, 0,);
    CHECK("count 2^32 + 1", INV,
          oxi_aes_gcm_key_new_with_count(KEY, 32, ((uint64_t)1 << 32) + 1, KEY_OUT(OxiAesGcmKey)));
    KEY_NEW_CONTROL(oxi_aes_gcm_key_new_with_count, OxiAesGcmKey, oxi_aes_gcm_key_free, 0,);
    return row_done(n);
}

static int row_oxi_aes_gcm_key_new_with_limit(void) {
    const char *n = "oxi_aes_gcm_key_new_with_limit";
    KEY_NEW_ARMS(oxi_aes_gcm_key_new_with_limit, OxiAesGcmKey, 1,);
    CHECK("limit 0", INV, oxi_aes_gcm_key_new_with_limit(KEY, 32, 0, KEY_OUT(OxiAesGcmKey)));
    CHECK("limit 2^32 + 1", INV,
          oxi_aes_gcm_key_new_with_limit(KEY, 32, ((uint64_t)1 << 32) + 1, KEY_OUT(OxiAesGcmKey)));
    KEY_NEW_CONTROL(oxi_aes_gcm_key_new_with_limit, OxiAesGcmKey, oxi_aes_gcm_key_free, 1,);
    return row_done(n);
}

static int row_oxi_aes_ccm_key_new(void) {
    const char *n = "oxi_aes_ccm_key_new";
    KEY_NEW_ARMS(oxi_aes_ccm_key_new, OxiAesCcmKey, 16,);
    CHECK("tag_len 7", INV, oxi_aes_ccm_key_new(KEY, 32, 7, KEY_OUT(OxiAesCcmKey)));
    CHECK("tag_len 17", INV, oxi_aes_ccm_key_new(KEY, 32, 17, KEY_OUT(OxiAesCcmKey)));
    KEY_NEW_CONTROL(oxi_aes_ccm_key_new, OxiAesCcmKey, oxi_aes_ccm_key_free, 16,);
    return row_done(n);
}

static int row_oxi_aes_ccm_key_new_with_count(void) {
    const char *n = "oxi_aes_ccm_key_new_with_count";
    KEY_NEW_ARMS(oxi_aes_ccm_key_new_with_count, OxiAesCcmKey, 16, 0,);
    CHECK("tag_len 7", INV, oxi_aes_ccm_key_new_with_count(KEY, 32, 7, 0, KEY_OUT(OxiAesCcmKey)));
    CHECK("tag_len 17", INV,
          oxi_aes_ccm_key_new_with_count(KEY, 32, 17, 0, KEY_OUT(OxiAesCcmKey)));
    CHECK("count 2^61 + 1", INV,
          oxi_aes_ccm_key_new_with_count(KEY, 32, 16, ((uint64_t)1 << 61) + 1,
                                         KEY_OUT(OxiAesCcmKey)));
    KEY_NEW_CONTROL(oxi_aes_ccm_key_new_with_count, OxiAesCcmKey, oxi_aes_ccm_key_free, 16, 0,);
    return row_done(n);
}

static int row_oxi_aes_cbc_key_new(void) {
    const char *n = "oxi_aes_cbc_key_new";
    KEY_NEW_ARMS(oxi_aes_cbc_key_new, OxiAesCbcKey, );
    KEY_NEW_CONTROL(oxi_aes_cbc_key_new, OxiAesCbcKey, oxi_aes_cbc_key_free, );
    return row_done(n);
}

static int row_oxi_aes_ctr_key_new(void) {
    const char *n = "oxi_aes_ctr_key_new";
    KEY_NEW_ARMS(oxi_aes_ctr_key_new, OxiAesCtrKey, );
    KEY_NEW_CONTROL(oxi_aes_ctr_key_new, OxiAesCtrKey, oxi_aes_ctr_key_free, );
    return row_done(n);
}

/* The 32 bytes of KEY are an XTS-AES-128 key, two keys of 16 bytes. */
static int row_oxi_aes_xts_key_new(void) {
    const char *n = "oxi_aes_xts_key_new";
    static const uint8_t equal_halves[32] = { 0 };
    KEY_NEW_ARMS(oxi_aes_xts_key_new, OxiAesXtsKey, 16,);
    CHECK("data_unit_len 15", INV, oxi_aes_xts_key_new(KEY, 32, 15, KEY_OUT(OxiAesXtsKey)));
    CHECK("data_unit_len 2^24 + 1", INV,
          oxi_aes_xts_key_new(KEY, 32, ((uintptr_t)1 << 24) + 1, KEY_OUT(OxiAesXtsKey)));
    CHECK("equal key halves", INV,
          oxi_aes_xts_key_new(equal_halves, 32, 16, KEY_OUT(OxiAesXtsKey)));
    KEY_NEW_CONTROL(oxi_aes_xts_key_new, OxiAesXtsKey, oxi_aes_xts_key_free, 16,);
    return row_done(n);
}

static int row_oxi_aes_kw_key_new(void) {
    const char *n = "oxi_aes_kw_key_new";
    KEY_NEW_ARMS(oxi_aes_kw_key_new, OxiAesKwKey, );
    KEY_NEW_CONTROL(oxi_aes_kw_key_new, OxiAesKwKey, oxi_aes_kw_key_free, );
    return row_done(n);
}

static int row_oxi_aes_cmac_key_new(void) {
    const char *n = "oxi_aes_cmac_key_new";
    KEY_NEW_ARMS(oxi_aes_cmac_key_new, OxiAesCmacKey, 16,);
    CHECK("mac_len 7", INV, oxi_aes_cmac_key_new(KEY, 32, 7, KEY_OUT(OxiAesCmacKey)));
    CHECK("mac_len 17", INV, oxi_aes_cmac_key_new(KEY, 32, 17, KEY_OUT(OxiAesCmacKey)));
    KEY_NEW_CONTROL(oxi_aes_cmac_key_new, OxiAesCmacKey, oxi_aes_cmac_key_free, 16,);
    return row_done(n);
}

/* A _key_invocations or _key_records_left symbol. */
#define INVOCATIONS_ROW(sym, handle)                                                     \
    static int row_##sym(void) {                                                         \
        const char *n = #sym;                                                            \
        uint64_t *count = O_WORD;                                                        \
        CHECK("NULL handle", NUL, sym(NULL, count));                                     \
        CHECK("NULL out", NUL, sym(handle, NULL));                                       \
        CHECK("out wraps the address space", INV, sym(handle, WRAP_WORD_PTR));           \
        CHECK("out over the handle", INV, sym(handle, (uint64_t *)(void *)handle));      \
        expect(n, "valid (control)", sym(handle, count), 0);                             \
        return row_done(n);                                                              \
    }

INVOCATIONS_ROW(oxi_aes_gcm_key_invocations, gcm)
INVOCATIONS_ROW(oxi_aes_ccm_key_invocations, ccm)

static int row_oxi_aes_gcm_seal(void) {
    const char *n = "oxi_aes_gcm_seal";
    const uint8_t *a = I_AAD, *p = I_DATA;
    uint8_t *c = O_DATA, *v = O_IV, *t = O_TAG;
    uint8_t *k = (uint8_t *)(void *)gcm, *d = (uint8_t *)(void *)drbg;
    CHECK("NULL handle", NUL, oxi_aes_gcm_seal(NULL, drbg, a, 16, p, 16, c, v, t));
    CHECK("NULL DRBG", NUL, oxi_aes_gcm_seal(gcm, NULL, a, 16, p, 16, c, v, t));
    CHECK("NULL aad, length 16", INV, oxi_aes_gcm_seal(gcm, drbg, NULL, 16, p, 16, c, v, t));
    CHECK("NULL plaintext, length 16", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, NULL, 16, c, v, t));
    CHECK("NULL ciphertext", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, NULL, v, t));
    CHECK("NULL iv_out", NUL, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, NULL, t));
    CHECK("NULL tag_out", NUL, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, NULL));
    CHECK("DRBG wraps the address space", INV,
          oxi_aes_gcm_seal(gcm, (OxiDrbg *)WRAP_WORD_PTR, a, 16, p, 16, c, v, t));
    CHECK("aad wraps the address space", INV,
          oxi_aes_gcm_seal(gcm, drbg, WRAP_PTR, 16, p, 16, c, v, t));
    CHECK("plaintext wraps the address space", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, WRAP_PTR, 16, c, v, t));
    CHECK("ciphertext wraps the address space", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, WRAP_PTR, v, t));
    CHECK("iv_out wraps the address space", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, WRAP_PTR, t));
    CHECK("tag_out wraps the address space", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, WRAP_PTR));
    CHECK("aad length SIZE_MAX / 2 + 1", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, HUGE_LEN, p, 16, c, v, t));
    CHECK("plaintext length SIZE_MAX / 2 + 1", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, HUGE_LEN, c, v, t));
    CHECK("ciphertext over plaintext", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, I_DATA + 8, v, t));
    CHECK("ciphertext over aad", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, I_AAD + 8, v, t));
    CHECK("iv_out over plaintext", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, I_DATA + 4, t));
    CHECK("iv_out over aad", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, I_AAD + 4, t));
    CHECK("tag_out over plaintext", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, I_DATA + 8));
    CHECK("tag_out over aad", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, I_AAD));
    CHECK("iv_out over ciphertext", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, c + 4, t));
    CHECK("tag_out over ciphertext", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, c + 8));
    CHECK("tag_out over iv_out", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, v + 4));
    CHECK("ciphertext over the key handle", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, k, v, t));
    CHECK("iv_out over the key handle", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, k, t));
    CHECK("tag_out over the key handle", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, k));
    CHECK("ciphertext over the DRBG handle", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, d, v, t));
    CHECK("iv_out over the DRBG handle", INV, oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, d, t));
    CHECK("tag_out over the DRBG handle", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, d));
    CHECK("aad over the key handle", INV, oxi_aes_gcm_seal(gcm, drbg, k, 16, p, 16, c, v, t));
    CHECK("plaintext over the key handle", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, k, 16, c, v, t));
    CHECK("aad over the DRBG handle", INV, oxi_aes_gcm_seal(gcm, drbg, d, 16, p, 16, c, v, t));
    CHECK("plaintext over the DRBG handle", INV,
          oxi_aes_gcm_seal(gcm, drbg, a, 16, d, 16, c, v, t));
    CHECK("DRBG handle is the key handle", INV,
          oxi_aes_gcm_seal(gcm, (OxiDrbg *)(void *)gcm, a, 16, p, 16, c, v, t));
    expect(n, "valid (control)", oxi_aes_gcm_seal(gcm, drbg, a, 16, p, 16, c, v, t), 0);
    return row_done(n);
}

static int row_oxi_aes_gcm_open(void) {
    const char *n = "oxi_aes_gcm_open";
    const uint8_t *v = I_IV, *a = I_AAD, *c = I_DATA, *t = I_TAG;
    uint8_t *p = O_DATA;
    const uint8_t *k = (const uint8_t *)(void *)gcm;
    if (oxi_aes_gcm_seal(gcm, drbg, a, 16, SETUP_PT, 16, I_DATA, I_IV, I_TAG) != 0) {
        fprintf(stderr, "%s: setup seal failed\n", n);
        failures++;
    }
    CHECK("NULL handle", NUL, oxi_aes_gcm_open(NULL, v, a, 16, c, 16, t, p));
    CHECK("NULL iv", NUL, oxi_aes_gcm_open(gcm, NULL, a, 16, c, 16, t, p));
    CHECK("NULL aad, length 16", INV, oxi_aes_gcm_open(gcm, v, NULL, 16, c, 16, t, p));
    CHECK("NULL ciphertext, length 16", INV, oxi_aes_gcm_open(gcm, v, a, 16, NULL, 16, t, p));
    CHECK("NULL tag", NUL, oxi_aes_gcm_open(gcm, v, a, 16, c, 16, NULL, p));
    CHECK("NULL plaintext", INV,oxi_aes_gcm_open(gcm, v, a, 16, c, 16, t, NULL));
    CHECK("iv wraps the address space", INV, oxi_aes_gcm_open(gcm, WRAP_PTR, a, 16, c, 16, t, p));
    CHECK("aad wraps the address space", INV,
          oxi_aes_gcm_open(gcm, v, WRAP_PTR, 16, c, 16, t, p));
    CHECK("ciphertext wraps the address space", INV,
          oxi_aes_gcm_open(gcm, v, a, 16, WRAP_PTR, 16, t, p));
    CHECK("tag wraps the address space", INV,
          oxi_aes_gcm_open(gcm, v, a, 16, c, 16, WRAP_PTR, p));
    CHECK("plaintext wraps the address space", INV,
          oxi_aes_gcm_open(gcm, v, a, 16, c, 16, t, WRAP_PTR));
    CHECK("aad length SIZE_MAX / 2 + 1", INV, oxi_aes_gcm_open(gcm, v, a, HUGE_LEN, c, 16, t, p));
    CHECK("ciphertext length SIZE_MAX / 2 + 1", INV,
          oxi_aes_gcm_open(gcm, v, a, 16, c, HUGE_LEN, t, p));
    CHECK("plaintext over iv", INV, oxi_aes_gcm_open(gcm, v, a, 16, c, 16, t, I_IV));
    CHECK("plaintext over aad", INV, oxi_aes_gcm_open(gcm, v, a, 16, c, 16, t, I_AAD));
    CHECK("plaintext over ciphertext", INV, oxi_aes_gcm_open(gcm, v, a, 16, c, 16, t, I_DATA + 8));
    CHECK("plaintext over tag", INV, oxi_aes_gcm_open(gcm, v, a, 16, c, 16, t, I_TAG));
    CHECK("plaintext over the handle", INV,
          oxi_aes_gcm_open(gcm, v, a, 16, c, 16, t, (uint8_t *)(void *)gcm));
    CHECK("iv over the handle", INV, oxi_aes_gcm_open(gcm, k, a, 16, c, 16, t, p));
    CHECK("aad over the handle", INV, oxi_aes_gcm_open(gcm, v, k, 16, c, 16, t, p));
    CHECK("ciphertext over the handle", INV, oxi_aes_gcm_open(gcm, v, a, 16, k, 16, t, p));
    CHECK("tag over the handle", INV, oxi_aes_gcm_open(gcm, v, a, 16, c, 16, k, p));
    expect(n, "valid (control)", oxi_aes_gcm_open(gcm, v, a, 16, c, 16, t, p), 0);
    return row_done(n);
}

static int row_oxi_aes_ccm_seal(void) {
    const char *n = "oxi_aes_ccm_seal";
    const size_t nl = sizeof(NONCE);
    const uint8_t *nn = I_NONCE, *a = I_AAD, *p = I_DATA;
    uint8_t *c = O_DATA, *t = O_TAG;
    uint8_t *k = (uint8_t *)(void *)ccm;
    CHECK("NULL handle", NUL, oxi_aes_ccm_seal(NULL, nn, nl, a, 16, p, 16, c, t));
    CHECK("NULL nonce, length 13", INV, oxi_aes_ccm_seal(ccm, NULL, nl, a, 16, p, 16, c, t));
    CHECK("NULL aad, length 16", INV, oxi_aes_ccm_seal(ccm, nn, nl, NULL, 16, p, 16, c, t));
    CHECK("NULL pt, length 16", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, NULL, 16, c, t));
    CHECK("NULL ct", INV,oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, NULL, t));
    CHECK("NULL tag", NUL, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, c, NULL));
    CHECK("nonce wraps the address space", INV,
          oxi_aes_ccm_seal(ccm, WRAP_PTR, nl, a, 16, p, 16, c, t));
    CHECK("aad wraps the address space", INV,
          oxi_aes_ccm_seal(ccm, nn, nl, WRAP_PTR, 16, p, 16, c, t));
    CHECK("pt wraps the address space", INV,
          oxi_aes_ccm_seal(ccm, nn, nl, a, 16, WRAP_PTR, 16, c, t));
    CHECK("ct wraps the address space", INV,
          oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, WRAP_PTR, t));
    CHECK("tag wraps the address space", INV,
          oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, c, WRAP_PTR));
    CHECK("nonce length SIZE_MAX / 2 + 1", INV,
          oxi_aes_ccm_seal(ccm, nn, HUGE_LEN, a, 16, p, 16, c, t));
    CHECK("aad length SIZE_MAX / 2 + 1", INV,
          oxi_aes_ccm_seal(ccm, nn, nl, a, HUGE_LEN, p, 16, c, t));
    CHECK("pt length SIZE_MAX / 2 + 1", INV,
          oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, HUGE_LEN, c, t));
    CHECK("ct over nonce", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, I_NONCE, t));
    CHECK("ct over aad", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, I_AAD, t));
    CHECK("ct over pt", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, I_DATA + 8, t));
    CHECK("tag over nonce", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, c, I_NONCE));
    CHECK("tag over aad", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, c, I_AAD));
    CHECK("tag over pt", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, c, I_DATA + 8));
    CHECK("tag over ct", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, c, c + 8));
    CHECK("ct over the handle", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, k, t));
    CHECK("tag over the handle", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, c, k));
    CHECK("nonce over the handle", INV, oxi_aes_ccm_seal(ccm, k, nl, a, 16, p, 16, c, t));
    CHECK("aad over the handle", INV, oxi_aes_ccm_seal(ccm, nn, nl, k, 16, p, 16, c, t));
    CHECK("pt over the handle", INV, oxi_aes_ccm_seal(ccm, nn, nl, a, 16, k, 16, c, t));
    expect(n, "valid (control)", oxi_aes_ccm_seal(ccm, nn, nl, a, 16, p, 16, c, t), 0);
    return row_done(n);
}

static int row_oxi_aes_ccm_open(void) {
    const char *n = "oxi_aes_ccm_open";
    const size_t nl = sizeof(NONCE);
    const uint8_t *nn = I_NONCE, *a = I_AAD, *c = I_DATA, *t = I_TAG;
    uint8_t *p = O_DATA;
    const uint8_t *k = (const uint8_t *)(void *)ccm;
    if (oxi_aes_ccm_seal(ccm, nn, nl, a, 16, SETUP_PT, 16, I_DATA, I_TAG) != 0) {
        fprintf(stderr, "%s: setup seal failed\n", n);
        failures++;
    }
    CHECK("NULL handle", NUL, oxi_aes_ccm_open(NULL, nn, nl, a, 16, c, 16, t, p));
    CHECK("NULL nonce, length 13", INV, oxi_aes_ccm_open(ccm, NULL, nl, a, 16, c, 16, t, p));
    CHECK("NULL aad, length 16", INV, oxi_aes_ccm_open(ccm, nn, nl, NULL, 16, c, 16, t, p));
    CHECK("NULL ct, length 16", INV,oxi_aes_ccm_open(ccm, nn, nl, a, 16, NULL, 16, t, p));
    CHECK("NULL tag", NUL, oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, NULL, p));
    CHECK("NULL pt", INV,oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, t, NULL));
    CHECK("nonce wraps the address space", INV,
          oxi_aes_ccm_open(ccm, WRAP_PTR, nl, a, 16, c, 16, t, p));
    CHECK("aad wraps the address space", INV,
          oxi_aes_ccm_open(ccm, nn, nl, WRAP_PTR, 16, c, 16, t, p));
    CHECK("ct wraps the address space", INV,
          oxi_aes_ccm_open(ccm, nn, nl, a, 16, WRAP_PTR, 16, t, p));
    CHECK("tag wraps the address space", INV,
          oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, WRAP_PTR, p));
    CHECK("pt wraps the address space", INV,
          oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, t, WRAP_PTR));
    CHECK("nonce length SIZE_MAX / 2 + 1", INV,
          oxi_aes_ccm_open(ccm, nn, HUGE_LEN, a, 16, c, 16, t, p));
    CHECK("aad length SIZE_MAX / 2 + 1", INV,
          oxi_aes_ccm_open(ccm, nn, nl, a, HUGE_LEN, c, 16, t, p));
    CHECK("ct length SIZE_MAX / 2 + 1", INV,
          oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, HUGE_LEN, t, p));
    CHECK("pt over nonce", INV, oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, t, I_NONCE));
    CHECK("pt over aad", INV, oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, t, I_AAD));
    CHECK("pt over ct", INV, oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, t, I_DATA + 8));
    CHECK("pt over tag", INV, oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, t, I_TAG));
    CHECK("pt over the handle", INV,
          oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, t, (uint8_t *)(void *)ccm));
    CHECK("nonce over the handle", INV, oxi_aes_ccm_open(ccm, k, nl, a, 16, c, 16, t, p));
    CHECK("aad over the handle", INV, oxi_aes_ccm_open(ccm, nn, nl, k, 16, c, 16, t, p));
    CHECK("ct over the handle", INV, oxi_aes_ccm_open(ccm, nn, nl, a, 16, k, 16, t, p));
    CHECK("tag over the handle", INV, oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, k, p));
    expect(n, "valid (control)", oxi_aes_ccm_open(ccm, nn, nl, a, 16, c, 16, t, p), 0);
    return row_done(n);
}

/* oxi_aes_cbc_encrypt, oxi_aes_cbc_decrypt, oxi_aes_ctr,
 * oxi_aes_xts_encrypt and oxi_aes_xts_decrypt: a 16-byte IV, counter block
 * or data unit number, named `iv` here, an input and an output of the
 * input's length. A (NULL, 0) input returns ZERO_RC:
 * InvalidPayloadLength = 26 for CBC, whose length must be positive, 0 for
 * CTR, which takes any length, and LengthMismatch = 23 for XTS, whose key
 * has a data unit length of 32. */
#define BLOCK_ROW(sym, handle, ZERO_RC)                                                  \
    static int row_##sym(void) {                                                         \
        const char *n = #sym;                                                            \
        const uint8_t *k = (const uint8_t *)(void *)handle;                              \
        CHECK("NULL handle", NUL, sym(NULL, I_IV, I_DATA, 32, O_DATA));                  \
        CHECK("NULL iv", NUL, sym(handle, NULL, I_DATA, 32, O_DATA));                    \
        CHECK("NULL in, length 32", INV, sym(handle, I_IV, NULL, 32, O_DATA));           \
        CHECK("NULL out", INV,sym(handle, I_IV, I_DATA, 32, NULL));                     \
        CHECK("iv wraps the address space", INV, sym(handle, WRAP_PTR, I_DATA, 32, O_DATA)); \
        CHECK("in wraps the address space", INV, sym(handle, I_IV, WRAP_PTR, 16, O_DATA)); \
        CHECK("out wraps the address space", INV, sym(handle, I_IV, I_DATA, 16, WRAP_PTR)); \
        CHECK("length SIZE_MAX / 2 + 1", INV, sym(handle, I_IV, I_DATA, HUGE_LEN, O_DATA)); \
        CHECK("in NULL, length 0", ZERO_RC, sym(handle, I_IV, NULL, 0, O_DATA));         \
        CHECK("out over in", INV, sym(handle, I_IV, I_DATA, 32, I_DATA + 16));           \
        CHECK("out over iv", INV, sym(handle, I_IV, I_DATA, 32, I_IV));                  \
        CHECK("out over the handle", INV,                                                \
              sym(handle, I_IV, I_DATA, 32, (uint8_t *)(void *)handle));                 \
        CHECK("in over the handle", INV, sym(handle, I_IV, k, 32, O_DATA));              \
        CHECK("iv over the handle", INV, sym(handle, k, I_DATA, 32, O_DATA));            \
        expect(n, "valid (control)", sym(handle, I_IV, I_DATA, 32, O_DATA), 0);          \
        return row_done(n);                                                              \
    }

BLOCK_ROW(oxi_aes_cbc_encrypt, cbc, OXI_RESULT_INVALID_PAYLOAD_LENGTH)
BLOCK_ROW(oxi_aes_cbc_decrypt, cbc, OXI_RESULT_INVALID_PAYLOAD_LENGTH)
BLOCK_ROW(oxi_aes_ctr, ctr, 0)
BLOCK_ROW(oxi_aes_xts_encrypt, xts, LEN)
BLOCK_ROW(oxi_aes_xts_decrypt, xts, LEN)

/* KW wrap and unwrap, forward and inverse cipher. PREP leaves a valid input
 * of IN_LEN bytes at I_DATA. A KW input is at least 16 bytes to wrap and 24
 * to unwrap, so a (NULL, 0) input returns LengthMismatch = 23. */
#define KW_ROW(sym, IN_LEN, PREP)                                                        \
    static int row_##sym(void) {                                                         \
        const char *n = #sym;                                                            \
        const uint8_t *k = (const uint8_t *)(void *)kw;                                  \
        PREP;                                                                            \
        CHECK("NULL handle", NUL, sym(NULL, I_DATA, IN_LEN, O_DATA));                    \
        CHECK("NULL in, non-zero length", INV, sym(kw, NULL, IN_LEN, O_DATA));           \
        CHECK("NULL out", INV,sym(kw, I_DATA, IN_LEN, NULL));                           \
        CHECK("in wraps the address space", INV, sym(kw, WRAP_PTR, IN_LEN, O_DATA));     \
        CHECK("out wraps the address space", INV, sym(kw, I_DATA, IN_LEN, WRAP_PTR));    \
        CHECK("length SIZE_MAX / 2 + 1", INV, sym(kw, I_DATA, HUGE_LEN, O_DATA));        \
        CHECK("in NULL, length 0", LEN, sym(kw, NULL, 0, O_DATA));                       \
        CHECK("out over in", INV, sym(kw, I_DATA, IN_LEN, I_DATA + 8));                  \
        CHECK("out over the handle", INV, sym(kw, I_DATA, IN_LEN, (uint8_t *)(void *)kw)); \
        CHECK("in over the handle", INV, sym(kw, k, IN_LEN, O_DATA));                    \
        expect(n, "valid (control)", sym(kw, I_DATA, IN_LEN, O_DATA), 0);                \
        return row_done(n);                                                              \
    }

/* A wrap of SIZE_MAX / 2 bytes has an output 8 bytes longer, above
 * SIZE_MAX / 2, so the output's range is refused. The input starts where
 * that length still fits the address space. */
#define KW_WRAP_BOUNDARY(sym)                                                            \
    CHECK("length SIZE_MAX / 2, output past SIZE_MAX / 2", INV,                          \
          sym(kw, TOP_HALF_PTR, ISIZE_MAX, O_DATA))

KW_ROW(oxi_aes_kw_wrap, 16, memcpy(I_DATA, KEY, 16); KW_WRAP_BOUNDARY(oxi_aes_kw_wrap))
KW_ROW(oxi_aes_kw_wrap_inverse, 16,
       memcpy(I_DATA, KEY, 16); KW_WRAP_BOUNDARY(oxi_aes_kw_wrap_inverse))
KW_ROW(oxi_aes_kw_unwrap, 24, oxi_aes_kw_wrap(kw, KEY, 16, I_DATA))
KW_ROW(oxi_aes_kw_unwrap_inverse, 24, oxi_aes_kw_wrap_inverse(kw, KEY, 16, I_DATA))

/* KWP wrap and unwrap, forward and inverse cipher, with `out_cap` and
 * `written`. PREP leaves a valid input of IN_LEN bytes at I_DATA, whose
 * result is one byte longer than SHORT_CAP. A KWP plaintext is 1 byte or
 * more and a KWP ciphertext 16 or more, so a (NULL, 0) input returns
 * LengthMismatch = 23. */
#define KWP_ROW(sym, IN_LEN, SHORT_CAP, PREP)                                            \
    static int row_##sym(void) {                                                         \
        const char *n = #sym;                                                            \
        const uint8_t *k = (const uint8_t *)(void *)kw;                                  \
        uintptr_t *w = O_WORD;                                                           \
        PREP;                                                                            \
        CHECK("NULL handle", NUL, sym(NULL, I_DATA, IN_LEN, O_DATA, 32, w));             \
        CHECK("NULL in, non-zero length", INV, sym(kw, NULL, IN_LEN, O_DATA, 32, w));    \
        CHECK("NULL out, out_cap 32", INV,sym(kw, I_DATA, IN_LEN, NULL, 32, w));        \
        CHECK("NULL written", NUL, sym(kw, I_DATA, IN_LEN, O_DATA, 32, NULL));           \
        CHECK("in wraps the address space", INV, sym(kw, WRAP_PTR, IN_LEN, O_DATA, 32, w)); \
        CHECK("out wraps the address space", INV, sym(kw, I_DATA, IN_LEN, WRAP_PTR, 32, w)); \
        CHECK("written wraps the address space", INV,                                    \
              sym(kw, I_DATA, IN_LEN, O_DATA, 32, WRAP_WORD_PTR));                       \
        CHECK("in length SIZE_MAX / 2 + 1", INV, sym(kw, I_DATA, HUGE_LEN, O_DATA, 32, w)); \
        CHECK("out_cap SIZE_MAX / 2 + 1", INV, sym(kw, I_DATA, IN_LEN, O_DATA, HUGE_LEN, w)); \
        CHECK("in NULL, length 0", LEN, sym(kw, NULL, 0, O_DATA, 32, w));                \
        CHECK("out_cap one byte short", SMALL, sym(kw, I_DATA, IN_LEN, O_DATA, SHORT_CAP, w)); \
        CHECK("out over in", INV, sym(kw, I_DATA, IN_LEN, I_DATA + 8, 32, w));           \
        CHECK("written over in", INV,                                                    \
              sym(kw, I_DATA, IN_LEN, O_DATA, 32, (uintptr_t *)(void *)(I_DATA + 8)));   \
        CHECK("written over out", INV,                                                   \
              sym(kw, I_DATA, IN_LEN, O_DATA, 32, (uintptr_t *)(void *)(O_DATA + 8)));   \
        CHECK("out over the handle", INV,                                                \
              sym(kw, I_DATA, IN_LEN, (uint8_t *)(void *)kw, 32, w));                    \
        CHECK("written over the handle", INV,                                            \
              sym(kw, I_DATA, IN_LEN, O_DATA, 32, (uintptr_t *)(void *)kw));             \
        CHECK("in over the handle", INV, sym(kw, k, IN_LEN, O_DATA, 32, w));             \
        expect(n, "valid (control)", sym(kw, I_DATA, IN_LEN, O_DATA, 32, w), 0);         \
        return row_done(n);                                                              \
    }

/* An unwrap input of SIZE_MAX / 2 bytes passes the range check and is
 * refused by the length check of a KWP ciphertext, 16 to 2^32 bytes, with
 * LengthMismatch = 23 because it is not a multiple of 8. Checked on
 * 64-bit targets only, where TOP_HALF_PTR is above every buffer and
 * handle. */
#if SIZE_MAX > 0xFFFFFFFFu
#define KWP_UNWRAP_BOUNDARY(sym)                                                         \
    CHECK("in length SIZE_MAX / 2", LEN, sym(kw, TOP_HALF_PTR, ISIZE_MAX, O_DATA, 32, w))
#else
#define KWP_UNWRAP_BOUNDARY(sym) ((void)0)
#endif

KWP_ROW(oxi_aes_kwp_wrap, 16, 23, memcpy(I_DATA, KEY, 16))
KWP_ROW(oxi_aes_kwp_wrap_inverse, 16, 23, memcpy(I_DATA, KEY, 16))
KWP_ROW(oxi_aes_kwp_unwrap, 24, 15,
        oxi_aes_kwp_wrap(kw, KEY, 16, I_DATA, 24, w); KWP_UNWRAP_BOUNDARY(oxi_aes_kwp_unwrap))
KWP_ROW(oxi_aes_kwp_unwrap_inverse, 24, 15,
        oxi_aes_kwp_wrap_inverse(kw, KEY, 16, I_DATA, 24, w);
        KWP_UNWRAP_BOUNDARY(oxi_aes_kwp_unwrap_inverse))

static int row_oxi_aes_cmac(void) {
    const char *n = "oxi_aes_cmac";
    const uint8_t *k = (const uint8_t *)(void *)cmac;
    CHECK("NULL handle", NUL, oxi_aes_cmac(NULL, I_DATA, 16, O_DATA));
    CHECK("NULL msg, length 16", INV, oxi_aes_cmac(cmac, NULL, 16, O_DATA));
    CHECK("NULL mac", NUL, oxi_aes_cmac(cmac, I_DATA, 16, NULL));
    CHECK("msg wraps the address space", INV, oxi_aes_cmac(cmac, WRAP_PTR, 16, O_DATA));
    CHECK("mac wraps the address space", INV, oxi_aes_cmac(cmac, I_DATA, 16, WRAP_PTR));
    CHECK("length SIZE_MAX / 2 + 1", INV, oxi_aes_cmac(cmac, I_DATA, HUGE_LEN, O_DATA));
    CHECK("mac over msg", INV, oxi_aes_cmac(cmac, I_DATA, 16, I_DATA + 8));
    CHECK("mac over the handle", INV, oxi_aes_cmac(cmac, I_DATA, 16, (uint8_t *)(void *)cmac));
    CHECK("msg over the handle", INV, oxi_aes_cmac(cmac, k, 16, O_DATA));
    expect(n, "msg NULL, length 0", oxi_aes_cmac(cmac, NULL, 0, O_DATA), 0);
    expect(n, "valid (control)", oxi_aes_cmac(cmac, I_DATA, 16, O_DATA), 0);
    return row_done(n);
}

static int row_oxi_aes_cmac_verify(void) {
    const char *n = "oxi_aes_cmac_verify";
    const uint8_t *k = (const uint8_t *)(void *)cmac;
    if (oxi_aes_cmac(cmac, I_DATA, 16, I_TAG) != 0 || oxi_aes_cmac(cmac, NULL, 0, I_TAG2) != 0) {
        fprintf(stderr, "%s: setup MAC failed\n", n);
        failures++;
    }
    CHECK("NULL handle", NUL, oxi_aes_cmac_verify(NULL, I_DATA, 16, I_TAG));
    CHECK("NULL msg, length 16", INV, oxi_aes_cmac_verify(cmac, NULL, 16, I_TAG));
    CHECK("NULL mac", NUL, oxi_aes_cmac_verify(cmac, I_DATA, 16, NULL));
    CHECK("msg wraps the address space", INV, oxi_aes_cmac_verify(cmac, WRAP_PTR, 16, I_TAG));
    CHECK("mac wraps the address space", INV, oxi_aes_cmac_verify(cmac, I_DATA, 16, WRAP_PTR));
    CHECK("length SIZE_MAX / 2 + 1", INV, oxi_aes_cmac_verify(cmac, I_DATA, HUGE_LEN, I_TAG));
    CHECK("msg over the handle", INV, oxi_aes_cmac_verify(cmac, k, 16, I_TAG));
    CHECK("mac over the handle", INV, oxi_aes_cmac_verify(cmac, I_DATA, 16, k));
    CHECK("msg NULL, length 0", 0, oxi_aes_cmac_verify(cmac, NULL, 0, I_TAG2));
    expect(n, "valid (control)", oxi_aes_cmac_verify(cmac, I_DATA, 16, I_TAG), 0);
    return row_done(n);
}

/* A _key_new of a TLS record key. `call` takes the key, its length, the IV
 * value or salt, and `out`. */
#define RECORD_KEY_NEW_ROW(sym, type, free_fn, IV_LEN, call)                             \
    static int row_##sym(void) {                                                         \
        const char *n = #sym;                                                            \
        type **o = KEY_OUT(type);                                                        \
        type **over_iv = (type **)(void *)I_IV;                                          \
        CHECK("NULL out", NUL, call(KEY, 32, I_IV, NULL));                               \
        CHECK("NULL key, length 32", NUL, call(NULL, 32, I_IV, o));                      \
        CHECK("NULL key, length 0", NUL, call(NULL, 0, I_IV, o));                        \
        CHECK("NULL IV value or salt", NUL, call(KEY, 32, NULL, o));                     \
        CHECK("15-byte key", INV, call(KEY, 15, I_IV, o));                               \
        CHECK("24-byte key", INV, call(KEY, 24, I_IV, o));                               \
        CHECK("key wraps the address space", INV, call(WRAP_PTR, 16, I_IV, o));          \
        CHECK("IV value or salt wraps the address space", INV,                           \
              call(KEY, 32, (uint8_t *)(uintptr_t)(UINTPTR_MAX - (IV_LEN) + 1), o));     \
        CHECK("out wraps the address space", INV, call(KEY, 32, I_IV, WRAP_WORD_PTR));   \
        CHECK("key length SIZE_MAX / 2 + 1", INV, call(KEY, HUGE_LEN, I_IV, o));         \
        CHECK("out over key", INV, call(I_DATA, 32, I_IV, (type **)(void *)I_DATA));     \
        CHECK("out over the IV value or salt", INV, call(KEY, 32, I_IV, over_iv));       \
        CHECK("out over the last byte of the IV value or salt", INV,                     \
              call(KEY, 32, I_IV + 8 - (IV_LEN) + 1, (type **)(void *)(I_IV + 8)));      \
        expect(n, "valid (control)", call(KEY, 32, I_IV, o), 0);                         \
        free_fn(*o);                                                                     \
        return row_done(n);                                                              \
    }

#define NEW_TLS13_OPEN(key, len, iv, out) oxi_aes_tls13_open_key_new(key, len, iv, 0, out)
RECORD_KEY_NEW_ROW(oxi_aes_tls13_seal_key_new, OxiAesTls13Key, oxi_aes_tls13_key_free, 12,
                   oxi_aes_tls13_seal_key_new)
RECORD_KEY_NEW_ROW(oxi_aes_tls13_open_key_new, OxiAesTls13Key, oxi_aes_tls13_key_free, 12,
                   NEW_TLS13_OPEN)
RECORD_KEY_NEW_ROW(oxi_aes_tls12_seal_key_new, OxiAesTls12Key, oxi_aes_tls12_key_free, 4,
                   oxi_aes_tls12_seal_key_new)
RECORD_KEY_NEW_ROW(oxi_aes_tls12_open_key_new, OxiAesTls12Key, oxi_aes_tls12_key_free, 4,
                   oxi_aes_tls12_open_key_new)

/* The seal of a record of 16 bytes at I_DATA, which is NEED bytes long.
 * `call` takes the handle, the content and its length, the output and its
 * capacity, and `written`. */
#define RECORD_SEAL_ROW(sym, key, NEED, call)                                            \
    static int row_##sym(void) {                                                         \
        const char *n = #sym;                                                            \
        uint8_t *k = (uint8_t *)(void *)key;                                             \
        uintptr_t *w = O_WORD;                                                           \
        CHECK("NULL handle", NUL, call(NULL, I_DATA, 16, O_DATA, 64, w));                \
        CHECK("NULL content, length 16", INV, call(key, NULL, 16, O_DATA, 64, w));       \
        CHECK("NULL record_out", NUL, call(key, I_DATA, 16, NULL, 64, w));               \
        CHECK("NULL record_out, capacity 0", NUL, call(key, I_DATA, 16, NULL, 0, w));    \
        CHECK("NULL written", NUL, call(key, I_DATA, 16, O_DATA, 64, NULL));             \
        CHECK("content wraps the address space", INV, call(key, WRAP_PTR, 16, O_DATA, 64, w)); \
        CHECK("record_out wraps the address space", INV, call(key, I_DATA, 16, WRAP_PTR, 64, w)); \
        CHECK("written wraps the address space", INV,                                    \
              call(key, I_DATA, 16, O_DATA, 64, WRAP_WORD_PTR));                         \
        CHECK("content length SIZE_MAX / 2 + 1", INV, call(key, I_DATA, HUGE_LEN, O_DATA, 64, w)); \
        CHECK("record_cap SIZE_MAX / 2 + 1", INV, call(key, I_DATA, 16, O_DATA, HUGE_LEN, w)); \
        CHECK("record_cap one byte short", SMALL, call(key, I_DATA, 16, O_DATA, NEED - 1, w)); \
        CHECK("record_out over content", INV, call(key, I_DATA, 16, I_DATA + 15, 64, w)); \
        CHECK("record_out over content, in place", INV, call(key, I_DATA, 16, I_DATA, 64, w)); \
        CHECK("content in the capacity past the record", INV,                            \
              call(key, I_DATA + 48, 16, I_DATA, 64, w));                                \
        CHECK("written over content", INV,                                               \
              call(key, I_DATA, 16, O_DATA, 64, (uintptr_t *)(void *)(I_DATA + 8)));     \
        CHECK("written over record_out", INV,                                            \
              call(key, I_DATA, 16, O_DATA, 64, (uintptr_t *)(void *)(O_DATA + 56)));    \
        CHECK("record_out over the handle", INV, call(key, I_DATA, 16, k, 64, w));       \
        CHECK("written over the handle", INV,                                            \
              call(key, I_DATA, 16, O_DATA, 64, (uintptr_t *)(void *)k));                \
        CHECK("content over the handle", INV, call(key, k, 16, O_DATA, 64, w));          \
        expect(n, "content NULL, length 0 (control)", call(key, NULL, 0, O_DATA, 64, w), 0); \
        expect(n, "valid (control)", call(key, I_DATA, 16, O_DATA, NEED, w), 0);         \
        expect(n, "written", *w == NEED, 1);                                             \
        return row_done(n);                                                              \
    }

#define SEAL_TLS13(k, in, len, out, cap, w) oxi_aes_tls13_seal(k, 23, in, len, 0, out, cap, w)
#define SEAL_TLS12(k, in, len, out, cap, w) oxi_aes_tls12_seal(k, 23, in, len, out, cap, w)
RECORD_SEAL_ROW(oxi_aes_tls13_seal, tls13, 38, SEAL_TLS13)
RECORD_SEAL_ROW(oxi_aes_tls12_seal, tls12, 45, SEAL_TLS12)

/* The open of the record of 16 bytes that PREP leaves at I_DATA, LEN_IN bytes
 * long with a decrypted body of BODY bytes. */
#define RECORD_OPEN_ROW(sym, key, LEN_IN, BODY, PREP)                                    \
    static int row_##sym(void) {                                                         \
        const char *n = #sym;                                                            \
        uint8_t *k = (uint8_t *)(void *)key, *t = O_TAG;                                 \
        uintptr_t *w = O_WORD;                                                           \
        PREP;                                                                            \
        CHECK("NULL handle", NUL, sym(NULL, I_DATA, LEN_IN, O_DATA, 64, t, w));          \
        CHECK("NULL record", NUL, sym(key, NULL, LEN_IN, O_DATA, 64, t, w));             \
        CHECK("NULL record, length 0", NUL, sym(key, NULL, 0, O_DATA, 64, t, w));        \
        CHECK("NULL content_out", NUL, sym(key, I_DATA, LEN_IN, NULL, 64, t, w));        \
        CHECK("NULL content_out, capacity 0", NUL, sym(key, I_DATA, LEN_IN, NULL, 0, t, w)); \
        CHECK("NULL content_type_out", NUL, sym(key, I_DATA, LEN_IN, O_DATA, 64, NULL, w)); \
        CHECK("NULL written", NUL, sym(key, I_DATA, LEN_IN, O_DATA, 64, t, NULL));       \
        CHECK("record wraps the address space", INV, sym(key, WRAP_PTR, LEN_IN, O_DATA, 64, t, w)); \
        CHECK("content_out wraps the address space", INV,                                \
              sym(key, I_DATA, LEN_IN, WRAP_PTR, 64, t, w));                             \
        CHECK("content_type_out wraps the address space", INV,                           \
              sym(key, I_DATA, LEN_IN, O_DATA, 64, (uint8_t *)UINTPTR_MAX, w));          \
        CHECK("written wraps the address space", INV,                                    \
              sym(key, I_DATA, LEN_IN, O_DATA, 64, t, WRAP_WORD_PTR));                   \
        CHECK("record length SIZE_MAX / 2 + 1", INV, sym(key, I_DATA, HUGE_LEN, O_DATA, 64, t, w)); \
        CHECK("content_cap SIZE_MAX / 2 + 1", INV,                                       \
              sym(key, I_DATA, LEN_IN, O_DATA, HUGE_LEN, t, w));                         \
        CHECK("record of 4 bytes", LEN, sym(key, I_DATA, 4, O_DATA, 64, t, w));          \
        CHECK("record one byte short", LEN, sym(key, I_DATA, LEN_IN - 1, O_DATA, 64, t, w)); \
        CHECK("record one byte long", LEN, sym(key, I_DATA, LEN_IN + 1, O_DATA, 64, t, w)); \
        CHECK("content_cap one byte short", SMALL, sym(key, I_DATA, LEN_IN, O_DATA, BODY - 1, t, w)); \
        CHECK("content_out over record", INV, sym(key, I_DATA, LEN_IN, I_DATA + 5, 64, t, w)); \
        CHECK("content_type_out over record", INV,                                       \
              sym(key, I_DATA, LEN_IN, O_DATA, 64, I_DATA + LEN_IN - 1, w));             \
        CHECK("written over record", INV,                                                \
              sym(key, I_DATA, LEN_IN, O_DATA, 64, t, (uintptr_t *)(void *)(I_DATA + 8))); \
        CHECK("content_type_out in content_out", INV,                                    \
              sym(key, I_DATA, LEN_IN, O_DATA, 64, O_DATA + 63, w));                     \
        CHECK("written in content_out", INV,                                             \
              sym(key, I_DATA, LEN_IN, O_DATA, 64, t, (uintptr_t *)(void *)(O_DATA + 56))); \
        CHECK("content_type_out in written", INV,                                        \
              sym(key, I_DATA, LEN_IN, O_DATA, 64, (uint8_t *)O_WORD + 1, w));           \
        CHECK("content_out over the handle", INV, sym(key, I_DATA, LEN_IN, k, 64, t, w)); \
        CHECK("content_type_out over the handle", INV, sym(key, I_DATA, LEN_IN, O_DATA, 64, k, w)); \
        CHECK("written over the handle", INV,                                            \
              sym(key, I_DATA, LEN_IN, O_DATA, 64, t, (uintptr_t *)(void *)k));          \
        CHECK("record over the handle", INV, sym(key, k, LEN_IN, O_DATA, 64, t, w));     \
        expect(n, "valid (control)", sym(key, I_DATA, LEN_IN, O_DATA, BODY, t, w), 0);   \
        expect(n, "written", *w == 16, 1);                                               \
        return row_done(n);                                                              \
    }

/* Seals SETUP_PT as the first record of a new key into I_DATA. */
#define FIRST_RECORD(type, new_fn, call, free_fn)                                        \
    do {                                                                                 \
        type *first = NULL;                                                              \
        uintptr_t len = 0;                                                               \
        expect(n, "setup key", new_fn(KEY, 32, NONCE, &first), 0);                       \
        expect(n, "setup record", call(first, SETUP_PT, 16, I_DATA, 48, &len), 0);       \
        free_fn(first);                                                                  \
    } while (0)

RECORD_OPEN_ROW(oxi_aes_tls13_open, tls13_opener, 38, 17,
                FIRST_RECORD(OxiAesTls13Key, oxi_aes_tls13_seal_key_new, SEAL_TLS13,
                             oxi_aes_tls13_key_free))
RECORD_OPEN_ROW(oxi_aes_tls12_open, tls12_opener, 45, 16,
                FIRST_RECORD(OxiAesTls12Key, oxi_aes_tls12_seal_key_new, SEAL_TLS12,
                             oxi_aes_tls12_key_free))

INVOCATIONS_ROW(oxi_aes_tls13_key_records_left, tls13)
INVOCATIONS_ROW(oxi_aes_tls12_key_records_left, tls12)

static int (*const ROWS[])(void) = {
    row_oxi_aes_gcm_key_new,
    row_oxi_aes_gcm_key_new_with_count,
    row_oxi_aes_gcm_key_new_with_limit,
    row_oxi_aes_gcm_key_invocations,
    row_oxi_aes_gcm_seal,
    row_oxi_aes_gcm_open,
    row_oxi_aes_ccm_key_new,
    row_oxi_aes_ccm_key_new_with_count,
    row_oxi_aes_ccm_key_invocations,
    row_oxi_aes_ccm_seal,
    row_oxi_aes_ccm_open,
    row_oxi_aes_cbc_key_new,
    row_oxi_aes_cbc_encrypt,
    row_oxi_aes_cbc_decrypt,
    row_oxi_aes_ctr_key_new,
    row_oxi_aes_ctr,
    row_oxi_aes_xts_key_new,
    row_oxi_aes_xts_encrypt,
    row_oxi_aes_xts_decrypt,
    row_oxi_aes_kw_key_new,
    row_oxi_aes_kw_wrap,
    row_oxi_aes_kw_unwrap,
    row_oxi_aes_kwp_wrap,
    row_oxi_aes_kwp_unwrap,
    row_oxi_aes_kw_wrap_inverse,
    row_oxi_aes_kw_unwrap_inverse,
    row_oxi_aes_kwp_wrap_inverse,
    row_oxi_aes_kwp_unwrap_inverse,
    row_oxi_aes_cmac_key_new,
    row_oxi_aes_cmac,
    row_oxi_aes_cmac_verify,
    row_oxi_aes_tls13_seal_key_new,
    row_oxi_aes_tls13_open_key_new,
    row_oxi_aes_tls13_seal,
    row_oxi_aes_tls13_open,
    row_oxi_aes_tls13_key_records_left,
    row_oxi_aes_tls12_seal_key_new,
    row_oxi_aes_tls12_open_key_new,
    row_oxi_aes_tls12_seal,
    row_oxi_aes_tls12_open,
    row_oxi_aes_tls12_key_records_left,
};

/* The key faults of an HMAC function. `call` takes the key and its length. */
#define HMAC_KEY_ARMS(call)                                                              \
    CHECK("NULL key, length 32", NUL, call(NULL, 32));                                   \
    CHECK("NULL key, length 0", NUL, call(NULL, 0));                                     \
    CHECK("13-byte key", INV, call(KEY, 13));                                            \
    CHECK("key wraps the address space", INV, call(WRAP_PTR, 16));                       \
    CHECK("key length SIZE_MAX / 2 + 1", INV, call(KEY, HUGE_LEN))

static int row_one_shot(const algorithm *a) {
    const char *n = a->name;
    const uintptr_t len = a->type == SHAKE ? 48 : a->len;
#define DATA_CALL(data, data_len) a->one_shot(KEY, 32, data, data_len, O_DATA, len)
#define OUT_CALL(data, out) a->one_shot(KEY, 32, data, 32, out, len)
#define KEY_CALL(key, key_len) a->one_shot(key, key_len, I_DATA, 32, O_DATA, len)
    CHECK("NULL data, length 32", INV, DATA_CALL(NULL, 32));
    CHECK("data wraps the address space", INV, DATA_CALL(WRAP_PTR, 32));
    CHECK("data length SIZE_MAX / 2 + 1", INV, DATA_CALL(I_DATA, HUGE_LEN));
    CHECK("NULL output", NUL, OUT_CALL(I_DATA, NULL));
    CHECK("output wraps the address space", INV, OUT_CALL(I_DATA, WRAP_PTR));
    CHECK("output at the last byte of data", INV, OUT_CALL(I_DATA, I_DATA + 31));
    CHECK("data at the last byte of output", INV, OUT_CALL(O_DATA + len - 1, O_DATA));
    CHECK("in place", INV, OUT_CALL(I_DATA, I_DATA));
    if (a->type == HMAC) {
        HMAC_KEY_ARMS(KEY_CALL);
        CHECK("output at the last byte of key", INV,
              a->one_shot(I_DATA, 32, NULL, 0, I_DATA + 31, len));
        expect(n, "key ends where output begins (control)",
               a->one_shot(O_DATA, 32, NULL, 0, O_DATA + 32, len), 0);
    }
    if (a->type == SHAKE) {
        CHECK("NULL output, length 0", NUL, a->one_shot(NULL, 0, I_DATA, 32, NULL, 0));
        CHECK("output length SIZE_MAX / 2 + 1", INV,
              a->one_shot(NULL, 0, I_DATA, 32, O_DATA, HUGE_LEN));
        expect(n, "output of length 0 inside data (control)",
               a->one_shot(NULL, 0, I_DATA, 32, I_DATA + 8, 0), 0);
    }
    expect(n, "NULL data, length 0 (control)", DATA_CALL(NULL, 0), 0);
    expect(n, "data ends where output begins (control)", OUT_CALL(O_DATA, O_DATA + 32), 0);
    expect(n, "output ends where data begins (control)", OUT_CALL(O_DATA + len, O_DATA), 0);
    return row_done(n);
#undef DATA_CALL
#undef OUT_CALL
#undef KEY_CALL
}

/* The three inputs of a verification may overlap, and it writes nothing. The
 * MAC lies in `in`, past the data, where a write to it is seen. */
static int row_verify_one_shot(const algorithm *a) {
    const char *n = a->verify_name;
    uint8_t *mac = I_MAC;
    expect(a->name, "MAC of the data", a->one_shot(KEY, 32, I_DATA, 32, mac, a->len), 0);
#define DATA_CALL(data, data_len) a->verify(KEY, 32, data, data_len, mac)
#define KEY_CALL(key, key_len) a->verify(key, key_len, I_DATA, 32, mac)
#define MAC_CALL(mac_ptr) a->verify(KEY, 32, I_DATA, 32, mac_ptr)
    CHECK("NULL data, length 32", INV, DATA_CALL(NULL, 32));
    CHECK("data wraps the address space", INV, DATA_CALL(WRAP_PTR, 32));
    CHECK("data length SIZE_MAX / 2 + 1", INV, DATA_CALL(I_DATA, HUGE_LEN));
    HMAC_KEY_ARMS(KEY_CALL);
    CHECK("NULL mac", NUL, MAC_CALL(NULL));
    CHECK("mac wraps the address space", INV, MAC_CALL(WRAP_PTR));
    CHECK("mac in data", OXI_RESULT_TAG_MISMATCH, MAC_CALL(I_DATA + 1));
    CHECK("NULL data, length 0", OXI_RESULT_TAG_MISMATCH, DATA_CALL(NULL, 0));
    expect(n, "valid (control)", MAC_CALL(mac), 0);
    return row_done(n);
#undef DATA_CALL
#undef KEY_CALL
#undef MAC_CALL
}

static int row_new(const algorithm *a) {
    const char *n = a->new_name;
#define KEY_CALL(key, key_len) a->new_handle(key, key_len, O_WORD)
    CHECK("NULL out", NUL, a->new_handle(KEY, 32, NULL));
    CHECK("out wraps the address space", INV, a->new_handle(KEY, 32, WRAP_WORD_PTR));
    if (a->type == HMAC) {
        HMAC_KEY_ARMS(KEY_CALL);
        CHECK("out over the last bytes of key", INV,
              a->new_handle(I_DATA + 1, 32, (void **)(void *)(I_DATA + 32)));
        expect(n, "key ends where out begins (control)",
               a->new_handle((uint8_t *)O_WORD - 32, 32, O_WORD), 0);
        OPS[HMAC].release(*(void **)O_WORD);
    }
    expect(n, "valid (control)", a->new_handle(KEY, 32, O_WORD), 0);
    OPS[a->type].release(*(void **)O_WORD);
    return row_done(n);
#undef KEY_CALL
}

/* The handle's first byte is the last of an output or of data that begins
 * below it, on a call that must not touch that memory. */
static int row_update(const algorithm *a) {
    const type_ops *ops = &OPS[a->type];
    const char *n = ops->update_name;
    void *h = hash_handle = new_handle(a);
    CHECK("NULL handle", NUL, ops->update(NULL, I_DATA, 32));
    CHECK("NULL handle, no data", NUL, ops->update(NULL, NULL, 0));
    CHECK("NULL data, length 32", INV, ops->update(h, NULL, 32));
    CHECK("data wraps the address space", INV, ops->update(h, WRAP_PTR, 32));
    CHECK("data length SIZE_MAX / 2 + 1", INV, ops->update(h, I_DATA, HUGE_LEN));
    CHECK("data ends in the handle", INV, ops->update(h, (uint8_t *)((uintptr_t)h - 31), 32));
    CHECK("data in the handle", INV, ops->update(h, (uint8_t *)h + 8, 1));
    expect(n, "NULL data, length 0 (control)", ops->update(h, NULL, 0), 0);
    expect(n, "data of length 0 at the handle (control)", ops->update(h, h, 0), 0);
    expect(n, "valid (control)", ops->update(h, I_DATA, 32), 0);
    hash_handle = NULL;
    ops->release(h);
    return row_done(n);
}

static int row_output(const algorithm *a) {
    const type_ops *ops = &OPS[a->type];
    const char *n = ops->output_name;
    const uintptr_t len = a->type == SHAKE ? 48 : a->len;
    void *h = hash_handle = new_handle(a);
    CHECK("NULL handle", NUL, ops->output(NULL, O_DATA, len));
    CHECK("NULL output", NUL, ops->output(h, NULL, len));
    CHECK("NULL output, length 0", NUL, ops->output(h, NULL, 0));
    CHECK("output wraps the address space", INV, ops->output(h, WRAP_PTR, len));
    CHECK("output length SIZE_MAX / 2 + 1", INV, ops->output(h, O_DATA, HUGE_LEN));
    CHECK("output ends in the handle", INV,
          ops->output(h, (uint8_t *)((uintptr_t)h - (len - 1)), len));
    CHECK("output in the handle", INV, ops->output(h, (uint8_t *)h + 8, len));
    CHECK("capacity reaches the handle", INV,
          ops->output(h, (uint8_t *)((uintptr_t)h - 2 * len), 2 * len + 1));
    if (a->type == SHAKE) {
        expect(n, "output of length 0 at the handle (control)", ops->output(h, h, 0), 0);
    }
    expect(n, "valid (control)", ops->output(h, O_DATA, len), 0);
    hash_handle = NULL;
    ops->release(h);
    return row_done(n);
}

static int row_verify(const algorithm *a) {
    const char *n = "oxi_hmac_verify";
    const uintptr_t len = a->len;
    uint8_t *mac = I_MAC;
    expect(a->name, "MAC of no data", a->one_shot(KEY, 32, NULL, 0, mac, len), 0);
    void *h = NULL;
    expect(a->new_name, "constructor", a->new_handle(KEY, 32, &h), 0);
    hash_handle = h;
    CHECK("NULL handle", NUL, oxi_hmac_verify(NULL, mac, len));
    CHECK("NULL mac", NUL, oxi_hmac_verify(h, NULL, len));
    CHECK("NULL mac, length 0", NUL, oxi_hmac_verify(h, NULL, 0));
    CHECK("mac wraps the address space", INV, oxi_hmac_verify(h, WRAP_PTR, len));
    CHECK("mac length SIZE_MAX / 2 + 1", INV, oxi_hmac_verify(h, mac, HUGE_LEN));
    CHECK("mac ends in the handle", INV,
          oxi_hmac_verify(h, (uint8_t *)((uintptr_t)h - (len - 1)), len));
    CHECK("mac in the handle", INV, oxi_hmac_verify(h, (uint8_t *)h + 8, len));
    CHECK("mac length one byte short", INV, oxi_hmac_verify(h, mac, len - 1));
    expect(n, "valid (control)", oxi_hmac_verify(h, mac, len), 0);
    hash_handle = NULL;
    oxi_hmac_free(h);
    return row_done(n);
}

/* The first algorithm of each handle type drives the functions on its
 * handles. */
static int hash_rows(void) {
    int enumerated = 0;
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        const int first = i == 0 || a[-1].type != a->type;
        enumerated += row_one_shot(a) + row_new(a);
        if (first) {
            enumerated += row_update(a) + row_output(a);
        }
        if (a->type == HMAC) {
            enumerated += row_verify_one_shot(a) + (first ? row_verify(a) : 0);
        }
    }
    expect("test_buffer_contract", "hash family functions", enumerated, 52);
    return enumerated;
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    if (oxi_hmac_drbg_sha256_new_rbg(&drbg) != 0 || oxi_drbg_instantiate(drbg, NULL, 0) != 0 ||
        oxi_aes_gcm_key_new(KEY, sizeof(KEY), &gcm) != 0 ||
        oxi_aes_ccm_key_new(KEY, sizeof(KEY), 16, &ccm) != 0 ||
        oxi_aes_cbc_key_new(KEY, sizeof(KEY), &cbc) != 0 ||
        oxi_aes_ctr_key_new(KEY, sizeof(KEY), &ctr) != 0 ||
        oxi_aes_xts_key_new(KEY, sizeof(KEY), 32, &xts) != 0 ||
        oxi_aes_kw_key_new(KEY, sizeof(KEY), &kw) != 0 ||
        oxi_aes_cmac_key_new(KEY, sizeof(KEY), 16, &cmac) != 0 ||
        oxi_aes_tls13_seal_key_new(KEY, sizeof(KEY), NONCE, &tls13) != 0 ||
        oxi_aes_tls13_open_key_new(KEY, sizeof(KEY), NONCE, 0, &tls13_opener) != 0 ||
        oxi_aes_tls12_seal_key_new(KEY, sizeof(KEY), NONCE, &tls12) != 0 ||
        oxi_aes_tls12_open_key_new(KEY, sizeof(KEY), NONCE, &tls12_opener) != 0) {
        fprintf(stderr, "test_buffer_contract: setup failed\n");
        return 1;
    }
    memset(in.b, 0x3C, sizeof(in.b));
    memcpy(I_NONCE, NONCE, sizeof(NONCE));
    int enumerated = 0;
    for (size_t i = 0; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        enumerated += ROWS[i]();
    }
    enumerated += hash_rows();
    oxi_aes_gcm_key_free(gcm);
    oxi_aes_ccm_key_free(ccm);
    oxi_aes_cbc_key_free(cbc);
    oxi_aes_ctr_key_free(ctr);
    oxi_aes_xts_key_free(xts);
    oxi_aes_kw_key_free(kw);
    oxi_aes_cmac_key_free(cmac);
    oxi_aes_tls13_key_free(tls13);
    oxi_aes_tls13_key_free(tls13_opener);
    oxi_aes_tls12_key_free(tls12);
    oxi_aes_tls12_key_free(tls12_opener);
    oxi_drbg_free(drbg);
    if (failures != 0) {
        fprintf(stderr, "test_buffer_contract: %d checks failed\n", failures);
        return 2;
    }
    printf("test_buffer_contract: OK enumerated=%d\n", enumerated);
    return 0;
}
