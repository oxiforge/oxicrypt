/* Each AES key handle carries its mode and each hash, HMAC and SHAKE handle
 * its type, and every function in oxicrypt.h that takes one refuses a handle
 * of another mode or type.
 *
 * One row per such function. An AES row passes the function a handle of
 * another mode and requires InvalidInput = 5 with every output byte
 * unwritten, and then makes the same call on a handle of the matching mode,
 * which returns 0. A _key_free row passes a handle of each of the six other
 * modes and requires that nothing is freed, so each of the seven handles
 * still works in a call of its own mode afterwards.
 *
 * A row of oxi_hash_*, oxi_hmac_* or oxi_shake_* does the same with a handle
 * of each other type: the other two and the seven AES key handles. Each of
 * the seven _key_free functions is also given a handle of the three types.
 *
 * Every refusal runs twice, with the outputs filled 0xA5 and then 0x5A:
 * a written byte equal to one fill cannot equal both.
 *
 * Each row prints kind_row=<function name>. The Makefile compares the
 * sorted list of those names with the functions oxicrypt.h declares whose
 * first parameter is such a handle, so a function without a row, a row run
 * twice or a row for a function the header does not declare fails the run.
 */

#include "hash_family.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint8_t KEY[32] = {
    0xee, 0x8c, 0xe1, 0x87, 0x16, 0x97, 0x79, 0xd1,
    0x3e, 0x44, 0x3d, 0x64, 0x28, 0xe3, 0x8b, 0x38,
    0xb5, 0x5d, 0xfb, 0x90, 0xf0, 0x22, 0x8a, 0x8a,
    0x4e, 0x62, 0xf8, 0xf5, 0x35, 0x80, 0x6e, 0x62,
};
static const uint8_t NONCE[13] = { 0x12, 0x16, 0x42, 0xc4, 0x21, 0x8b, 0x39 };
static const uint8_t BLOCK16[16] = { 0xf0, 0xf1, 0xf2, 0xf3 };
static const uint8_t PT[32] = { 0xd1, 0x5f, 0x98, 0xf2 };

static const uint8_t FILLS[2] = { 0xA5, 0x5A };

/* Every output of the calls below points into `out`; the union keeps the
 * count of a _key_invocations and the `written` of a KWP call aligned. */
static union {
    uint8_t b[64];
    uint64_t q[8];
    uintptr_t w[64 / sizeof(uintptr_t)];
} out;

#define O_DATA (out.b)
#define O_DATA_CAP ((uintptr_t)32)
#define O_TAG (out.b + 32)
#define O_IV (out.b + 48)
#define O_COUNT (&out.q[6])
#define O_WRITTEN (&out.w[56 / sizeof(uintptr_t)])

/* A function returning int: `foreign` passes it a handle of another mode,
 * `control` the same call on a handle of its own mode. */
#define ROW(name, foreign, control)                                                      \
    do {                                                                                 \
        printf("kind_row=%s\n", name);                                                   \
        for (size_t f_ = 0; f_ < sizeof(FILLS); f_++) {                                  \
            memset(out.b, FILLS[f_], sizeof(out.b));                                     \
            expect(name, "given a handle of another mode", (foreign),                    \
                   OXI_RESULT_INVALID_INPUT);                                            \
            expect_unwritten(name, "given a handle of another mode", out.b,              \
                             sizeof(out.b), FILLS[f_]);                                  \
        }                                                                                \
        expect(name, "control", (control), 0);                                           \
    } while (0)

/* The seven AES key handles. */
typedef struct {
    OxiAesGcmKey *gcm;
    OxiAesCcmKey *ccm;
    OxiAesCbcKey *cbc;
    OxiAesCtrKey *ctr;
    OxiAesXtsKey *xts;
    OxiAesKwKey *kw;
    OxiAesCmacKey *cmac;
} AesKeys;
#define AES_KEYS 7

/* Each handle still works in a call of its own mode. */
static void aes_keys_are_live(const AesKeys *k, const char *name) {
    const char *check = "left the AES key handles live";
    expect(name, check, oxi_aes_gcm_key_invocations(k->gcm, O_COUNT), 0);
    expect(name, check, oxi_aes_ccm_key_invocations(k->ccm, O_COUNT), 0);
    expect(name, check, oxi_aes_cbc_encrypt(k->cbc, BLOCK16, PT, sizeof(PT), O_DATA), 0);
    expect(name, check, oxi_aes_ctr(k->ctr, BLOCK16, PT, sizeof(PT), O_DATA), 0);
    expect(name, check, oxi_aes_xts_encrypt(k->xts, BLOCK16, PT, sizeof(PT), O_DATA), 0);
    expect(name, check, oxi_aes_kw_wrap(k->kw, PT, 16, O_DATA), 0);
    expect(name, check, oxi_aes_cmac(k->cmac, PT, sizeof(PT), O_TAG), 0);
}

/* `free_fn`, the _key_free of the handle `own` among `k`, given the handles of
 * the six other modes. */
#define FREE_ROW(free_fn, own, k)                                                        \
    do {                                                                                 \
        void *const keys_[AES_KEYS] = {                                                  \
            (k)->gcm, (k)->ccm, (k)->cbc, (k)->ctr, (k)->xts, (k)->kw, (k)->cmac,        \
        };                                                                               \
        printf("kind_row=%s\n", #free_fn);                                               \
        for (size_t f_ = 0; f_ < sizeof(FILLS); f_++) {                                  \
            memset(out.b, FILLS[f_], sizeof(out.b));                                     \
            for (size_t i_ = 0; i_ < AES_KEYS; i_++) {                                   \
                if (keys_[i_] != (void *)(own)) {                                        \
                    free_fn(keys_[i_]);                                                  \
                }                                                                        \
            }                                                                            \
            expect_unwritten(#free_fn, "given the handles of the other modes", out.b,    \
                             sizeof(out.b), FILLS[f_]);                                  \
        }                                                                                \
        aes_keys_are_live((k), #free_fn);                                                \
    } while (0)

/* `a`'s handle absorbed "abc" and then met refusals alone. */
static void hash_handle_is_live(const algorithm *a, void *h, const char *name) {
    uint8_t want[SHAKE_LEN], got[SHAKE_LEN];
    one_shot(a, (const uint8_t *)"abc", 3, want);
    expect(name, "left the handle of another type live", OPS[a->type].output(h, got, a->len), 0);
    expect_equal(name, "output of the handle left live", got, want, a->len);
}

static void *absorbed_abc(const algorithm *a) {
    void *h = new_handle(a);
    expect(OPS[a->type].update_name, "abc", OPS[a->type].update(h, (const uint8_t *)"abc", 3), 0);
    return h;
}

/* The rows of the ten functions on a handle of the three hash family types. */
static void hash_family_rows(const AesKeys *k) {
    const algorithm *of_type[TYPES] = {NULL};
    void *live[TYPES];
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        of_type[ALGORITHMS[i].type] = &ALGORITHMS[i];
    }
    for (int t = 0; t < TYPES; t++) {
        live[t] = absorbed_abc(of_type[t]);
    }
    for (int t = 0; t < TYPES; t++) {
        const type_ops *ops = &OPS[t];
        void *const foreign[TYPES - 1 + AES_KEYS] = {
            live[(t + 1) % TYPES], live[(t + 2) % TYPES],
            k->gcm, k->ccm, k->cbc, k->ctr, k->xts, k->kw, k->cmac,
        };
        for (size_t i = 0; i < sizeof(foreign) / sizeof(foreign[0]); i++) {
            for (size_t f = 0; f < sizeof(FILLS); f++) {
                char check[64];
                snprintf(check, sizeof(check), "given foreign handle %zu", i);
                memset(out.b, FILLS[f], sizeof(out.b));
                expect(ops->update_name, check, ops->update(foreign[i], PT, sizeof(PT)),
                       OXI_RESULT_INVALID_INPUT);
                expect(ops->output_name, check, ops->output(foreign[i], out.b, sizeof(out.b)),
                       OXI_RESULT_INVALID_INPUT);
                if (t == HMAC) {
                    expect("oxi_hmac_verify", check,
                           oxi_hmac_verify(foreign[i], out.b, of_type[t]->len),
                           OXI_RESULT_INVALID_INPUT);
                }
                ops->release(foreign[i]);
                expect_unwritten(ops->output_name, check, out.b, sizeof(out.b), FILLS[f]);
            }
        }
        aes_keys_are_live(k, ops->free_name);
        printf("kind_row=%s\nkind_row=%s\nkind_row=%s\n", ops->update_name, ops->output_name,
               ops->free_name);
        if (t == HMAC) {
            printf("kind_row=oxi_hmac_verify\n");
        }
    }
    for (int t = 0; t < TYPES; t++) {
        oxi_aes_gcm_key_free(live[t]);
        oxi_aes_ccm_key_free(live[t]);
        oxi_aes_cbc_key_free(live[t]);
        oxi_aes_ctr_key_free(live[t]);
        oxi_aes_xts_key_free(live[t]);
        oxi_aes_kw_key_free(live[t]);
        oxi_aes_cmac_key_free(live[t]);
        hash_handle_is_live(of_type[t], live[t], OPS[t].free_name);
        OPS[t].release(live[t]);
    }
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    OxiDrbg *drbg = NULL;
    OxiAesGcmKey *gcm = NULL;
    OxiAesCcmKey *ccm = NULL;
    OxiAesCbcKey *cbc = NULL;
    OxiAesCtrKey *ctr = NULL;
    OxiAesXtsKey *xts = NULL;
    OxiAesKwKey *kw = NULL;
    OxiAesCmacKey *cmac = NULL;
    uint8_t gcm_ct[32], gcm_iv[12], gcm_tag[16], ccm_ct[32], ccm_tag[16], cmac_mac[16];
    uint8_t kw_ct[24], kwi_ct[24], kwp_ct[24], kwpi_ct[24];
    uintptr_t kwp_len = 0, kwpi_len = 0;
    if (oxi_hmac_drbg_sha256_new_rbg(&drbg) != 0 || oxi_drbg_instantiate(drbg, NULL, 0) != 0 ||
        oxi_aes_gcm_key_new(KEY, sizeof(KEY), &gcm) != 0 ||
        oxi_aes_ccm_key_new(KEY, sizeof(KEY), 16, &ccm) != 0 ||
        oxi_aes_cbc_key_new(KEY, sizeof(KEY), &cbc) != 0 ||
        oxi_aes_ctr_key_new(KEY, sizeof(KEY), &ctr) != 0 ||
        oxi_aes_xts_key_new(KEY, sizeof(KEY), sizeof(PT), &xts) != 0 ||
        oxi_aes_kw_key_new(KEY, sizeof(KEY), &kw) != 0 ||
        oxi_aes_cmac_key_new(KEY, sizeof(KEY), 16, &cmac) != 0 ||
        oxi_aes_gcm_seal(gcm, drbg, NULL, 0, PT, sizeof(PT), gcm_ct, gcm_iv, gcm_tag) != 0 ||
        oxi_aes_ccm_seal(ccm, NONCE, sizeof(NONCE), NULL, 0, PT, sizeof(PT), ccm_ct, ccm_tag) !=
            0 ||
        oxi_aes_cmac(cmac, PT, sizeof(PT), cmac_mac) != 0 ||
        oxi_aes_kw_wrap(kw, PT, 16, kw_ct) != 0 ||
        oxi_aes_kw_wrap_inverse(kw, PT, 16, kwi_ct) != 0 ||
        oxi_aes_kwp_wrap(kw, PT, 16, kwp_ct, sizeof(kwp_ct), &kwp_len) != 0 ||
        oxi_aes_kwp_wrap_inverse(kw, PT, 16, kwpi_ct, sizeof(kwpi_ct), &kwpi_len) != 0 ||
        kwp_len != sizeof(kwp_ct) || kwpi_len != sizeof(kwpi_ct)) {
        fprintf(stderr, "test_key_handle_kind_checked: setup failed\n");
        return 1;
    }
    const AesKeys keys = {gcm, ccm, cbc, ctr, xts, kw, cmac};

    /* GCM */
    ROW("oxi_aes_gcm_key_invocations",
        oxi_aes_gcm_key_invocations((const OxiAesGcmKey *)cbc, O_COUNT),
        oxi_aes_gcm_key_invocations(gcm, O_COUNT));
    ROW("oxi_aes_gcm_seal",
        oxi_aes_gcm_seal((const OxiAesGcmKey *)ctr, drbg, NULL, 0, PT, sizeof(PT), O_DATA, O_IV,
                         O_TAG),
        oxi_aes_gcm_seal(gcm, drbg, NULL, 0, PT, sizeof(PT), O_DATA, O_IV, O_TAG));
    ROW("oxi_aes_gcm_open",
        oxi_aes_gcm_open((const OxiAesGcmKey *)ccm, gcm_iv, NULL, 0, gcm_ct, sizeof(gcm_ct),
                         gcm_tag, O_DATA),
        oxi_aes_gcm_open(gcm, gcm_iv, NULL, 0, gcm_ct, sizeof(gcm_ct), gcm_tag, O_DATA));
    FREE_ROW(oxi_aes_gcm_key_free, gcm, &keys);

    /* CCM */
    ROW("oxi_aes_ccm_key_invocations",
        oxi_aes_ccm_key_invocations((const OxiAesCcmKey *)gcm, O_COUNT),
        oxi_aes_ccm_key_invocations(ccm, O_COUNT));
    ROW("oxi_aes_ccm_seal",
        oxi_aes_ccm_seal((const OxiAesCcmKey *)gcm, NONCE, sizeof(NONCE), NULL, 0, PT,
                         sizeof(PT), O_DATA, O_TAG),
        oxi_aes_ccm_seal(ccm, NONCE, sizeof(NONCE), NULL, 0, PT, sizeof(PT), O_DATA, O_TAG));
    ROW("oxi_aes_ccm_open",
        oxi_aes_ccm_open((const OxiAesCcmKey *)kw, NONCE, sizeof(NONCE), NULL, 0, ccm_ct,
                         sizeof(ccm_ct), ccm_tag, O_DATA),
        oxi_aes_ccm_open(ccm, NONCE, sizeof(NONCE), NULL, 0, ccm_ct, sizeof(ccm_ct), ccm_tag,
                         O_DATA));
    FREE_ROW(oxi_aes_ccm_key_free, ccm, &keys);

    /* CBC */
    ROW("oxi_aes_cbc_encrypt",
        oxi_aes_cbc_encrypt((const OxiAesCbcKey *)ctr, BLOCK16, PT, sizeof(PT), O_DATA),
        oxi_aes_cbc_encrypt(cbc, BLOCK16, PT, sizeof(PT), O_DATA));
    ROW("oxi_aes_cbc_decrypt",
        oxi_aes_cbc_decrypt((const OxiAesCbcKey *)gcm, BLOCK16, PT, sizeof(PT), O_DATA),
        oxi_aes_cbc_decrypt(cbc, BLOCK16, PT, sizeof(PT), O_DATA));
    FREE_ROW(oxi_aes_cbc_key_free, cbc, &keys);

    /* CTR */
    ROW("oxi_aes_ctr", oxi_aes_ctr((const OxiAesCtrKey *)cbc, BLOCK16, PT, sizeof(PT), O_DATA),
        oxi_aes_ctr(ctr, BLOCK16, PT, sizeof(PT), O_DATA));
    FREE_ROW(oxi_aes_ctr_key_free, ctr, &keys);

    /* XTS */
    ROW("oxi_aes_xts_encrypt",
        oxi_aes_xts_encrypt((const OxiAesXtsKey *)cbc, BLOCK16, PT, sizeof(PT), O_DATA),
        oxi_aes_xts_encrypt(xts, BLOCK16, PT, sizeof(PT), O_DATA));
    ROW("oxi_aes_xts_decrypt",
        oxi_aes_xts_decrypt((const OxiAesXtsKey *)ctr, BLOCK16, PT, sizeof(PT), O_DATA),
        oxi_aes_xts_decrypt(xts, BLOCK16, PT, sizeof(PT), O_DATA));
    FREE_ROW(oxi_aes_xts_key_free, xts, &keys);

    /* KW and KWP, forward and inverse cipher */
    ROW("oxi_aes_kw_wrap", oxi_aes_kw_wrap((const OxiAesKwKey *)cmac, PT, 16, O_DATA),
        oxi_aes_kw_wrap(kw, PT, 16, O_DATA));
    ROW("oxi_aes_kw_unwrap",
        oxi_aes_kw_unwrap((const OxiAesKwKey *)ccm, kw_ct, sizeof(kw_ct), O_DATA),
        oxi_aes_kw_unwrap(kw, kw_ct, sizeof(kw_ct), O_DATA));
    ROW("oxi_aes_kwp_wrap",
        oxi_aes_kwp_wrap((const OxiAesKwKey *)gcm, PT, 16, O_DATA, O_DATA_CAP, O_WRITTEN),
        oxi_aes_kwp_wrap(kw, PT, 16, O_DATA, O_DATA_CAP, O_WRITTEN));
    ROW("oxi_aes_kwp_unwrap",
        oxi_aes_kwp_unwrap((const OxiAesKwKey *)cbc, kwp_ct, sizeof(kwp_ct), O_DATA, O_DATA_CAP,
                           O_WRITTEN),
        oxi_aes_kwp_unwrap(kw, kwp_ct, sizeof(kwp_ct), O_DATA, O_DATA_CAP, O_WRITTEN));
    ROW("oxi_aes_kw_wrap_inverse",
        oxi_aes_kw_wrap_inverse((const OxiAesKwKey *)ctr, PT, 16, O_DATA),
        oxi_aes_kw_wrap_inverse(kw, PT, 16, O_DATA));
    ROW("oxi_aes_kw_unwrap_inverse",
        oxi_aes_kw_unwrap_inverse((const OxiAesKwKey *)cmac, kwi_ct, sizeof(kwi_ct), O_DATA),
        oxi_aes_kw_unwrap_inverse(kw, kwi_ct, sizeof(kwi_ct), O_DATA));
    ROW("oxi_aes_kwp_wrap_inverse",
        oxi_aes_kwp_wrap_inverse((const OxiAesKwKey *)ccm, PT, 16, O_DATA, O_DATA_CAP,
                                 O_WRITTEN),
        oxi_aes_kwp_wrap_inverse(kw, PT, 16, O_DATA, O_DATA_CAP, O_WRITTEN));
    ROW("oxi_aes_kwp_unwrap_inverse",
        oxi_aes_kwp_unwrap_inverse((const OxiAesKwKey *)gcm, kwpi_ct, sizeof(kwpi_ct), O_DATA,
                                   O_DATA_CAP, O_WRITTEN),
        oxi_aes_kwp_unwrap_inverse(kw, kwpi_ct, sizeof(kwpi_ct), O_DATA, O_DATA_CAP,
                                   O_WRITTEN));
    FREE_ROW(oxi_aes_kw_key_free, kw, &keys);

    /* CMAC */
    ROW("oxi_aes_cmac", oxi_aes_cmac((const OxiAesCmacKey *)kw, PT, sizeof(PT), O_TAG),
        oxi_aes_cmac(cmac, PT, sizeof(PT), O_TAG));
    ROW("oxi_aes_cmac_verify",
        oxi_aes_cmac_verify((const OxiAesCmacKey *)gcm, PT, sizeof(PT), cmac_mac),
        oxi_aes_cmac_verify(cmac, PT, sizeof(PT), cmac_mac));
    FREE_ROW(oxi_aes_cmac_key_free, cmac, &keys);

    hash_family_rows(&keys);

    oxi_aes_gcm_key_free(gcm);
    oxi_aes_ccm_key_free(ccm);
    oxi_aes_cbc_key_free(cbc);
    oxi_aes_ctr_key_free(ctr);
    oxi_aes_xts_key_free(xts);
    oxi_aes_kw_key_free(kw);
    oxi_aes_cmac_key_free(cmac);
    oxi_drbg_free(drbg);
    if (failures != 0) {
        fprintf(stderr, "test_key_handle_kind_checked: %d checks failed\n", failures);
        return 2;
    }
    printf("test_key_handle_kind_checked: OK\n");
    return 0;
}
