/* The length limits of the GCM, CCM and KW functions at the C boundary, each
 * checked before the function allocates a buffer for its output.
 *
 * The address space of the process is limited so that no such buffer fits. A
 * length a function accepts therefore returns Internal = 255, and a length
 * over a limit returns the code of that limit only if the check comes
 * first:
 *
 *   - GCM, seal and open: a text of 2^36 - 32 bytes with 2^61 - 1 bytes of
 *     associated data is accepted; a text of 2^36 - 31 bytes returns
 *     InvalidPayloadLength = 26, and 2^61 bytes of associated data
 *     InvalidAadLength = 27;
 *   - CCM seal: a payload of 2^24 - 1 bytes under a 12-byte nonce is
 *     accepted; 2^24 bytes return 26, and the longest payload here under a
 *     14-byte nonce InvalidNonceLength = 24;
 *   - KW wrap, both cipher directions: 2^57 - 8 bytes are accepted and 2^57
 *     return 26;
 *   - KW unwrap, both cipher directions: 2^57 bytes are accepted, 2^57 + 8
 *     return 26 and 2^57 + 1 LengthMismatch = 23.
 *
 * Texts up to 2^36 bytes are passed over address space mapped for reading
 * and never touched. Longer ranges cannot be mapped: they start in the upper
 * half of the address space, where a process has no memory, so a function
 * that read or wrote one would end the test. Every output is in that half
 * too, except the IV and the tag, which must keep their sentinel.
 *
 * The library allocates its output buffer before it forms a slice over an
 * input. It forms none over the ranges of an accepted length here only
 * because that allocation fails, which is what the address-space limit is
 * for. The test therefore first checks that malloc refuses the buffers under
 * the limit, and stops if it does not. For the same reason the GCM calls with the
 * longest associated data, which has no buffer, have the longest text too.
 * This test cannot see a slice; the unit tests
 * longest_inputs_without_memory_form_no_slice and aes_allocation_failure
 * count them.
 *
 * A 32-bit target has no length that reaches these limits but the two of
 * CCM, and the test does nothing there.
 */

#define _GNU_SOURCE

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>

#define NAME "test_aes_length_limits"

#if SIZE_MAX > 0xFFFFFFFFu
#define SENTINEL 0xA5
#define POW2(n) ((uintptr_t)1 << (n))
#define GCM_TEXT_MAX (POW2(36) - 32)
#define GCM_AAD_MAX (POW2(61) - 1)
#define CCM_PAYLOAD_MAX (POW2(24) - 1)
#define UPPER_OUT ((uint8_t *)POW2(63))
#define UPPER_IN ((const uint8_t *)(POW2(63) + POW2(61)))
#define UPPER_AAD ((const uint8_t *)(POW2(63) + POW2(62)))
#define INTERNAL OXI_RESULT_INTERNAL
#define PAYLOAD OXI_RESULT_INVALID_PAYLOAD_LENGTH

static const uint8_t KEY[32] = {0x5A};
static const uint8_t NONCE[14] = {0x12};

static const uint8_t *text;
static uint8_t iv[12], tag[16];
static int failures;

static void expect(const char *check, int rc, int want) {
    if (rc != want) {
        fprintf(stderr, NAME ", %s: rc=%d, expected %d\n", check, rc, want);
        failures++;
    }
    for (size_t i = 0; i < sizeof(tag); i++) {
        if (tag[i] != SENTINEL || iv[i % sizeof(iv)] != SENTINEL) {
            fprintf(stderr, NAME ", %s: an output was written\n", check);
            failures++;
            memset(iv, SENTINEL, sizeof(iv));
            memset(tag, SENTINEL, sizeof(tag));
            break;
        }
    }
}

static void gcm_limits(const OxiAesGcmKey *key, OxiDrbg *drbg) {
#define SEAL(aad_len, len)                                                               \
    oxi_aes_gcm_seal(key, drbg, UPPER_AAD, aad_len, text, len, UPPER_OUT, iv, tag)
#define OPEN(aad_len, len)                                                               \
    oxi_aes_gcm_open(key, NONCE, UPPER_AAD, aad_len, text, len, tag, UPPER_OUT)
    expect("gcm seal, longest text and aad", SEAL(GCM_AAD_MAX, GCM_TEXT_MAX), INTERNAL);
    expect("gcm seal, text one byte over", SEAL(0, GCM_TEXT_MAX + 1), PAYLOAD);
    expect("gcm seal, aad one byte over", SEAL(GCM_AAD_MAX + 1, GCM_TEXT_MAX),
           OXI_RESULT_INVALID_AAD_LENGTH);
    expect("gcm open, longest text and aad", OPEN(GCM_AAD_MAX, GCM_TEXT_MAX), INTERNAL);
    expect("gcm open, text one byte over", OPEN(0, GCM_TEXT_MAX + 1), PAYLOAD);
    expect("gcm open, aad one byte over", OPEN(GCM_AAD_MAX + 1, GCM_TEXT_MAX),
           OXI_RESULT_INVALID_AAD_LENGTH);
}

static void ccm_limits(const OxiAesCcmKey *key) {
#define CCM_SEAL(nonce_len, len)                                                         \
    oxi_aes_ccm_seal(key, NONCE, nonce_len, NULL, 0, text, len, UPPER_OUT, tag)
    expect("ccm seal, longest payload", CCM_SEAL(12, CCM_PAYLOAD_MAX), INTERNAL);
    expect("ccm seal, payload one byte over", CCM_SEAL(12, POW2(24)), PAYLOAD);
    expect("ccm seal, 14-byte nonce", CCM_SEAL(14, POW2(36)), OXI_RESULT_INVALID_NONCE_LENGTH);
}

typedef int (*Kw)(const OxiAesKwKey *, const uint8_t *, uintptr_t, uint8_t *);

static void kw_limits(const OxiAesKwKey *key, Kw wrap, Kw unwrap) {
    expect("kw wrap, longest", wrap(key, UPPER_IN, POW2(57) - 8, UPPER_OUT), INTERNAL);
    expect("kw wrap, 8 bytes over", wrap(key, UPPER_IN, POW2(57), UPPER_OUT), PAYLOAD);
    expect("kw unwrap, longest", unwrap(key, UPPER_IN, POW2(57), UPPER_OUT), INTERNAL);
    expect("kw unwrap, 8 bytes over", unwrap(key, UPPER_IN, POW2(57) + 8, UPPER_OUT), PAYLOAD);
    expect("kw unwrap, 1 byte over", unwrap(key, UPPER_IN, POW2(57) + 1, UPPER_OUT),
           OXI_RESULT_LENGTH_MISMATCH);
}

/* Whether malloc refuses `len` bytes. The pointer is volatile so that the
 * compiler keeps the call. */
static int refused_by_malloc(uintptr_t len) {
    void *volatile p = malloc(len);
    if (p == NULL) {
        return 1;
    }
    free(p);
    fprintf(stderr, NAME ": malloc granted %ju bytes under the address-space limit\n",
            (uintmax_t)len);
    return 0;
}

int main(void) {
    OxiAesGcmKey *gcm = NULL;
    OxiAesCcmKey *ccm = NULL;
    OxiAesKwKey *kw = NULL;
    OxiDrbg *drbg = NULL;
    if (oxi_init(0) != 0 || oxi_aes_gcm_key_new(KEY, sizeof(KEY), &gcm) != 0 ||
        oxi_aes_ccm_key_new(KEY, sizeof(KEY), 16, &ccm) != 0 ||
        oxi_aes_kw_key_new(KEY, sizeof(KEY), &kw) != 0 ||
        oxi_hmac_drbg_sha256_new_rbg(&drbg) != 0 || oxi_drbg_instantiate(drbg, NULL, 0) != 0) {
        fprintf(stderr, NAME ": setup failed\n");
        return 1;
    }
    void *region = mmap(NULL, POW2(36), PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                        -1, 0);
    if (region == MAP_FAILED) {
        perror(NAME ": mmap");
        return 1;
    }
    text = region;
    memset(iv, SENTINEL, sizeof(iv));
    memset(tag, SENTINEL, sizeof(tag));

    /* Below what the region alone takes, so nothing more can be mapped. */
    struct rlimit before, lowered;
    if (getrlimit(RLIMIT_AS, &before) != 0) {
        perror(NAME ": getrlimit");
        return 1;
    }
    lowered = before;
    lowered.rlim_cur = POW2(30);
    if (setrlimit(RLIMIT_AS, &lowered) != 0) {
        perror(NAME ": setrlimit");
        return 1;
    }
    /* The KW buffers are longer than the longest GCM text. */
    if (!refused_by_malloc(GCM_TEXT_MAX) || !refused_by_malloc(CCM_PAYLOAD_MAX)) {
        return 1;
    }
    gcm_limits(gcm, drbg);
    ccm_limits(ccm);
    kw_limits(kw, oxi_aes_kw_wrap, oxi_aes_kw_unwrap);
    kw_limits(kw, oxi_aes_kw_wrap_inverse, oxi_aes_kw_unwrap_inverse);
    if (setrlimit(RLIMIT_AS, &before) != 0) {
        perror(NAME ": setrlimit back");
        return 1;
    }

    munmap(region, POW2(36));
    oxi_drbg_free(drbg);
    oxi_aes_kw_key_free(kw);
    oxi_aes_ccm_key_free(ccm);
    oxi_aes_gcm_key_free(gcm);
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK\n");
    return 0;
}
#else
int main(void) {
    printf(NAME ": OK (32-bit target, nothing to check)\n");
    return 0;
}
#endif
