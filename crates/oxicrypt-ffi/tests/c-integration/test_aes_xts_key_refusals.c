/* The keys oxi_aes_xts_key_new refuses with InvalidInput = 5: equal halves
 * (FIPS 140-3 IG C.I requires Key_1 and Key_2 to differ), a key length other
 * than 32 or 64 bytes, and a data unit length outside 16 to 2^24 bytes.
 *
 * Each refusal must leave `*out` as it was, and a key handle built before the
 * refusals must give the same ciphertext after each one. Halves that differ
 * in one bit, the first or the last, and data unit lengths of 16 and 2^24
 * bytes are accepted.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NAME "test_aes_xts_key_refusals"
#define UNIT 20
#define UNIT_MAX ((uintptr_t)1 << 24)

static int failures;

/* Any address that is no handle: `*out` must still hold it after a refusal. */
static int marker;
#define UNWRITTEN ((OxiAesXtsKey *)(void *)&marker)

static uint8_t expected[UNIT];

static int encrypt(const OxiAesXtsKey *key, uint8_t out[UNIT]) {
    static const uint8_t number[16] = {0x01};
    static const uint8_t data[UNIT] = {0x5a};
    return oxi_aes_xts_encrypt(key, number, data, UNIT, out);
}

static void refused(const char *what, const OxiAesXtsKey *live, const uint8_t *key,
                    uintptr_t key_len, uintptr_t unit) {
    OxiAesXtsKey *out = UNWRITTEN;
    int rc = oxi_aes_xts_key_new(key, key_len, unit, &out);
    if (rc != OXI_RESULT_INVALID_INPUT) {
        fprintf(stderr, NAME ", %s: rc=%d, expected %d\n", what, rc, OXI_RESULT_INVALID_INPUT);
        failures++;
    }
    if (out != UNWRITTEN) {
        fprintf(stderr, NAME ", %s: *out was written\n", what);
        failures++;
    }
    uint8_t ct[UNIT] = {0};
    if (encrypt(live, ct) != 0 || memcmp(ct, expected, sizeof(ct)) != 0) {
        fprintf(stderr, NAME ", %s: the key built before it changed\n", what);
        failures++;
    }
}

static void accepted(const char *what, const uint8_t *key, uintptr_t key_len, uintptr_t unit) {
    OxiAesXtsKey *out = NULL;
    int rc = oxi_aes_xts_key_new(key, key_len, unit, &out);
    if (rc != 0 || out == NULL) {
        fprintf(stderr, NAME ", %s: rc=%d, expected 0\n", what, rc);
        failures++;
    }
    oxi_aes_xts_key_free(out);
}

int main(void) {
    uint8_t good[96];
    for (size_t i = 0; i < sizeof(good); i++) {
        good[i] = (uint8_t)i;
    }
    OxiAesXtsKey *live = NULL;
    if (oxi_init(0) != 0 || oxi_aes_xts_key_new(good, 64, UNIT, &live) != 0 ||
        encrypt(live, expected) != 0) {
        fprintf(stderr, NAME ": setup failed\n");
        return 1;
    }

    static const uintptr_t key_lens[] = {0, 15, 16, 24, 31, 33, 48, 63, 65, 96};
    for (size_t i = 0; i < sizeof(key_lens) / sizeof(key_lens[0]); i++) {
        char what[40];
        snprintf(what, sizeof(what), "%zu-byte key", (size_t)key_lens[i]);
        refused(what, live, good, key_lens[i], UNIT);
    }

    static const uintptr_t sizes[] = {32, 64};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        const uintptr_t len = sizes[i];
        const uintptr_t half = len / 2;
        char what[64];
        uint8_t key[64];
        memcpy(key, good, half);
        memcpy(key + half, good, half);
        snprintf(what, sizeof(what), "%zu-byte key, equal halves", (size_t)len);
        refused(what, live, key, len, UNIT);
        key[half] ^= 0x80;
        snprintf(what, sizeof(what), "%zu-byte key, halves differ in the first bit", (size_t)len);
        accepted(what, key, len, UNIT);
        key[half] ^= 0x80;
        key[len - 1] ^= 0x01;
        snprintf(what, sizeof(what), "%zu-byte key, halves differ in the last bit", (size_t)len);
        accepted(what, key, len, UNIT);

        snprintf(what, sizeof(what), "%zu-byte key, data unit", (size_t)len);
        refused(what, live, good, len, 0);
        refused(what, live, good, len, 15);
        refused(what, live, good, len, UNIT_MAX + 1);
        refused(what, live, good, len, SIZE_MAX);
        accepted(what, good, len, 16);
        accepted(what, good, len, UNIT_MAX);
    }

    oxi_aes_xts_key_free(live);
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK\n");
    return 0;
}
