/* An XTS key handle encrypts and decrypts data units of its own length only.
 * Any other length returns LengthMismatch = 23 and writes nothing.
 *
 * A key set for 512 bytes refuses 0, 16, 511, 513 and 528, and keys set for
 * 16, 17, 512 and 2^24 bytes accept their own length, for both key sizes and
 * directions. Each accepted data unit decrypts back to its plaintext.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME "test_aes_xts_data_unit_length"
#define LONGEST ((size_t)1 << 24)

static const uint8_t NUMBER[16] = {0x07};
static const uint8_t FILLS[2] = {0xA5, 0x5A};

static int failures;

typedef int (*Xts)(const OxiAesXtsKey *, const uint8_t *, const uint8_t *, uintptr_t, uint8_t *);
static const struct {
    const char *name;
    Xts op;
} DIRECTIONS[2] = {{"encrypt", oxi_aes_xts_encrypt}, {"decrypt", oxi_aes_xts_decrypt}};

static void fail(uintptr_t key_len, const char *direction, size_t len, const char *what) {
    fprintf(stderr, NAME ", %zu-byte key, %s, %zu bytes: %s\n", (size_t)key_len, direction, len,
            what);
    failures++;
}

static void refusals(const uint8_t *key_bytes, uintptr_t key_len, const uint8_t *in) {
    static const size_t lens[] = {0, 16, 511, 513, 528};
    static uint8_t out[528];
    OxiAesXtsKey *key = NULL;
    if (oxi_aes_xts_key_new(key_bytes, key_len, 512, &key) != 0) {
        fail(key_len, "key", 512, "not built");
        return;
    }
    for (size_t d = 0; d < 2; d++) {
        for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
            for (size_t f = 0; f < 2; f++) {
                memset(out, FILLS[f], sizeof(out));
                if (DIRECTIONS[d].op(key, NUMBER, in, lens[i], out) != OXI_RESULT_LENGTH_MISMATCH) {
                    fail(key_len, DIRECTIONS[d].name, lens[i], "did not return LengthMismatch");
                }
                for (size_t b = 0; b < sizeof(out); b++) {
                    if (out[b] != FILLS[f]) {
                        fail(key_len, DIRECTIONS[d].name, lens[i], "an output byte was written");
                        break;
                    }
                }
            }
        }
    }
    oxi_aes_xts_key_free(key);
}

static void accepted(const uint8_t *key_bytes, uintptr_t key_len, const uint8_t *in, uint8_t *ct,
                     uint8_t *back) {
    static const size_t lens[] = {16, 17, 512, LONGEST};
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        const size_t len = lens[i];
        OxiAesXtsKey *key = NULL;
        if (oxi_aes_xts_key_new(key_bytes, key_len, len, &key) != 0) {
            fail(key_len, "key", len, "not built");
            continue;
        }
        memset(ct, 0, len);
        memset(back, 0, len);
        if (oxi_aes_xts_encrypt(key, NUMBER, in, len, ct) != 0 || memcmp(ct, in, len) == 0) {
            fail(key_len, "encrypt", len, "refused, or left the plaintext as it was");
        }
        if (oxi_aes_xts_decrypt(key, NUMBER, ct, len, back) != 0 || memcmp(back, in, len) != 0) {
            fail(key_len, "decrypt", len, "refused, or not the plaintext");
        }
        oxi_aes_xts_key_free(key);
    }
}

int main(void) {
    uint8_t key[64];
    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)i;
    }
    uint8_t *in = malloc(LONGEST), *ct = malloc(LONGEST), *back = malloc(LONGEST);
    if (oxi_init(0) != 0 || in == NULL || ct == NULL || back == NULL) {
        fprintf(stderr, NAME ": setup failed\n");
        return 1;
    }
    for (size_t i = 0; i < LONGEST; i++) {
        in[i] = (uint8_t)(i * 31 + (i >> 8));
    }
    for (uintptr_t key_len = 32; key_len <= 64; key_len += 32) {
        refusals(key, key_len, in);
        accepted(key, key_len, in, ct, back);
    }
    free(in);
    free(ct);
    free(back);
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK\n");
    return 0;
}
