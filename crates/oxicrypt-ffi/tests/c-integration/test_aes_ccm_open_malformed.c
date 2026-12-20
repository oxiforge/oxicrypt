/* oxi_aes_ccm_open gives a malformed input the result and the charge of a
 * wrong tag over the same lengths (SP 800-38C §6.2: the two must not be
 * told apart).
 *
 * The malformed inputs are nonces of 0, 6, 14 and 64 bytes, a NULL nonce of
 * 0 bytes, and 2^16 bytes of ciphertext under a 13-byte nonce, whose 2-byte
 * length field cannot represent them. Each returns TagMismatch = 22, leaves
 * `pt` unwritten and spends the block-cipher calls, read with
 * oxi_aes_ccm_key_invocations, that the wrong tag spends.
 *
 * The module processes a malformed input under a substitute nonce of seven
 * zero bytes. A message sealed under that nonce opens with it, and never
 * with a nonce of 0, 6 or 14 bytes, nor, when it is 2^16 bytes long, with a
 * 13-byte nonce.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NAME "test_aes_ccm_open_malformed"
#define CHECKS 12
#define SENTINEL 0xA5
#define LONG_LEN (1u << 16)

static const uint8_t KEY[32] = {0xee, 0x8c, 0xe1};
static const uint8_t NONCE[64] = {0x12, 0x16, 0x42};
static const uint8_t ZEROS[14];
static const uint8_t AAD[20] = {0x71, 0x8d, 0x13};

static uint8_t ct[LONG_LEN], pt[LONG_LEN];
static OxiAesCcmKey *key;
static int failures;
static int checks;

static uint64_t spent(void) {
    uint64_t n = UINT64_MAX;
    if (oxi_aes_ccm_key_invocations(key, &n) != 0) {
        fprintf(stderr, NAME ": the count cannot be read\n");
        failures++;
    }
    return n;
}

/* An open that must return 22 and write nothing. Returns what it spent. */
static uint64_t refused(const char *check, const uint8_t *nonce, size_t nonce_len, size_t len,
                        const uint8_t *tag) {
    memset(pt, SENTINEL, sizeof(pt));
    uint64_t before = spent();
    int rc = oxi_aes_ccm_open(key, nonce, nonce_len, AAD, sizeof(AAD), ct, len, tag, pt);
    uint64_t charge = spent() - before;
    if (rc != OXI_RESULT_TAG_MISMATCH) {
        fprintf(stderr, NAME ", %s: rc=%d, expected 22\n", check, rc);
        failures++;
    }
    for (size_t i = 0; i < sizeof(pt); i++) {
        if (pt[i] != SENTINEL) {
            fprintf(stderr, NAME ", %s: pt[%zu] written\n", check, i);
            failures++;
            break;
        }
    }
    checks++;
    return charge;
}

static void same_charge(const char *check, uint64_t charge, uint64_t wrong_tag) {
    if (charge != wrong_tag || charge == 0) {
        fprintf(stderr, NAME ", %s: %ju spent, a wrong tag spends %ju\n", check,
                (uintmax_t)charge, (uintmax_t)wrong_tag);
        failures++;
    }
}

/* Seals `len` bytes into `ct` under the substitute nonce. Control: the
 * message opens with the nonce it was sealed with. */
static void seal_under_substitute(const uint8_t *message, size_t len, uint8_t *tag) {
    if (oxi_aes_ccm_seal(key, ZEROS, 7, AAD, sizeof(AAD), message, len, ct, tag) != 0 ||
        oxi_aes_ccm_open(key, ZEROS, 7, AAD, sizeof(AAD), ct, len, tag, pt) != 0 ||
        memcmp(pt, message, len) != 0) {
        fprintf(stderr, NAME ": %zu bytes do not open with the nonce they were sealed with\n",
                len);
        failures++;
    }
}

int main(void) {
    uint8_t tag[16] = {0};
    if (oxi_init(0) != 0 || oxi_aes_ccm_key_new(KEY, sizeof(KEY), sizeof(tag), &key) != 0) {
        fprintf(stderr, NAME ": setup failed\n");
        return 1;
    }

    uint64_t wrong = refused("wrong tag", NONCE, 13, 37, tag);
    same_charge("0-byte nonce", refused("0-byte nonce", NONCE, 0, 37, tag), wrong);
    same_charge("NULL nonce", refused("NULL nonce", NULL, 0, 37, tag), wrong);
    same_charge("6-byte nonce", refused("6-byte nonce", NONCE, 6, 37, tag), wrong);
    same_charge("14-byte nonce", refused("14-byte nonce", NONCE, 14, 37, tag), wrong);
    same_charge("64-byte nonce", refused("64-byte nonce", NONCE, 64, 37, tag), wrong);

    uint64_t wrong_long = refused("wrong tag, 2^16 bytes", NONCE, 12, LONG_LEN, tag);
    same_charge("2^16 bytes, 13-byte nonce",
                refused("2^16 bytes, 13-byte nonce", NONCE, 13, LONG_LEN, tag), wrong_long);

    static const uint8_t message[LONG_LEN] = {0xc7};
    seal_under_substitute(message, 37, tag);
    refused("sealed under the substitute, 0-byte nonce", ZEROS, 0, 37, tag);
    refused("sealed under the substitute, 6-byte nonce", ZEROS, 6, 37, tag);
    refused("sealed under the substitute, 14-byte nonce", ZEROS, 14, 37, tag);
    seal_under_substitute(message, LONG_LEN, tag);
    refused("2^16 bytes sealed under the substitute, 13-byte nonce", ZEROS, 13, LONG_LEN, tag);

    oxi_aes_ccm_key_free(key);
    if (checks != CHECKS) {
        fprintf(stderr, NAME ": %d opens refused, expected %d\n", checks, CHECKS);
        failures++;
    }
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK (%d opens)\n", checks);
    return 0;
}
