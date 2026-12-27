/* The RSA signature verification functions through oxicrypt.h.
 *
 * rsa_vectors.h is written by rsa-vectors.py from the vendored NIST files: a
 * valid signature for each scheme, modulus size and hash. Each function
 * accepts its own and refuses it with the message or the signature changed,
 * under an invalid key and out of range. The row=<name> lines are compared
 * with the functions oxicrypt.h declares. rsa::verify_tests of the crate's
 * unit tests covers the order of the checks.
 */

#include "rsa_vectors.h"
#include <stdio.h>
#include <string.h>

#define N_VECTORS (sizeof(VECTORS) / sizeof(VECTORS[0]))
#define MAX_LEN 512

static int failures;

static void expect(size_t at, const char *what, const uint8_t *n, uint64_t e,
                   const uint8_t *message, const uint8_t *signature, int want) {
    int rc = VECTORS[at].verify(n, e, message, VECTORS[at].message_len, signature);
    if (rc != want) {
        fprintf(stderr, "%s, %s, %s: rc=%d, expected %d\n", VECTORS[at].function,
                VECTORS[at].source, what, rc, want);
        failures++;
    }
}

/* `bytes` with the lowest bit of the byte at `at` changed. */
static const uint8_t *changed(const uint8_t *bytes, uintptr_t len, uintptr_t at) {
    static uint8_t copy[MAX_LEN];
    memcpy(copy, bytes, len);
    copy[at] ^= 1;
    return copy;
}

static void check(size_t at) {
    const uint8_t *n = VECTORS[at].n, *message = VECTORS[at].message, *s = VECTORS[at].signature;
    const uintptr_t len = VECTORS[at].n_len, message_len = VECTORS[at].message_len;
    const uint64_t e = VECTORS[at].e;
    if (len > MAX_LEN || message_len > MAX_LEN) {
        fprintf(stderr, "%s: a vector over %d bytes\n", VECTORS[at].function, MAX_LEN);
        failures++;
        return;
    }
    expect(at, "valid", n, e, message, s, OXI_RESULT_OK);
    expect(at, "changed message", n, e, changed(message, message_len, message_len - 1), s,
           OXI_RESULT_TAG_MISMATCH);
    expect(at, "changed signature", n, e, message, changed(s, len, len - 1),
           OXI_RESULT_TAG_MISMATCH);
    expect(at, "even n", changed(n, len, len - 1), e, message, s, OXI_RESULT_INVALID_INPUT);
    expect(at, "even e", n, 65538, message, s, OXI_RESULT_INVALID_INPUT);
    expect(at, "small e", n, 3, message, s, OXI_RESULT_INVALID_INPUT);
    expect(at, "signature n", n, e, message, n, OXI_RESULT_INVALID_INPUT);
    expect(at, "NULL message", n, e, NULL, s, OXI_RESULT_INVALID_INPUT);
    expect(at, "NULL n", NULL, e, message, s, OXI_RESULT_NULL_POINTER);
    expect(at, "NULL signature", n, e, message, NULL, OXI_RESULT_NULL_POINTER);
    printf("row=%s\n", VECTORS[at].function);
}

int main(void) {
    if (oxi_init(0) != OXI_RESULT_OK) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    for (size_t at = 0; at < N_VECTORS; at++) {
        check(at);
    }
    if (failures != 0) {
        fprintf(stderr, "test_rsa_verify: %d failures\n", failures);
        return 1;
    }
    printf("test_rsa_verify: OK\n");
    return 0;
}
