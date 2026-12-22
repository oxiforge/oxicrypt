/* The 19 one-shot functions of the hash family against known answers.
 *
 * hash_vectors.h is written by hash-vectors.py from the vendored NIST files
 * and the independent HMAC vectors. Each vector runs through the one-shot
 * function and, whole, through a handle; a MAC NIST truncated is compared
 * over its length. Every function must have at least one vector. An HMAC key
 * of 13 bytes returns 5, and SHAKE serves 0 to 65,536 bytes in a call,
 * refuses 65,537 with 12 and requires `out` at length 0 too. On every
 * refusal the output is unwritten.
 */

#include "hash_family.h"
#include "hash_vectors.h"

#define N_VECTORS (sizeof(VECTORS) / sizeof(VECTORS[0]))
#define SENTINEL 0xA5

static uint8_t out[MAX_SHAKE + 1];
static uint8_t whole[MAX_SHAKE];

static int run_vectors(const algorithm *a) {
    int run = 0;
    for (size_t i = 0; i < N_VECTORS; i++) {
        if (strcmp(VECTORS[i].function, a->name) != 0) {
            continue;
        }
        const char *source = VECTORS[i].source;
        const uint8_t *key = VECTORS[i].key, *message = VECTORS[i].message;
        const uintptr_t key_len = VECTORS[i].key_len, message_len = VECTORS[i].message_len;
        const uintptr_t vector_len = VECTORS[i].output_len;
        const uintptr_t len = a->type == SHAKE ? vector_len : a->len;
        if (vector_len == 0 || vector_len > len) {
            fprintf(stderr, "%s, %s: a vector of %zu bytes\n", a->name, source,
                    (size_t)vector_len);
            failures++;
            continue;
        }
        memset(out, SENTINEL, sizeof(out));
        expect(a->name, source, a->one_shot(key, key_len, message, message_len, out, len), 0);
        expect_equal(a->name, source, out, VECTORS[i].output, vector_len);
        expect_unwritten(a->name, source, out + len, 64, SENTINEL);

        void *h = NULL;
        expect(a->new_name, source, a->new_handle(key, key_len, &h), 0);
        expect(a->new_name, source, OPS[a->type].update(h, message, message_len), 0);
        memset(out, SENTINEL, sizeof(out));
        expect(a->new_name, source, OPS[a->type].output(h, out, len), 0);
        expect_equal(a->new_name, source, out, VECTORS[i].output, vector_len);
        OPS[a->type].release(h);
        run++;
    }
    return run;
}

static void key_of_13_bytes(const algorithm *a) {
    void *const sentinel = (void *)(uintptr_t)0x5a5a5a50u;
    void *h = sentinel;
    memset(out, SENTINEL, sizeof(out));
    expect(a->name, "13-byte key", a->one_shot(PATTERN, 13, PATTERN, 100, out, a->len),
           OXI_RESULT_INVALID_INPUT);
    expect_unwritten(a->name, "13-byte key", out, a->len, SENTINEL);
    expect(a->new_name, "13-byte key", a->new_handle(PATTERN, 13, &h), OXI_RESULT_INVALID_INPUT);
    if (h != sentinel) {
        fprintf(stderr, "%s, 13-byte key: *out written\n", a->new_name);
        failures++;
    }
}

static void shake_lengths(const algorithm *a) {
    memset(out, SENTINEL, sizeof(out));
    expect(a->name, "65,537 bytes", a->one_shot(NULL, 0, PATTERN, 100, out, MAX_SHAKE + 1),
           OXI_RESULT_OUTPUT_TOO_LONG);
    expect_unwritten(a->name, "65,537 bytes", out, sizeof(out), SENTINEL);
    expect(a->name, "0 bytes", a->one_shot(NULL, 0, PATTERN, 100, out, 0), 0);
    expect_unwritten(a->name, "0 bytes", out, sizeof(out), SENTINEL);
    expect(a->name, "NULL out, 0 bytes", a->one_shot(NULL, 0, PATTERN, 100, NULL, 0),
           OXI_RESULT_NULL_POINTER);
    expect(a->name, "65,536 bytes", a->one_shot(NULL, 0, PATTERN, 100, whole, MAX_SHAKE), 0);
    expect(a->name, "1 byte", a->one_shot(NULL, 0, PATTERN, 100, out, 1), 0);
    expect_equal(a->name, "1 byte", out, whole, 1);
    expect_unwritten(a->name, "1 byte", out + 1, sizeof(out) - 1, SENTINEL);
}

int main(void) {
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    for (size_t i = 0; i < sizeof(PATTERN); i++) {
        PATTERN[i] = (uint8_t)(i % 251);
    }
    int run = 0;
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        int n = run_vectors(a);
        if (n == 0) {
            fprintf(stderr, "%s: no vector\n", a->name);
            failures++;
        }
        run += n;
        if (a->type == HMAC) {
            key_of_13_bytes(a);
        } else if (a->type == SHAKE) {
            shake_lengths(a);
        }
    }
    if ((size_t)run != N_VECTORS) {
        fprintf(stderr, "%d of %zu vectors run\n", run, N_VECTORS);
        failures++;
    }
    printf("test_hash_known_answers: %d vectors\n", run);
    return verdict("test_hash_known_answers");
}
