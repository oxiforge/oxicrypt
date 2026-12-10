/* The twelve deprecated seed-taking oxi_slh_dsa_<set>_keygen functions
 * still generate the key pair of their own parameter set.
 *
 * Each is called with the seed xi = 0x00, 0x01, ..., 3n - 1, framed as
 * SK.seed || SK.prf || PK.seed (FIPS 205 §9.1 Algorithm 18), and must
 * return 0, write exactly 2n bytes through pk_out and 4n through sk_out,
 * and return the pair whose digest is recorded below. Each digest is
 * SHA-256 of the 6n bytes pk || sk that the same call returns in release
 * v0.27.0. A pair that differs from the one that release returns fails
 * here, as does a function wired to the key generation of another set of
 * the same size.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FILL 0xA5
#define GUARD 16

typedef struct {
    const char *name;
    size_t n;
    int (*keygen)(const uint8_t *, uint8_t *, uint8_t *);
    const char *digest;
} SeededSet;

#define SEEDED(set, n, digest) {"oxi_slh_dsa_" #set "_keygen", n, oxi_slh_dsa_##set##_keygen, digest}

static const SeededSet SETS[] = {
    SEEDED(sha2_128s, 16, "f7747442c9d307f36947ea88282b8a852ceaae946fd2642ce1868af655fb01dc"),
    SEEDED(sha2_128f, 16, "242253349682629d98bc35ab380a24971114f671b156a36f4cb5811cbff27123"),
    SEEDED(sha2_192s, 24, "bac6984291a354ee975f54ef05a73bbb62de0b6522d47b655dcdaf34cf36fa2b"),
    SEEDED(sha2_192f, 24, "97bff3661271f1b00d2feb7b31d06fd105ee7dd3afd273a5337f9c9fcdc8b4f4"),
    SEEDED(sha2_256s, 32, "ded5bdcb3c10e3507da2f7be40ea396d1f9acaae94d27da37e9878444053b5ee"),
    SEEDED(sha2_256f, 32, "3d396335342420f0b6b927e6394d959f7c391ea4f91a6b21f5199cbed5367142"),
    SEEDED(shake_128s, 16, "62cc845bb95a4d593d7454bf70f85128fe0a4aca5cfd3f15cfe77c3c41c92762"),
    SEEDED(shake_128f, 16, "d6830c0fd987eded835119adac47abd91621ceee26b2197501484fef386aff0c"),
    SEEDED(shake_192s, 24, "5ae9a56c345814a339b11fd1b1a022f8683688f380aa8049593f5afee0d5d9aa"),
    SEEDED(shake_192f, 24, "7870f435231a1dfa571285e0555b2fd15102688524fe6abdd28b451b0dcf9d15"),
    SEEDED(shake_256s, 32, "eb2e313aa90e1468337efd4a72fb0d415cbcaeb07b7d83eedd174a6b6d92f541"),
    SEEDED(shake_256f, 32, "bd7c31910de9bbec554e6245e9aeea2bfd6ead21af07a409cd258a944eaa259f"),
};
#define N_SETS (sizeof SETS / sizeof SETS[0])

static int failures;

static void fail(const char *name, const char *what) {
    fprintf(stderr, "%s: %s\n", name, what);
    failures++;
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init(Unrestricted) failed\n");
        return 1;
    }
    for (size_t i = 0; i < N_SETS; i++) {
        const SeededSet *s = &SETS[i];
        uint8_t xi[96], out[64 + 128 + GUARD], digest[32];
        char hex[65];
        for (size_t j = 0; j < 3 * s->n; j++) xi[j] = (uint8_t)j;
        /* pk and sk side by side, as SHA-256(pk || sk) reads them, with the
         * guard after sk; pk_out's own overrun would land in sk and change
         * the digest. */
        memset(out, FILL, sizeof out);
        int rc = s->keygen(xi, out, out + 2 * s->n);
        if (rc != OXI_RESULT_OK) {
            fprintf(stderr, "%s: rc=%d, expected 0\n", s->name, rc);
            failures++;
            continue;
        }
        for (size_t j = 6 * s->n; j < 6 * s->n + GUARD; j++)
            if (out[j] != FILL) {
                fail(s->name, "wrote past the end of sk_out");
                break;
            }
        if (oxi_sha256(out, 6 * s->n, digest) != OXI_RESULT_OK) {
            fail(s->name, "oxi_sha256 failed");
            continue;
        }
        for (size_t j = 0; j < 32; j++) snprintf(hex + 2 * j, 3, "%02x", digest[j]);
        if (strcmp(hex, s->digest) != 0) {
            fprintf(stderr, "%s: SHA-256(pk || sk) = %s, expected %s\n", s->name, hex,
                    s->digest);
            failures++;
        }
    }
    if (failures != 0) {
        fprintf(stderr, "test_slh_dsa_seeded_keygen_still_runs: %d failures\n", failures);
        return 1;
    }
    printf("test_slh_dsa_seeded_keygen_still_runs: OK (%zu functions match their recorded "
           "pairs)\n",
           N_SETS);
    return 0;
}
