/* Each of the fifteen HKDF, PBKDF2 and SP 800-108 functions refuses an
 * output longer than its maximum.
 *
 * The inputs and a 64-byte output buffer filled with a sentinel sit in one
 * array, the output after every input, so an output range of any length
 * starting there shares no byte with an input and the overlap check cannot
 * refuse first. On a 64-bit target, for each of the twelve PBKDF2 and
 * SP 800-108 functions an out_len of 2^40 returns OutputTooLong = 12 with
 * the sentinel intact; a buffer of 2^40 bytes cannot be allocated on the
 * test hosts, so a function that staged the request would abort the process
 * before the next call. The three HKDF functions are refused at 255 × H + 1
 * bytes, a length that can be allocated, so this test does not show the
 * order for them; the unit test over_long_output_is_refused_before_any_allocation
 * in src/kdf.rs shows it for all fifteen.
 *
 * Lengths past the address space: an out_len of SIZE_MAX, and each input
 * length at SIZE_MAX / 2 + 1, return InvalidInput = 5 from each of the
 * fifteen, with the sentinel intact.
 *
 * Control: each function at its maximum (16,320 bytes, 255 × H for HKDF)
 * returns 0.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SENTINEL 0x5A
#define OUT_LEN 64
#define KDF_MAX 16320
#define INPUT_LEN 64
#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)

static int failures;

/* Six inputs of INPUT_LEN bytes, then the output. */
static uint8_t region[6 * INPUT_LEN + OUT_LEN];
#define IN(i) (region + (i) * INPUT_LEN)
#define OUT (region + 6 * INPUT_LEN)

static uint8_t big[KDF_MAX];

typedef int (*Hkdf)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, const uint8_t *,
                    uintptr_t, uint8_t *, uintptr_t);
typedef int (*Pbkdf2)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, uint32_t,
                      uint8_t *, uintptr_t);
typedef int (*Kbkdf)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, const uint8_t *,
                     uintptr_t, uint8_t *, uintptr_t);
typedef int (*Feedback)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t,
                        const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, uint8_t *,
                        uintptr_t);

enum family { HKDF, PBKDF2, KBKDF, FEEDBACK };

typedef struct {
    const char *name;
    enum family family;
    size_t h;
    Hkdf hkdf;
    Pbkdf2 pbkdf2;
    Kbkdf kbkdf;
    Feedback feedback;
} Function;

static const Function FUNCTIONS[] = {
    {"oxi_hkdf_sha256", HKDF, 32, oxi_hkdf_sha256, NULL, NULL, NULL},
    {"oxi_hkdf_sha384", HKDF, 48, oxi_hkdf_sha384, NULL, NULL, NULL},
    {"oxi_hkdf_sha512", HKDF, 64, oxi_hkdf_sha512, NULL, NULL, NULL},
    {"oxi_pbkdf2_hmac_sha256", PBKDF2, 32, NULL, oxi_pbkdf2_hmac_sha256, NULL, NULL},
    {"oxi_pbkdf2_hmac_sha384", PBKDF2, 48, NULL, oxi_pbkdf2_hmac_sha384, NULL, NULL},
    {"oxi_pbkdf2_hmac_sha512", PBKDF2, 64, NULL, oxi_pbkdf2_hmac_sha512, NULL, NULL},
    {"oxi_kbkdf_counter_hmac_sha256", KBKDF, 32, NULL, NULL, oxi_kbkdf_counter_hmac_sha256, NULL},
    {"oxi_kbkdf_counter_hmac_sha384", KBKDF, 48, NULL, NULL, oxi_kbkdf_counter_hmac_sha384, NULL},
    {"oxi_kbkdf_counter_hmac_sha512", KBKDF, 64, NULL, NULL, oxi_kbkdf_counter_hmac_sha512, NULL},
    {"oxi_kbkdf_feedback_hmac_sha256", FEEDBACK, 32, NULL, NULL, NULL,
     oxi_kbkdf_feedback_hmac_sha256},
    {"oxi_kbkdf_feedback_hmac_sha384", FEEDBACK, 48, NULL, NULL, NULL,
     oxi_kbkdf_feedback_hmac_sha384},
    {"oxi_kbkdf_feedback_hmac_sha512", FEEDBACK, 64, NULL, NULL, NULL,
     oxi_kbkdf_feedback_hmac_sha512},
    {"oxi_kbkdf_double_pipeline_hmac_sha256", KBKDF, 32, NULL, NULL,
     oxi_kbkdf_double_pipeline_hmac_sha256, NULL},
    {"oxi_kbkdf_double_pipeline_hmac_sha384", KBKDF, 48, NULL, NULL,
     oxi_kbkdf_double_pipeline_hmac_sha384, NULL},
    {"oxi_kbkdf_double_pipeline_hmac_sha512", KBKDF, 64, NULL, NULL,
     oxi_kbkdf_double_pipeline_hmac_sha512, NULL},
};
#define N_FUNCTIONS (sizeof FUNCTIONS / sizeof FUNCTIONS[0])

/* The inputs in parameter order, inside each function's domain. */
typedef struct {
    size_t inputs;
    const uint8_t *p[4];
    uintptr_t n[4];
} Inputs;

static Inputs valid(const Function *f) {
    Inputs in;
    memset(&in, 0, sizeof in);
    switch (f->family) {
    case HKDF: /* salt, ikm, info */
        in.inputs = 3;
        in.n[0] = 16, in.n[1] = 32, in.n[2] = 16;
        break;
    case PBKDF2: /* password, salt */
        in.inputs = 2;
        in.n[0] = 10, in.n[1] = 16;
        break;
    case KBKDF: /* key, label, context */
        in.inputs = 3;
        in.n[0] = 14, in.n[1] = 5, in.n[2] = 16;
        break;
    case FEEDBACK: /* key, iv, label, context */
        in.inputs = 4;
        in.n[0] = 14, in.n[1] = f->h, in.n[2] = 5, in.n[3] = 16;
        break;
    }
    for (size_t i = 0; i < in.inputs; i++) in.p[i] = IN(i);
    return in;
}

static int call(const Function *f, const Inputs *in, uint8_t *out, uintptr_t out_len) {
    const uint8_t *const *p = in->p;
    const uintptr_t *n = in->n;
    switch (f->family) {
    case HKDF:
        return f->hkdf(p[0], n[0], p[1], n[1], p[2], n[2], out, out_len);
    case PBKDF2:
        return f->pbkdf2(p[0], n[0], p[1], n[1], 1000, out, out_len);
    case FEEDBACK:
        return f->feedback(p[0], n[0], p[1], n[1], p[2], n[2], p[3], n[3], out, out_len);
    default:
        return f->kbkdf(p[0], n[0], p[1], n[1], p[2], n[2], out, out_len);
    }
}

static size_t max_out(const Function *f) { return f->family == HKDF ? 255 * f->h : KDF_MAX; }

static int sentinel_intact(void) {
    for (size_t i = 0; i < OUT_LEN; i++)
        if (OUT[i] != SENTINEL) return 0;
    return 1;
}

static void refuse(const Function *f, const char *check, const Inputs *in, uintptr_t out_len,
                   int want) {
    memset(OUT, SENTINEL, OUT_LEN);
    int rc = call(f, in, OUT, out_len);
    if (rc != want || !sentinel_intact()) {
        fprintf(stderr, "%s, %s: rc=%d (expected %d), sentinel %s\n", f->name, check, rc, want,
                sentinel_intact() ? "intact" : "written");
        failures++;
    }
}

int main(void) {
    for (size_t i = 0; i < 6 * INPUT_LEN; i++) region[i] = (uint8_t)('a' + i % 26);
    if (N_FUNCTIONS != 15) {
        fprintf(stderr, "the table holds %zu functions, expected 15\n", N_FUNCTIONS);
        return 1;
    }
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init(Unrestricted) failed\n");
        return 1;
    }
    char check[96];
    for (size_t i = 0; i < N_FUNCTIONS; i++) {
        const Function *f = &FUNCTIONS[i];
        Inputs in = valid(f);
#if SIZE_MAX > 0xFFFFFFFFu
        if (f->family != HKDF) refuse(f, "out_len 2^40", &in, (uintptr_t)1 << 40, OXI_RESULT_OUTPUT_TOO_LONG);
#endif
        snprintf(check, sizeof check, "out_len %zu", max_out(f) + 1);
        refuse(f, check, &in, max_out(f) + 1, OXI_RESULT_OUTPUT_TOO_LONG);
        refuse(f, "out_len SIZE_MAX", &in, SIZE_MAX, OXI_RESULT_INVALID_INPUT);
        for (size_t s = 0; s < in.inputs; s++) {
            Inputs too_long = in;
            too_long.n[s] = TOO_LONG;
            snprintf(check, sizeof check, "input %zu of length SIZE_MAX / 2 + 1", s);
            refuse(f, check, &too_long, OUT_LEN, OXI_RESULT_INVALID_INPUT);
        }
        int rc = call(f, &in, big, max_out(f));
        if (rc != OXI_RESULT_OK) {
            fprintf(stderr, "%s, control at %zu bytes: rc=%d\n", f->name, max_out(f), rc);
            failures++;
        }
    }
    if (failures != 0) {
        fprintf(stderr, "test_kdf_bounds: %d failures\n", failures);
        return 1;
    }
    printf("test_kdf_bounds: OK (%zu functions)\n", N_FUNCTIONS);
    return 0;
}
