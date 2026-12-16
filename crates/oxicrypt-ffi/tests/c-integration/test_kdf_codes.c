/* Return codes of the fifteen HKDF, PBKDF2 and SP 800-108 functions, in the
 * order oxicrypt.h documents, at each threshold and one beyond it, and their
 * outputs.
 *
 * Every call writes into one buffer: the output, with 16 fill bytes on each
 * side. After each refusal the whole buffer still holds the fill. The inputs
 * sit in a separate arena, 256 bytes apart; a call whose output overlaps an
 * input must leave the arena as it was.
 *
 * In a child process before oxi_init, for each function: an out NULL with a
 * non-zero length returns NullPointer = 10 and an input length above
 * SIZE_MAX / 2 returns InvalidInput = 5, before the module state; an output
 * overlapping the first input returns 5, so the overlap comes before the
 * state; a valid call, a short input and an output one over the maximum each
 * return NotOperational = 1.
 *
 * In one child process for each restricting profile (1, CNSA 2.0; 2,
 * CNSA 1.0; 3, Migration), the same calls return the same codes with
 * AlgorithmRestricted = 6 in place of 1 for each function the profile does
 * not admit, so a short PBKDF2 salt returns 6; for each function it admits
 * (HKDF and SP 800-108 over SHA-384 under all three, and over SHA-512 under
 * profiles 1 and 3), the valid call returns 0, the short input 5 and the
 * long output OutputTooLong = 12.
 *
 * Under profile 0, for each function:
 *   - each pointer passed NULL with a non-zero length returns 10, and each
 *     length above SIZE_MAX / 2 returns 5; for each pair of adjacent
 *     pointers, the first NULL with the second too long returns 10, and the
 *     first too long with the second NULL returns 5;
 *   - the output, and then the first input, at UINTPTR_MAX - 3 with 32
 *     bytes, a range past the top of the address space, returns 5;
 *   - each pointer passed NULL with length 0 is an empty input: 0 where the
 *     input may be empty (the HKDF salt and info, the SP 800-108 label and
 *     context), 5 otherwise;
 *   - an output that overlaps an input by its first byte, by its last byte,
 *     or covers it, returns 5;
 *   - PBKDF2: password 9 bytes 5, 10 bytes 0; salt 15 bytes 5, 16 bytes 0;
 *     iterations 999 5, 1,000 0; output 13 bytes 5, 14 bytes 0, 16,320
 *     bytes 0, 16,321 bytes 12;
 *   - SP 800-108: key 13 bytes 5, 14 bytes 0; output 0 bytes 5, 1 byte 0,
 *     16,320 bytes 0, 16,321 bytes 12; feedback IV of H - 1, H + 1 and 0
 *     bytes 5, of H bytes 0; labels 00 61 62, 61 00 62 and 61 62 00 return
 *     5, and label 61 with context 61 00 62, an empty label and an empty
 *     context return 0; label 61 with context 62 00 63 returns 0 and label
 *     61 00 62 with context 63 returns 5, the two inputs that give the same
 *     fixed data without the label rule;
 *   - feedback over SHA-256: IV B of 32 bytes ending 0x62 with label 63
 *     returns 0 and IV B[..31] with label 62 63 returns 5, after the test
 *     shows the two give the same first PRF input without the IV rule;
 *   - HKDF: input keying material 0 bytes 5, 1 byte 0; output 0 bytes 5,
 *     1 byte 0, 255 × H bytes 0, 255 × H + 1 bytes 12; a NULL salt of
 *     length 0, a non-NULL salt of length 0 and H zero bytes give one
 *     output, and a salt of H bytes ending 01 another.
 *
 * The HKDF-Extract and HKDF-Expand functions over SHA-256 and SHA-384 (the
 * deprecated SHA-512 pair is test_hkdf_legacy_codes's): a NULL salt of
 * length 0, a non-NULL salt of length 0 and H zero bytes give one PRK, and a
 * salt of H bytes ending 01 another; expand returns InvalidInput = 5 for
 * okm_len 0 with a NULL okm_out.
 *
 * Expected values: PBKDF2 at its minimums and at 16,320 bytes, HKDF at
 * 255 × H bytes and each SP 800-108 mode at 1 and 16,320 bytes equal
 * kdf_boundary_vectors.h, which scripts/gen-kdf-vectors.py computes with
 * Python's hashlib and hmac; HKDF from 1 byte of input keying material and
 * of 1 byte of output equal HKDF_ANSWERS, computed the same way; HKDF equals
 * the ACVP-Server KDA-HKDF-Sp800-56Cr2 cases tgId 35 tcId 171 (SHA2-256),
 * tgId 41 tcId 201 (SHA2-384) and tgId 69 tcId 341 (SHA2-512).
 *
 * Not produced here: NotOperational = 1 from a module that leaves the
 * operational state before the output is copied, which the library's unit
 * test kdf_copy_refused_zeroes_output covers by a refusal injected into the
 * copy. Outputs longer than the address space allows are test_kdf_bounds's.
 */

#include "oxicrypt.h"
#include "kdf_boundary_vectors.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define FILL 0xA5
#define GUARD 16
#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)
#define KDF_MAX 16320
#define OUT_MAX (KDF_MAX + 1)
#define SPACING 256
#define LEN 32

static int failures;

static uint8_t buffer[GUARD + OUT_MAX + GUARD];
#define OUT (buffer + GUARD)

/* The inputs, SPACING bytes apart, and a copy to compare the arena with. */
static uint8_t arena[8 * SPACING], arena_copy[sizeof arena];
#define SECRET_IN (arena + 1 * SPACING)
#define SALT_IN (arena + 2 * SPACING)
#define INFO_IN (arena + 3 * SPACING)
#define IV_IN (arena + 4 * SPACING)
#define LABEL_IN (arena + 5 * SPACING)
#define CONTEXT_IN (arena + 6 * SPACING)

typedef int (*Hkdf)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, const uint8_t *,
                    uintptr_t, uint8_t *, uintptr_t);
typedef int (*Pbkdf2)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, uint32_t,
                      uint8_t *, uintptr_t);
typedef int (*Kbkdf)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, const uint8_t *,
                     uintptr_t, uint8_t *, uintptr_t);
typedef int (*Feedback)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t,
                        const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, uint8_t *,
                        uintptr_t);

/* The profiles that admit a function, one bit per profile number. */
#define ADMITTED_NONE 0
#define ADMITTED_SHA384 ((1 << 1) | (1 << 2) | (1 << 3))
#define ADMITTED_SHA512 ((1 << 1) | (1 << 3))

typedef struct {
    const char *name;
    enum kdf_boundary_function family;
    size_t h;
    int admitted;
    Hkdf hkdf;
    Pbkdf2 pbkdf2;
    Kbkdf kbkdf;
    Feedback feedback;
} Function;

static const Function FUNCTIONS[] = {
    {"oxi_hkdf_sha256", KDF_BV_HKDF, 32, ADMITTED_NONE, oxi_hkdf_sha256, NULL, NULL, NULL},
    {"oxi_hkdf_sha384", KDF_BV_HKDF, 48, ADMITTED_SHA384, oxi_hkdf_sha384, NULL, NULL, NULL},
    {"oxi_hkdf_sha512", KDF_BV_HKDF, 64, ADMITTED_SHA512, oxi_hkdf_sha512, NULL, NULL, NULL},
    {"oxi_pbkdf2_hmac_sha256", KDF_BV_PBKDF2, 32, ADMITTED_NONE, NULL, oxi_pbkdf2_hmac_sha256,
     NULL, NULL},
    {"oxi_pbkdf2_hmac_sha384", KDF_BV_PBKDF2, 48, ADMITTED_NONE, NULL, oxi_pbkdf2_hmac_sha384,
     NULL, NULL},
    {"oxi_pbkdf2_hmac_sha512", KDF_BV_PBKDF2, 64, ADMITTED_NONE, NULL, oxi_pbkdf2_hmac_sha512,
     NULL, NULL},
    {"oxi_kbkdf_counter_hmac_sha256", KDF_BV_KBKDF_COUNTER, 32, ADMITTED_NONE, NULL, NULL,
     oxi_kbkdf_counter_hmac_sha256, NULL},
    {"oxi_kbkdf_counter_hmac_sha384", KDF_BV_KBKDF_COUNTER, 48, ADMITTED_SHA384, NULL, NULL,
     oxi_kbkdf_counter_hmac_sha384, NULL},
    {"oxi_kbkdf_counter_hmac_sha512", KDF_BV_KBKDF_COUNTER, 64, ADMITTED_SHA512, NULL, NULL,
     oxi_kbkdf_counter_hmac_sha512, NULL},
    {"oxi_kbkdf_feedback_hmac_sha256", KDF_BV_KBKDF_FEEDBACK, 32, ADMITTED_NONE, NULL, NULL,
     NULL, oxi_kbkdf_feedback_hmac_sha256},
    {"oxi_kbkdf_feedback_hmac_sha384", KDF_BV_KBKDF_FEEDBACK, 48, ADMITTED_SHA384, NULL, NULL,
     NULL, oxi_kbkdf_feedback_hmac_sha384},
    {"oxi_kbkdf_feedback_hmac_sha512", KDF_BV_KBKDF_FEEDBACK, 64, ADMITTED_SHA512, NULL, NULL,
     NULL, oxi_kbkdf_feedback_hmac_sha512},
    {"oxi_kbkdf_double_pipeline_hmac_sha256", KDF_BV_KBKDF_DOUBLE_PIPELINE, 32, ADMITTED_NONE,
     NULL, NULL, oxi_kbkdf_double_pipeline_hmac_sha256, NULL},
    {"oxi_kbkdf_double_pipeline_hmac_sha384", KDF_BV_KBKDF_DOUBLE_PIPELINE, 48,
     ADMITTED_SHA384, NULL, NULL, oxi_kbkdf_double_pipeline_hmac_sha384, NULL},
    {"oxi_kbkdf_double_pipeline_hmac_sha512", KDF_BV_KBKDF_DOUBLE_PIPELINE, 64,
     ADMITTED_SHA512, NULL, NULL, oxi_kbkdf_double_pipeline_hmac_sha512, NULL},
};
#define N_FUNCTIONS (sizeof FUNCTIONS / sizeof FUNCTIONS[0])

/* One call's arguments: the inputs in parameter order, the iteration count
 * and the output. HKDF takes salt, ikm, info; PBKDF2 password, salt;
 * counter and double pipeline key, label, context; feedback key, iv, label,
 * context. */
typedef struct {
    size_t inputs;
    const char *names[4];
    const uint8_t *p[4];
    uintptr_t n[4];
    uint32_t iterations;
    uint8_t *out;
    uintptr_t out_len;
} Args;

static int call(const Function *f, const Args *a) {
    switch (f->family) {
    case KDF_BV_HKDF:
        return f->hkdf(a->p[0], a->n[0], a->p[1], a->n[1], a->p[2], a->n[2], a->out,
                       a->out_len);
    case KDF_BV_PBKDF2:
        return f->pbkdf2(a->p[0], a->n[0], a->p[1], a->n[1], a->iterations, a->out,
                         a->out_len);
    case KDF_BV_KBKDF_FEEDBACK:
        return f->feedback(a->p[0], a->n[0], a->p[1], a->n[1], a->p[2], a->n[2], a->p[3],
                           a->n[3], a->out, a->out_len);
    default:
        return f->kbkdf(a->p[0], a->n[0], a->p[1], a->n[1], a->p[2], a->n[2], a->out,
                        a->out_len);
    }
}

static void slot(Args *a, size_t i, const char *name, const uint8_t *p, size_t n) {
    a->names[i] = name;
    a->p[i] = p;
    a->n[i] = n;
    if (i + 1 > a->inputs) a->inputs = i + 1;
}

/* A call inside the function's domain, with an output of LEN bytes. */
static Args valid(const Function *f) {
    Args a;
    memset(&a, 0, sizeof a);
    a.out = OUT;
    a.out_len = LEN;
    switch (f->family) {
    case KDF_BV_HKDF:
        slot(&a, 0, "salt", SALT_IN, 16);
        slot(&a, 1, "ikm", SECRET_IN, 32);
        slot(&a, 2, "info", INFO_IN, 16);
        break;
    case KDF_BV_PBKDF2:
        slot(&a, 0, "password", SECRET_IN, 10);
        slot(&a, 1, "salt", SALT_IN, 16);
        a.iterations = 1000;
        break;
    case KDF_BV_KBKDF_FEEDBACK:
        slot(&a, 0, "key", SECRET_IN, 14);
        slot(&a, 1, "iv", IV_IN, f->h);
        slot(&a, 2, "label", LABEL_IN, 5);
        slot(&a, 3, "context", CONTEXT_IN, 16);
        break;
    default:
        slot(&a, 0, "key", SECRET_IN, 14);
        slot(&a, 1, "label", LABEL_IN, 5);
        slot(&a, 2, "context", CONTEXT_IN, 16);
        break;
    }
    return a;
}

/* The slot of the input whose shortness is refused first. */
static size_t short_slot(const Function *f) { return f->family == KDF_BV_HKDF ? 1 : 0; }

/* The longest output. */
static size_t max_out(const Function *f) {
    return f->family == KDF_BV_HKDF ? 255 * f->h : KDF_MAX;
}

static void expect(const char *name, const char *check, int rc, int want) {
    if (rc != want) {
        fprintf(stderr, "%s, %s: rc=%d, expected %d\n", name, check, rc, want);
        failures++;
    }
}

static void expect_true(const char *name, const char *check, int ok) {
    if (!ok) {
        fprintf(stderr, "%s, %s: failed\n", name, check);
        failures++;
    }
}

static int all(const uint8_t *b, size_t len, uint8_t v) {
    for (size_t i = 0; i < len; i++)
        if (b[i] != v) return 0;
    return 1;
}

static void fill(void) {
    memset(buffer, FILL, sizeof buffer);
    memcpy(arena_copy, arena, sizeof arena);
}

/* Nothing written: the buffer holds the fill and the arena is unchanged. */
static int untouched(void) {
    return all(buffer, sizeof buffer, FILL) && memcmp(arena, arena_copy, sizeof arena) == 0;
}

/* A success: the output was written within its length and nothing else. */
static int written(size_t len) {
    return all(buffer, GUARD, FILL) && all(OUT + len, sizeof buffer - GUARD - len, FILL) &&
           (len == 0 || !all(OUT, len, FILL)) && memcmp(arena, arena_copy, sizeof arena) == 0;
}

static void refuse(const Function *f, const char *check, const Args *a, int want) {
    fill();
    expect(f->name, check, call(f, a), want);
    expect_true(f->name, check, untouched());
}

static void accept(const Function *f, const char *check, const Args *a) {
    fill();
    expect(f->name, check, call(f, a), OXI_RESULT_OK);
    expect_true(f->name, check, written(a->out_len));
}

/* The expected output of `len` bytes, compared with what the call wrote;
 * every byte of the buffer past the output keeps its fill. */
static void compare(const Function *f, const char *what, const Args *a, const uint8_t *want,
                    size_t len) {
    fill();
    expect(f->name, what, call(f, a), OXI_RESULT_OK);
    expect_true(f->name, what, memcmp(OUT, want, len) == 0 && written(len));
}

/* refuse() when `want` is not 0, accept() when it is. */
static void outcome(const Function *f, const char *check, const Args *a, int want) {
    if (want == OXI_RESULT_OK)
        accept(f, check, a);
    else
        refuse(f, check, a, want);
}

static char check_buf[192];
#define AT(...) (snprintf(check_buf, sizeof check_buf, __VA_ARGS__), check_buf)

/* The rows of a process before oxi_init or under a restricting profile.
 * `code` is what a refused valid call returns, or 0 where the profile admits
 * the function. */
static void restricted_rows(const Function *f, const char *state, int code) {
    Args a = valid(f);
    a.out = NULL;
    refuse(f, AT("%s: NULL out", state), &a, OXI_RESULT_NULL_POINTER);
    a = valid(f);
    a.n[0] = TOO_LONG;
    refuse(f, AT("%s: %s_len above SIZE_MAX / 2", state, a.names[0]), &a,
           OXI_RESULT_INVALID_INPUT);
    a = valid(f);
    a.out = (uint8_t *)a.p[0];
    refuse(f, AT("%s: out overlapping %s", state, a.names[0]), &a, OXI_RESULT_INVALID_INPUT);
    a = valid(f);
    outcome(f, AT("%s: a valid call", state), &a, code);
    a = valid(f);
    size_t s = short_slot(f);
    a.n[s] = f->family == KDF_BV_HKDF ? 0 : a.n[s] - 1;
    refuse(f, AT("%s: %s one byte short", state, a.names[s]), &a,
           code == OXI_RESULT_OK ? OXI_RESULT_INVALID_INPUT : code);
    if (f->family == KDF_BV_PBKDF2) {
        a = valid(f);
        a.n[1] = 15;
        refuse(f, AT("%s: salt of 15 bytes", state), &a,
               code == OXI_RESULT_OK ? OXI_RESULT_INVALID_INPUT : code);
    }
    a = valid(f);
    a.out_len = max_out(f) + 1;
    refuse(f, AT("%s: output one over the maximum", state), &a,
           code == OXI_RESULT_OK ? OXI_RESULT_OUTPUT_TOO_LONG : code);
}

/* The range check: a non-NULL pointer with a short length whose range
 * runs past the top of the address space is refused with InvalidInput, for
 * the output and for the first input. The pointers are never dereferenced. */
static void wrap_rows(const Function *f) {
    uint8_t *top = (uint8_t *)(UINTPTR_MAX - 3);
    Args a = valid(f);
    a.out = top;
    a.out_len = LEN;
    refuse(f, "out at UINTPTR_MAX - 3, 32 bytes", &a, OXI_RESULT_INVALID_INPUT);
    a = valid(f);
    a.p[0] = top;
    a.n[0] = LEN;
    refuse(f, AT("%s at UINTPTR_MAX - 3, 32 bytes", a.names[0]), &a, OXI_RESULT_INVALID_INPUT);
}

/* The pointer checks, for each pointer in parameter order: NULL with a
 * non-zero length, a length above SIZE_MAX / 2, and NULL with length 0. */
static void pointer_rows(const Function *f) {
    Args base = valid(f);
    size_t slots = base.inputs + 1;
    for (size_t i = 0; i < slots; i++) {
        int is_out = i == base.inputs;
        const char *name = is_out ? "out" : base.names[i];
        Args a = base;
        if (is_out)
            a.out = NULL;
        else
            a.p[i] = NULL;
        refuse(f, AT("NULL %s", name), &a, OXI_RESULT_NULL_POINTER);
        a = base;
        if (is_out)
            a.out_len = TOO_LONG;
        else
            a.n[i] = TOO_LONG;
        refuse(f, AT("%s length above SIZE_MAX / 2", name), &a, OXI_RESULT_INVALID_INPUT);
        if (i + 1 < slots) {
            int next_out = i + 1 == base.inputs;
            const char *next = next_out ? "out" : base.names[i + 1];
            a = base;
            a.p[i] = NULL;
            if (next_out)
                a.out_len = TOO_LONG;
            else
                a.n[i + 1] = TOO_LONG;
            refuse(f, AT("NULL %s with %s too long", name, next), &a, OXI_RESULT_NULL_POINTER);
            a = base;
            a.n[i] = TOO_LONG;
            if (next_out)
                a.out = NULL;
            else
                a.p[i + 1] = NULL;
            refuse(f, AT("%s too long with NULL %s", name, next), &a, OXI_RESULT_INVALID_INPUT);
        }
        /* NULL with length 0: an empty input. */
        a = base;
        int may_be_empty;
        if (is_out) {
            a.out = NULL;
            a.out_len = 0;
            may_be_empty = 0;
        } else {
            a.p[i] = NULL;
            a.n[i] = 0;
            const char *n = base.names[i];
            may_be_empty = (f->family == KDF_BV_HKDF && (!strcmp(n, "salt") || !strcmp(n, "info"))) ||
                           (f->family >= KDF_BV_KBKDF_COUNTER &&
                            (!strcmp(n, "label") || !strcmp(n, "context")));
        }
        outcome(f, AT("NULL %s, length 0", name), &a,
                may_be_empty ? OXI_RESULT_OK : OXI_RESULT_INVALID_INPUT);
    }
}

/* The overlap check: an output that overlaps each input by one byte at either end or
 * covers it. */
static void overlap_rows(const Function *f) {
    Args base = valid(f);
    for (size_t i = 0; i < base.inputs; i++) {
        Args a = base;
        a.out = (uint8_t *)a.p[i] + a.n[i] - 1;
        refuse(f, AT("out sharing the last byte of %s", base.names[i]), &a,
               OXI_RESULT_INVALID_INPUT);
        a = base;
        a.out = (uint8_t *)a.p[i] - a.out_len + 1;
        refuse(f, AT("out sharing the first byte of %s", base.names[i]), &a,
               OXI_RESULT_INVALID_INPUT);
        a = base;
        a.out = (uint8_t *)a.p[i];
        if (a.out_len < a.n[i]) a.out_len = a.n[i];
        refuse(f, AT("out covering %s", base.names[i]), &a, OXI_RESULT_INVALID_INPUT);
    }
}

/* HKDF over the salt and info of valid(): `ikm_1` is the 32-byte output from
 * the first byte of the input keying material, and `out_1` the 1-byte output
 * from all 32 bytes of it. Both computed per RFC 5869 Section 2 with Python's
 * hashlib and hmac, which share no code with the module. */
static const struct {
    size_t h;
    uint8_t ikm_1[LEN];
    uint8_t out_1;
} HKDF_ANSWERS[] = {
    /* SHA-256, Python hashlib and hmac. */
    {32,
     {0x22, 0x70, 0x46, 0x00, 0xd1, 0xc0, 0xbd, 0x1c, 0x0e, 0x25, 0xff, 0x89, 0xbb, 0x7c, 0x46, 0x29,
      0x7f, 0xfd, 0x80, 0xbd, 0x69, 0x43, 0xa1, 0xb1, 0x97, 0x0f, 0x13, 0x3b, 0x86, 0xf6, 0x22, 0x18},
     0x46},
    /* SHA-384, Python hashlib and hmac. */
    {48,
     {0x41, 0x60, 0x33, 0xcb, 0x79, 0x80, 0x4a, 0x96, 0x92, 0x4a, 0xea, 0x4d, 0xec, 0xbf, 0x8d, 0x28,
      0xad, 0x17, 0x05, 0x54, 0x03, 0x2a, 0x8c, 0xe2, 0xcb, 0x40, 0xfc, 0xf1, 0xa9, 0xe1, 0x5d, 0xc9},
     0x8d},
    /* SHA-512, Python hashlib and hmac. */
    {64,
     {0x25, 0xb4, 0x6f, 0xc4, 0x7e, 0x8b, 0x3c, 0xb4, 0xae, 0xc4, 0xd0, 0x47, 0xaf, 0xf9, 0x97, 0x01,
      0x3b, 0x95, 0xbc, 0xa7, 0x02, 0x57, 0x68, 0xf4, 0xec, 0xad, 0xdc, 0x00, 0xe4, 0x1d, 0x74, 0x43},
     0xbe},
};

/* The index of the HKDF_ANSWERS entry for the function's hash; a hash with
 * no entry counts a failure. */
static size_t hkdf_answer(const Function *f) {
    for (size_t i = 0; i < sizeof HKDF_ANSWERS / sizeof HKDF_ANSWERS[0]; i++)
        if (HKDF_ANSWERS[i].h == f->h) return i;
    fprintf(stderr, "%s: no HKDF answer for this hash\n", f->name);
    failures++;
    return 0;
}

/* The longest HKDF output over the function's hash from
 * kdf_boundary_vectors.h, which scripts/gen-kdf-vectors.py computes with
 * Python's hashlib and hmac, or NULL. */
static const struct kdf_boundary_vector *longest_hkdf(const Function *f) {
    for (size_t i = 0; i < KDF_BOUNDARY_VECTOR_COUNT; i++) {
        const struct kdf_boundary_vector *v = &KDF_BOUNDARY_VECTORS[i];
        if (v->function == KDF_BV_HKDF && v->hash_len == f->h && v->out_len == 255 * f->h)
            return v;
    }
    fprintf(stderr, "%s: no boundary vector of the longest output\n", f->name);
    failures++;
    return NULL;
}

/* The input-length and output-length checks at each threshold and one
 * beyond it. */
static void threshold_rows(const Function *f) {
    Args a;
    size_t max = max_out(f);
    switch (f->family) {
    case KDF_BV_PBKDF2: {
        const struct {
            const char *what;
            size_t slot, n;
            int want;
        } lens[] = {{"password of 9 bytes", 0, 9, OXI_RESULT_INVALID_INPUT},
                    {"password of 10 bytes", 0, 10, OXI_RESULT_OK},
                    {"salt of 15 bytes", 1, 15, OXI_RESULT_INVALID_INPUT},
                    {"salt of 16 bytes", 1, 16, OXI_RESULT_OK}};
        for (size_t i = 0; i < sizeof lens / sizeof lens[0]; i++) {
            a = valid(f);
            a.n[lens[i].slot] = lens[i].n;
            outcome(f, lens[i].what, &a, lens[i].want);
        }
        a = valid(f);
        a.iterations = 999;
        refuse(f, "999 iterations", &a, OXI_RESULT_INVALID_INPUT);
        a.iterations = 1000;
        accept(f, "1,000 iterations", &a);
        a = valid(f);
        a.out_len = 13;
        refuse(f, "output of 13 bytes", &a, OXI_RESULT_INVALID_INPUT);
        a.out_len = 14;
        accept(f, "output of 14 bytes", &a);
        break;
    }
    case KDF_BV_HKDF:
        a = valid(f);
        a.n[1] = 0;
        refuse(f, "ikm of 0 bytes", &a, OXI_RESULT_INVALID_INPUT);
        a.n[1] = 1;
        compare(f, "ikm of 1 byte", &a, HKDF_ANSWERS[hkdf_answer(f)].ikm_1, LEN);
        a = valid(f);
        a.out_len = 0;
        refuse(f, "output of 0 bytes", &a, OXI_RESULT_INVALID_INPUT);
        a.out_len = 1;
        compare(f, "output of 1 byte", &a, &HKDF_ANSWERS[hkdf_answer(f)].out_1, 1);
        break;
    default:
        a = valid(f);
        a.n[0] = 13;
        refuse(f, "key of 13 bytes", &a, OXI_RESULT_INVALID_INPUT);
        a.n[0] = 14;
        accept(f, "key of 14 bytes", &a);
        a = valid(f);
        a.out_len = 0;
        refuse(f, "output of 0 bytes", &a, OXI_RESULT_INVALID_INPUT);
        a.out_len = 1;
        accept(f, "output of 1 byte", &a);
        if (f->family == KDF_BV_KBKDF_FEEDBACK) {
            const size_t ivs[] = {f->h - 1, f->h + 1, 0};
            for (size_t i = 0; i < 3; i++) {
                a = valid(f);
                a.n[1] = ivs[i];
                refuse(f, AT("IV of %zu bytes", ivs[i]), &a, OXI_RESULT_INVALID_INPUT);
            }
            a = valid(f);
            accept(f, AT("IV of %zu bytes", f->h), &a);
        }
        break;
    }
    a = valid(f);
    a.out_len = max;
    if (f->family == KDF_BV_HKDF) {
        const struct kdf_boundary_vector *v = longest_hkdf(f);
        if (v != NULL) {
            slot(&a, 0, "salt", v->salt, v->salt_len);
            slot(&a, 1, "ikm", v->secret, v->secret_len);
            slot(&a, 2, "info", v->info, v->info_len);
            compare(f, AT("output of %zu bytes", max), &a, v->out, max);
        }
    } else {
        accept(f, AT("output of %zu bytes", max), &a);
    }
    a.out_len = max + 1;
    refuse(f, AT("output of %zu bytes", max + 1), &a, OXI_RESULT_OUTPUT_TOO_LONG);
}

/* The label rule of SP 800-108 Rev. 1 §6.4: a label with a 0x00 byte is
 * refused, a context with one is not. */
static void label_rows(const Function *f) {
    size_t label_at = f->family == KDF_BV_KBKDF_FEEDBACK ? 2 : 1;
    static const uint8_t labels[3][3] = {{0x00, 0x61, 0x62}, {0x61, 0x00, 0x62}, {0x61, 0x62, 0x00}};
    static const uint8_t a_label[] = {0x61}, ctx_a0b[] = {0x61, 0x00, 0x62};
    static const uint8_t ctx_b0c[] = {0x62, 0x00, 0x63}, label_a0b[] = {0x61, 0x00, 0x62},
                         ctx_c[] = {0x63};
    for (size_t i = 0; i < 3; i++) {
        Args a = valid(f);
        a.p[label_at] = labels[i];
        a.n[label_at] = 3;
        refuse(f, AT("label %02x %02x %02x", labels[i][0], labels[i][1], labels[i][2]), &a,
               OXI_RESULT_INVALID_INPUT);
    }
    Args a = valid(f);
    a.p[label_at] = a_label;
    a.n[label_at] = 1;
    a.p[label_at + 1] = ctx_a0b;
    a.n[label_at + 1] = 3;
    accept(f, "label 61 with context 61 00 62", &a);
    a = valid(f);
    a.n[label_at] = 0;
    accept(f, "an empty label", &a);
    a = valid(f);
    a.n[label_at + 1] = 0;
    accept(f, "an empty context", &a);
    a = valid(f);
    a.p[label_at] = a_label;
    a.n[label_at] = 1;
    a.p[label_at + 1] = ctx_b0c;
    a.n[label_at + 1] = 3;
    accept(f, "control: label 61 with context 62 00 63", &a);
    a.p[label_at] = label_a0b;
    a.n[label_at] = 3;
    a.p[label_at + 1] = ctx_c;
    a.n[label_at + 1] = 1;
    refuse(f, "control: label 61 00 62 with context 63", &a, OXI_RESULT_INVALID_INPUT);
}

/* The first PRF input of the feedback mode without the IV rule:
 * IV || label || 0x00 || context || [L]_32. Returns its length. */
static size_t first_prf_input(uint8_t *out, const uint8_t *iv, size_t iv_len,
                              const uint8_t *label, size_t label_len, const uint8_t *context,
                              size_t context_len, uint32_t l_bits) {
    size_t n = 0;
    memcpy(out + n, iv, iv_len);
    n += iv_len;
    memcpy(out + n, label, label_len);
    n += label_len;
    out[n++] = 0x00;
    memcpy(out + n, context, context_len);
    n += context_len;
    for (int s = 24; s >= 0; s -= 8) out[n++] = (uint8_t)(l_bits >> s);
    return n;
}

/* The IV rule (an IV of exactly H bytes, which makes the first PRF input
 * one-to-one, SP 800-108 Rev. 1 §6.4): over SHA-256, IV B with label 63 and
 * IV B[..31] with label 62 63 give the same first PRF input, and only the
 * first is accepted. */
static void iv_rule_rows(const Function *f) {
    uint8_t b[32], one[64], two[64];
    for (size_t i = 0; i < 31; i++) b[i] = (uint8_t)(0x40 + i);
    b[31] = 0x62;
    static const uint8_t label_c[] = {0x63}, label_bc[] = {0x62, 0x63};
    uint32_t l_bits = LEN * 8;
    size_t n1 = first_prf_input(one, b, 32, label_c, 1, CONTEXT_IN, 16, l_bits);
    size_t n2 = first_prf_input(two, b, 31, label_bc, 2, CONTEXT_IN, 16, l_bits);
    expect_true(f->name, "IV B with label 63 and IV B[..31] with label 62 63 give one PRF input",
                n1 == n2 && memcmp(one, two, n1) == 0);
    Args a = valid(f);
    a.p[1] = b;
    a.n[1] = 32;
    a.p[2] = label_c;
    a.n[2] = 1;
    accept(f, "control: IV B with label 63", &a);
    a.n[1] = 31;
    a.p[2] = label_bc;
    a.n[2] = 2;
    refuse(f, "control: IV B[..31] with label 62 63", &a, OXI_RESULT_INVALID_INPUT);
}

/* One output into `out` of `len` bytes, or a failure counted. */
static void derive_into(const Function *f, const char *what, Args a, uint8_t *out, size_t len) {
    a.out = OUT;
    a.out_len = len;
    fill();
    expect(f->name, what, call(f, &a), OXI_RESULT_OK);
    memcpy(out, OUT, len);
}

/* The salt forms of RFC 5869 §2.2: a NULL salt of length 0, a non-NULL salt
 * of length 0 and H zero bytes give one output; H bytes ending 01 another. */
static void salt_form_rows(const Function *f) {
    uint8_t zeros[64], one[64], forms[4][LEN];
    memset(zeros, 0, sizeof zeros);
    memset(one, 0, sizeof one);
    one[f->h - 1] = 0x01;
    Args a = valid(f);
    a.p[0] = NULL;
    a.n[0] = 0;
    derive_into(f, "NULL salt, length 0", a, forms[0], LEN);
    a.p[0] = SALT_IN;
    derive_into(f, "non-NULL salt, length 0", a, forms[1], LEN);
    a.p[0] = zeros;
    a.n[0] = f->h;
    derive_into(f, "H zero bytes", a, forms[2], LEN);
    a.p[0] = one;
    derive_into(f, "control: H bytes ending 01", a, forms[3], LEN);
    expect_true(f->name, "the three salt forms give one output",
                memcmp(forms[0], forms[1], LEN) == 0 && memcmp(forms[0], forms[2], LEN) == 0);
    expect_true(f->name, "control: a salt ending 01 gives another output",
                memcmp(forms[0], forms[3], LEN) != 0);
}

typedef int (*Extract)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, uint8_t *);
typedef int (*Expand)(const uint8_t *, const uint8_t *, uintptr_t, uint8_t *, uintptr_t);

/* The same salt forms for the SHA-256 and SHA-384 HKDF-Extract functions,
 * and an empty expand. The deprecated SHA-512 pair derives nothing;
 * test_hkdf_legacy_codes covers it. */
static void extract_expand_rows(void) {
    const struct {
        const char *name;
        size_t h;
        Extract extract;
        Expand expand;
    } pairs[] = {
        {"oxi_hkdf_sha256_extract", 32, oxi_hkdf_sha256_extract, oxi_hkdf_sha256_expand},
        {"oxi_hkdf_sha384_extract", 48, oxi_hkdf_sha384_extract, oxi_hkdf_sha384_expand},
    };
    for (size_t i = 0; i < 2; i++) {
        size_t h = pairs[i].h;
        uint8_t zeros[64] = {0}, one[64] = {0}, prk[4][64];
        one[h - 1] = 0x01;
        const uint8_t *salts[4] = {NULL, SALT_IN, zeros, one};
        const size_t lens[4] = {0, 0, h, h};
        for (size_t s = 0; s < 4; s++) {
            memset(prk[s], FILL, sizeof prk[s]);
            expect(pairs[i].name, AT("salt form %zu", s),
                   pairs[i].extract(salts[s], lens[s], SECRET_IN, 32, prk[s]), OXI_RESULT_OK);
        }
        expect_true(pairs[i].name, "the three salt forms give one PRK",
                    memcmp(prk[0], prk[1], h) == 0 && memcmp(prk[0], prk[2], h) == 0);
        expect_true(pairs[i].name, "control: a salt ending 01 gives another PRK",
                    memcmp(prk[0], prk[3], h) != 0);
        expect(pairs[i].name, "expand of 0 bytes to a NULL okm_out",
               pairs[i].expand(prk[0], INFO_IN, 16, NULL, 0), OXI_RESULT_INVALID_INPUT);
    }
}

static size_t from_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    if (n > cap) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    return n;
}

/* ACVP-Server KDA-HKDF-Sp800-56Cr2: the salt, the input keying material
 * Z || T, the fixed info uPartyInfo || vPartyInfo || l and the derived
 * keying material of 1,024 bits. */
static const struct {
    size_t h;
    const char *salt, *ikm, *info, *dkm;
} KDA[] = {
    {32,
     "8BBFE9D4349C1F9B3004922EE79FF9AA185D84B840AF0FCBC3D75B61C3CC0EC872D6AD97C1E5D8D4D8891B749DB7227BA894EBFB1AA8E13957AABA0C71F8244B",
     "9FC03A9C7EB2DAF9713282352350E2EEA3BE41289B0A3644EF0E9E17CC7A501F496C64D2F34A2047D01FEC52360AAC32758E16901AA52F10E6E97241D7D76A7509538FEC3DD3091D9D144914F004A76105A783E21CF11B7D21D107B94C0051C4",
     "E8C8ED349434B02E623C7B8BD036F41D0A5D7A070DFAA3E5DF1DBEEFC4D0AC77646B85ABE53551980015697AF589D736275542D8A6F018362EE862C9166FA752B7FA7BB23843DE9A5BDFA5D35E7200000400",
     "06040D7FC5A617C417FF3CAA86CEF905127B4AEAAA5AEF812A890361AC14BBB0283D0C8653FAECF981EABABE7608AD5C9C6B7058A43C6F605C5A887F717EC46FF9B72785346CF7542689BD1113DEA7F9C798872D2BAD21F03EACEB4B7C1CACBB23597D4B6C195BC4B0BC70D3F433B45290838727F279601D8A9B504C82814B42"},
    {48,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "09C735BE296268803E6BACA869FF59FBB60E8D3ADAFDFE8998855F2E7AC9E77F12653E31EB8E1C1640F9CB",
     "5CFCC6F93666386D84A5844848198675E5B0078C476442EC750FDCF3B756EB9A432ACE6E6D99F74D400EF43754D615DBAF223834BAF347BD8BE2342594EDA3BEFC62A3DCB7489949D9B44645B4C78FF467644C1FD242E07A9E2A00000400",
     "2BF97BD6D69AEBEF792C1B3CFB9AEB9DBE0C129FEFDAB97D89E267868D38EA007DD43C3CE465A1B56FB5D834C80C6AC144AA3F32086C51DE3E54E905345D558E94FBF3DA531C7921B18386DC43970A1E82587E738C1380944F6D7E353E09B5E5793E512F5517011794E6267A585B4872CA0413D01D8E70ED8C1AB49EAF00AE05"},
    {64,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "7EF34183DB836EDDE517096352C05A33C353F6DA42D4EC47068D0206D6BCED9B1704FA202B812855F80683B17F98F9D6D692B3B278CDFFC5AA906AEE1013E5D354C600D6C933CA5819",
     "062541BE30F303EED504238FFDFA595CC04ED2C4C4818B950A01D26E23B47D74A3CA8A64E8C5BA1ADE50A24768DDF25C38A4A58E1A291AE9453F5BB3F17F07C3F2DDD1DCFD7AE1E7E828E458CA8323C2C6720B046B481A8B20BBD3D2F08ACA80B388B19E00000400",
     "05248F79514D281ABD1ADCFE7ED390565BFEB5FA1E26460C53D5FD561A1BCF49B1F4C75EB8ECA2F7681C50DF951683B70D1CC3569D1F2A600A0E94BCB336FD5915321EFD1DCF0C470640E6A4706B47934C1AAC162BA570807C663C1F7D0539A32205DEC7E154BF740ED15BEF903E501DB5A962C2FEF9884E84DEC90CB1A3B057"},
};

static void vector_rows(const Function *f) {
    size_t seen = 0;
    for (size_t i = 0; i < KDF_BOUNDARY_VECTOR_COUNT; i++) {
        const struct kdf_boundary_vector *v = &KDF_BOUNDARY_VECTORS[i];
        if (v->function != f->family || v->hash_len != f->h) continue;
        Args a = valid(f);
        switch (f->family) {
        case KDF_BV_HKDF:
            slot(&a, 0, "salt", v->salt, v->salt_len);
            slot(&a, 1, "ikm", v->secret, v->secret_len);
            slot(&a, 2, "info", v->info, v->info_len);
            break;
        case KDF_BV_PBKDF2:
            slot(&a, 0, "password", v->secret, v->secret_len);
            slot(&a, 1, "salt", v->salt, v->salt_len);
            a.iterations = v->iterations;
            break;
        case KDF_BV_KBKDF_FEEDBACK:
            slot(&a, 0, "key", v->secret, v->secret_len);
            slot(&a, 1, "iv", v->iv, v->iv_len);
            slot(&a, 2, "label", v->label, v->label_len);
            slot(&a, 3, "context", v->context, v->context_len);
            break;
        default:
            slot(&a, 0, "key", v->secret, v->secret_len);
            slot(&a, 1, "label", v->label, v->label_len);
            slot(&a, 2, "context", v->context, v->context_len);
            break;
        }
        a.out_len = v->out_len;
        compare(f, v->name, &a, v->out, v->out_len);
        seen++;
    }
    expect_true(f->name, "every boundary vector of the function was compared",
                seen == (f->family == KDF_BV_HKDF ? 1 : 2));
    if (f->family != KDF_BV_HKDF) return;
    for (size_t i = 0; i < sizeof KDA / sizeof KDA[0]; i++) {
        if (KDA[i].h != f->h) continue;
        static uint8_t salt[128], ikm[96], info[104], dkm[128];
        size_t salt_len = from_hex(KDA[i].salt, salt, sizeof salt);
        size_t ikm_len = from_hex(KDA[i].ikm, ikm, sizeof ikm);
        size_t info_len = from_hex(KDA[i].info, info, sizeof info);
        size_t dkm_len = from_hex(KDA[i].dkm, dkm, sizeof dkm);
        if (salt_len == 0 || ikm_len == 0 || info_len == 0 || dkm_len != 128) {
            fprintf(stderr, "%s: a KDA case does not parse\n", f->name);
            failures++;
            continue;
        }
        Args a = valid(f);
        slot(&a, 0, "salt", salt, salt_len);
        slot(&a, 1, "ikm", ikm, ikm_len);
        slot(&a, 2, "info", info, info_len);
        a.out_len = dkm_len;
        compare(f, "NIST KDA-HKDF case", &a, dkm, dkm_len);
        seen++;
    }
    expect_true(f->name, "the NIST KDA case was compared", seen == 2);
}

static int not_operational_child(int unused) {
    (void)unused;
    for (size_t i = 0; i < N_FUNCTIONS; i++)
        restricted_rows(&FUNCTIONS[i], "poweroff", OXI_RESULT_NOT_OPERATIONAL);
    return failures != 0;
}

static int profile_child(int profile) {
    if (oxi_init(profile) != 0 || oxi_active_profile() != profile) {
        fprintf(stderr, "profile %d: oxi_init did not activate it\n", profile);
        return 1;
    }
    char state[16];
    snprintf(state, sizeof state, "profile%d", profile);
    for (size_t i = 0; i < N_FUNCTIONS; i++) {
        int admitted = (FUNCTIONS[i].admitted >> profile) & 1;
        restricted_rows(&FUNCTIONS[i], state,
                        admitted ? OXI_RESULT_OK : OXI_RESULT_ALGORITHM_RESTRICTED);
    }
    return failures != 0;
}

/* Runs `body` in a child process with a 600-second alarm, so that a hang
 * fails the child rather than the run. */
static void in_child(const char *name, int (*body)(int), int arg) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "%s: fork failed\n", name);
        failures++;
        return;
    }
    if (pid == 0) {
        failures = 0;
        alarm(600);
        int rc = body(arg);
        fflush(NULL);
        _exit(rc);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: child failed (status %d)\n", name, status);
        failures++;
    }
}

int main(void) {
    for (size_t i = 0; i < sizeof arena; i++) arena[i] = (uint8_t)(0x11 + i % 200);
    for (size_t i = 0; i < SPACING; i++) LABEL_IN[i] = (uint8_t)('a' + i % 26);

    if (N_FUNCTIONS != 15) {
        fprintf(stderr, "the table holds %zu functions, expected 15\n", N_FUNCTIONS);
        return 1;
    }

    /* Before oxi_init in this process, so each child's state is its own. */
    in_child("before oxi_init", not_operational_child, 0);
    in_child("profile 1", profile_child, 1);
    in_child("profile 2", profile_child, 2);
    in_child("profile 3", profile_child, 3);

    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init(Unrestricted) failed\n");
        return 1;
    }
    for (size_t i = 0; i < N_FUNCTIONS; i++) {
        const Function *f = &FUNCTIONS[i];
        pointer_rows(f);
        wrap_rows(f);
        overlap_rows(f);
        threshold_rows(f);
        if (f->family >= KDF_BV_KBKDF_COUNTER) label_rows(f);
        if (f->family == KDF_BV_KBKDF_FEEDBACK && f->h == 32) iv_rule_rows(f);
        if (f->family == KDF_BV_HKDF) salt_form_rows(f);
        vector_rows(f);
        printf("row=%s\n", f->name);
    }
    extract_expand_rows();

    if (failures != 0) {
        fprintf(stderr, "test_kdf_codes: %d failures\n", failures);
        return 1;
    }
    printf("test_kdf_codes: OK (%zu functions)\n", N_FUNCTIONS);
    return 0;
}
