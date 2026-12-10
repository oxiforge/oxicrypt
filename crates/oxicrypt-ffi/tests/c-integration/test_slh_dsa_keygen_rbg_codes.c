/* Return codes of the twelve oxi_slh_dsa_<set>_keygen_rbg functions, in
 * the order oxicrypt.h documents, and their outputs (FIPS 205 §10.1).
 *
 * Before oxi_init: a NULL rbg returns NullPointer = 10, two outputs at one
 * address return InvalidInput = 5, and a handle that was never
 * instantiated returns NotOperational = 1: the pointer checks come before
 * the module state.
 *
 * In a child process initialised with profile 1 (CNSA 2.0), which admits no
 * SLH-DSA parameter set, every function returns AlgorithmRestricted = 6
 * through a CTR_DRBG-AES-256 handle, and the 256-bit sets return 6, not
 * RbgTooWeak = 31, through a CTR_DRBG-AES-128 handle: the profile comes
 * before the strength. In a child forked after this process instantiated a
 * handle, every function returns InvalidInput = 5 through that inherited
 * handle, and the 256-bit sets return 5, not 31, through an inherited
 * CTR_DRBG-AES-128 handle: the handle's process comes before the strength.
 *
 * Under profile 0, for each function:
 *   - each of rbg, pk_out and sk_out passed NULL returns 10, and a range
 *     that runs past the top of the address space returns InvalidInput = 5
 *     at its position;
 *   - the two outputs at one address, sk_out sharing pk_out's last byte,
 *     pk_out over sk_out's last byte, and either output over the handle
 *     each return 5;
 *   - a NULL sk_out with pk_out over the handle returns 10, a NULL rbg
 *     with pk_out past the top of the address space returns 10, and rbg
 *     past the top with a NULL pk_out returns 5: every pointer is checked
 *     before any overlap, in parameter order;
 *   - a CTR_DRBG handle one strength step below 8n bits returns
 *     RbgTooWeak = 31, also when it was never instantiated, and a handle
 *     of at least 8n bits that was never instantiated returns
 *     Uninstantiated = 8;
 *   - a handle of exactly 8n bits returns 0, writes exactly 2n bytes
 *     through pk_out and 4n through sk_out, the last 2n bytes of the
 *     private key equal the public key, and the private key signs a fixed
 *     message through the same set's sign function and the public key
 *     verifies it through the same set's verify function.
 *
 * Built with OXICRYPT_FAULT_INJECTION defined (the Makefile's test-fault),
 * a handle held by oxi_test_hold_busy returns Busy = 32, also when it is
 * too weak, since the hold is checked before the strength.
 *
 * Every refusal leaves every output and the 16 bytes past it holding
 * their 0xA5 fill, and the first 16 bytes of the handle's memory
 * unchanged (see REFUSE for what that shows). Each
 * function driven prints row=<name>; the Makefile compares the sorted rows
 * with the _keygen_rbg functions oxicrypt.h declares.
 *
 * Not produced here: the codes a draw returns from an automatic reseed
 * (EntropyUnavailable = 33, Busy = 32), NotOperational = 1 from a module
 * that leaves the operational state during the call, and the refusal of a
 * DRBG type by the profile, which no profile that admits SLH-DSA makes.
 * ConditionalTestFailed = 3 is the test_slh_dsa_pct_fault_* tests'.
 */

#include "oxicrypt.h"
#ifdef OXICRYPT_FAULT_INJECTION
#include "oxicrypt-test.h"
#endif
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define FILL 0xA5
#define GUARD 16
#define MAX_PK 64
#define MAX_SK 128
#define MAX_SIG 49856
#define BOTH_LEN (MAX_PK + MAX_SK)

static int failures;

static uint8_t pk[MAX_PK + GUARD], sk[MAX_SK + GUARD], sig[MAX_SIG];
/* Both outputs of an argument row lie in this one region, so an overlap row
 * can point one into the other. */
static uint8_t both[BOTH_LEN + GUARD];
#define P both
#define S (both + MAX_PK)

static const uint8_t msg[3] = {'a', 'b', 'c'};

static void fill(uint8_t *b, size_t len) { memset(b, FILL, len + GUARD); }

static int untouched(const uint8_t *b, size_t len) {
    for (size_t i = 0; i < len + GUARD; i++)
        if (b[i] != FILL) return 0;
    return 1;
}

/* Written to the end of its length and not past it: the last 8 bytes are
 * not all the fill, and the guard after them is. */
static int written(const uint8_t *b, size_t len) {
    int tail_is_fill = 1;
    for (size_t i = len - 8; i < len; i++)
        if (b[i] != FILL) tail_is_fill = 0;
    if (tail_is_fill) return 0;
    for (size_t i = len; i < len + GUARD; i++)
        if (b[i] != FILL) return 0;
    return 1;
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

typedef int (*KeygenRbg)(OxiDrbg *, uint8_t *, uint8_t *);

typedef struct {
    const char *name;
    size_t n, sig_len;
    KeygenRbg keygen;
    int (*sign)(const uint8_t *, const uint8_t *, uintptr_t, const uint8_t *, uintptr_t,
                uint8_t *);
    int (*verify)(const uint8_t *, const uint8_t *, uintptr_t, const uint8_t *, uintptr_t,
                  const uint8_t *);
} SlhSet;

#define SLH_SET(set, n, sig_len)                                                              \
    {"oxi_slh_dsa_" #set "_keygen_rbg", n, sig_len, oxi_slh_dsa_##set##_keygen_rbg,          \
     oxi_slh_dsa_##set##_sign, oxi_slh_dsa_##set##_verify}

static const SlhSet SETS[] = {
    SLH_SET(sha2_128s, 16, 7856),   SLH_SET(sha2_128f, 16, 17088),
    SLH_SET(sha2_192s, 24, 16224),  SLH_SET(sha2_192f, 24, 35664),
    SLH_SET(sha2_256s, 32, 29792),  SLH_SET(sha2_256f, 32, 49856),
    SLH_SET(shake_128s, 16, 7856),  SLH_SET(shake_128f, 16, 17088),
    SLH_SET(shake_192s, 24, 16224), SLH_SET(shake_192f, 24, 35664),
    SLH_SET(shake_256s, 32, 29792), SLH_SET(shake_256f, 32, 49856),
};
#define N_SETS (sizeof SETS / sizeof SETS[0])

/* One CTR_DRBG constructor per strength: 128, 192 and 256 bits. */
static int (*const CTR_NEW[3])(OxiDrbg **) = {
    oxi_ctr_drbg_aes128_new_rbg,
    oxi_ctr_drbg_aes192_new_rbg,
    oxi_ctr_drbg_aes256_new_rbg,
};

/* The CTR_DRBG of exactly 8n bits for a set, and the one a step below. */
static size_t step_of(const SlhSet *s) { return s->n / 8 - 2; }

static OxiDrbg *handle(int (*new_rbg)(OxiDrbg **), int instantiate, const char *name) {
    OxiDrbg *h = NULL;
    if (new_rbg(&h) != 0 || (instantiate && oxi_drbg_instantiate(h, NULL, 0) != 0)) {
        fprintf(stderr, "%s: handle setup failed\n", name);
        failures++;
        oxi_drbg_free(h);
        return NULL;
    }
    return h;
}

static uint8_t handle_snapshot[16];

/* One refusal: `both` is filled before the call and must hold its fill
 * after it, and the first 16 bytes of the handle's memory must not change.
 * The handle is an opaque Rust struct with no defined layout, so that
 * comparison catches an output written over the start of the handle; it
 * does not show that the DRBG inside was left unadvanced, since its state
 * need not lie in those bytes. */
#define REFUSE(h, fn, check, call, want)                                                      \
    do {                                                                                      \
        memset(both, FILL, sizeof both);                                                      \
        memcpy(handle_snapshot, (const void *)(h), sizeof handle_snapshot);                   \
        expect(fn, check, (call), (want));                                                    \
        expect_true(fn, check,                                                                \
                    untouched(both, BOTH_LEN) &&                                              \
                        memcmp(handle_snapshot, (const void *)(h), sizeof handle_snapshot) ==  \
                            0);                                                               \
    } while (0)

#define HP(h) ((uint8_t *)(void *)(h))
/* A pointer whose range runs past the top of the address space for any
 * length above 3. */
#define TOP ((uint8_t *)(uintptr_t)(UINTPTR_MAX - 3))

static void pointer_rows(const SlhSet *s, OxiDrbg *h) {
    const char *n = s->name;
    size_t pk_len = 2 * s->n;
    REFUSE(h, n, "NULL rbg", s->keygen(NULL, P, S), OXI_RESULT_NULL_POINTER);
    REFUSE(h, n, "NULL pk_out", s->keygen(h, NULL, S), OXI_RESULT_NULL_POINTER);
    REFUSE(h, n, "NULL sk_out", s->keygen(h, P, NULL), OXI_RESULT_NULL_POINTER);
    REFUSE(h, n, "rbg past the top", s->keygen((OxiDrbg *)(void *)TOP, P, S),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "pk_out past the top", s->keygen(h, TOP, S), OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "sk_out past the top", s->keygen(h, P, TOP), OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "pk_out == sk_out", s->keygen(h, P, P), OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "sk_out sharing pk_out's last byte", s->keygen(h, P, P + pk_len - 1),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "pk_out over the handle", s->keygen(h, HP(h), S), OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "sk_out over the handle", s->keygen(h, P, HP(h)), OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "NULL sk_out with pk_out over the handle", s->keygen(h, HP(h), NULL),
           OXI_RESULT_NULL_POINTER);
    REFUSE(h, n, "NULL rbg with pk_out past the top", s->keygen(NULL, TOP, S),
           OXI_RESULT_NULL_POINTER);
    REFUSE(h, n, "pk_out past the top with NULL sk_out", s->keygen(h, TOP, NULL),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "rbg past the top with NULL pk_out", s->keygen((OxiDrbg *)(void *)TOP, NULL, S),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(h, n, "pk_out over sk_out's last byte", s->keygen(h, P + 4 * s->n - 1, P),
           OXI_RESULT_INVALID_INPUT);
    /* Control: the same region, the outputs disjoint, succeeds. */
    expect(n, "control: disjoint outputs in the region", s->keygen(h, P, S), OXI_RESULT_OK);
}

/* The strength floor, the draw and a successful generation through the
 * CTR_DRBG of exactly 8n bits, then a signature with the pair. */
static void strength_and_output_rows(const SlhSet *s, OxiDrbg *const ctr[3],
                                     OxiDrbg *const never[3]) {
    const char *n = s->name;
    size_t pk_len = 2 * s->n, sk_len = 4 * s->n, at = step_of(s);
    if (at > 0) {
        REFUSE(ctr[at - 1], n, "a CTR_DRBG one strength step below 8n",
               s->keygen(ctr[at - 1], P, S), OXI_RESULT_RBG_TOO_WEAK);
        REFUSE(never[at - 1], n, "a weak handle never instantiated",
               s->keygen(never[at - 1], P, S), OXI_RESULT_RBG_TOO_WEAK);
    }
    REFUSE(never[at], n, "a handle of 8n bits never instantiated", s->keygen(never[at], P, S),
           OXI_RESULT_UNINSTANTIATED);

    fill(pk, pk_len);
    fill(sk, sk_len);
    expect(n, "a CTR_DRBG of exactly 8n bits", s->keygen(ctr[at], pk, sk), OXI_RESULT_OK);
    expect_true(n, "2n bytes written through pk_out and 4n through sk_out",
                written(pk, pk_len) && written(sk, sk_len));
    expect_true(n, "the private key ends with the public key",
                memcmp(sk + 2 * s->n, pk, pk_len) == 0);
    expect(n, "the set's sign function with the private key",
           s->sign(sk, msg, sizeof msg, NULL, 0, sig), OXI_RESULT_OK);
    expect(n, "the set's verify function with the public key",
           s->verify(pk, msg, sizeof msg, NULL, 0, sig), OXI_RESULT_OK);
}

#ifdef OXICRYPT_FAULT_INJECTION
static void busy_rows(const SlhSet *s, OxiDrbg *const ctr[3]) {
    size_t at = step_of(s);
    oxi_test_hold_busy(ctr[at], 1);
    REFUSE(ctr[at], s->name, "a handle in use", s->keygen(ctr[at], P, S), OXI_RESULT_BUSY);
    oxi_test_hold_busy(ctr[at], 0);
    if (at > 0) {
        oxi_test_hold_busy(ctr[at - 1], 1);
        REFUSE(ctr[at - 1], s->name, "a weak handle in use", s->keygen(ctr[at - 1], P, S),
               OXI_RESULT_BUSY);
        oxi_test_hold_busy(ctr[at - 1], 0);
    }
}
#endif

static int profile_1_child(OxiDrbg *unused) {
    (void)unused;
    if (oxi_init(1) != 0 || oxi_active_profile() != 1) {
        fprintf(stderr, "profile 1: oxi_init(1) did not activate CNSA 2.0\n");
        return 1;
    }
    OxiDrbg *h = handle(oxi_ctr_drbg_aes256_new_rbg, 1, "profile 1, CTR_DRBG-AES-256");
    if (h == NULL) return 1;
    OxiDrbg *weak = handle(oxi_ctr_drbg_aes128_new_rbg, 0, "profile 1, CTR_DRBG-AES-128");
    if (weak == NULL) return 1;
    for (size_t i = 0; i < N_SETS; i++) {
        REFUSE(h, SETS[i].name, "profile 1", SETS[i].keygen(h, P, S),
               OXI_RESULT_ALGORITHM_RESTRICTED);
        if (SETS[i].n == 32)
            REFUSE(weak, SETS[i].name, "profile 1, a 128-bit handle on a 256-bit set",
                   SETS[i].keygen(weak, P, S), OXI_RESULT_ALGORITHM_RESTRICTED);
    }
    oxi_drbg_free(weak);
    oxi_drbg_free(h);
    return failures != 0;
}

static int inherited_child(OxiDrbg *inherited) {
    for (size_t i = 0; i < N_SETS; i++)
        REFUSE(inherited, SETS[i].name, "a handle inherited across fork",
               SETS[i].keygen(inherited, P, S), OXI_RESULT_INVALID_INPUT);
    return failures != 0;
}

/* An inherited 128-bit handle on the 256-bit sets: the handle's process is
 * checked before its strength. */
static int inherited_weak_child(OxiDrbg *inherited) {
    for (size_t i = 0; i < N_SETS; i++)
        if (SETS[i].n == 32)
            REFUSE(inherited, SETS[i].name, "a 128-bit handle inherited across fork",
                   SETS[i].keygen(inherited, P, S), OXI_RESULT_INVALID_INPUT);
    return failures != 0;
}

/* The alarm fails a child that hangs instead of hanging the run. */
static void in_child(const char *name, int (*body)(OxiDrbg *), OxiDrbg *arg) {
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
        _exit(body(arg));
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: child failed (status %d)\n", name, status);
        failures++;
    }
}

int main(void) {
    /* Before oxi_init, and before any child, so each child's oxi_init is the
     * first in its process. */
    OxiDrbg *early = handle(oxi_hmac_drbg_sha256_new_rbg, 0, "before oxi_init");
    if (early == NULL) return 1;
    for (size_t i = 0; i < N_SETS; i++) {
        REFUSE(early, SETS[i].name, "NULL rbg before oxi_init", SETS[i].keygen(NULL, P, S),
               OXI_RESULT_NULL_POINTER);
        REFUSE(early, SETS[i].name, "pk_out == sk_out before oxi_init",
               SETS[i].keygen(early, P, P), OXI_RESULT_INVALID_INPUT);
        REFUSE(early, SETS[i].name, "before oxi_init", SETS[i].keygen(early, P, S),
               OXI_RESULT_NOT_OPERATIONAL);
    }
    oxi_drbg_free(early);
    in_child("profile 1", profile_1_child, NULL);

    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init(Unrestricted) failed\n");
        return 1;
    }
    OxiDrbg *ctr[3], *never[3];
    for (size_t i = 0; i < 3; i++) {
        ctr[i] = handle(CTR_NEW[i], 1, "CTR_DRBG");
        never[i] = handle(CTR_NEW[i], 0, "CTR_DRBG never instantiated");
        if (ctr[i] == NULL || never[i] == NULL) return 1;
    }
    in_child("inherited handle", inherited_child, ctr[2]);
    in_child("inherited 128-bit handle", inherited_weak_child, ctr[0]);

    for (size_t i = 0; i < N_SETS; i++) {
        pointer_rows(&SETS[i], ctr[2]);
        strength_and_output_rows(&SETS[i], ctr, never);
#ifdef OXICRYPT_FAULT_INJECTION
        busy_rows(&SETS[i], ctr);
#endif
        printf("row=%s\n", SETS[i].name);
    }
    for (size_t i = 0; i < 3; i++) {
        oxi_drbg_free(ctr[i]);
        oxi_drbg_free(never[i]);
    }

    if (failures != 0) {
        fprintf(stderr, "test_slh_dsa_keygen_rbg_codes: %d failures\n", failures);
        return 1;
    }
    printf("test_slh_dsa_keygen_rbg_codes: OK (%zu functions)\n", N_SETS);
    return 0;
}
