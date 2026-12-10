/* The body of the four test_slh_dsa_pct_fault_* tests: the pairwise
 * consistency test of SLH-DSA key generation (FIPS 140-3 IG 10.3.A), made
 * to fail through oxi_test_corrupt_next_pk_slh_dsa.
 *
 * The including file defines SLH_PCT_TEST, its name; SLH_PCT_RBG, 1 to
 * drive the twelve _keygen_rbg functions or 0 to drive the twelve
 * seed-taking _keygen functions; and SLH_PCT_WHICH, the corruption armed:
 * 1 inside PK.seed, 2 inside PK.root.
 *
 * Runs against a library built with the fault-injection feature. For each
 * function, in its own child process, because the error state lasts until
 * the process ends:
 *   - oxi_test_corrupt_next_pk_slh_dsa returns InvalidInput = 5 for 3 and
 *     for -1 and arms nothing, so the next call returns 0;
 *   - after arming and then disarming with 0, the next call returns 0;
 *   - with SLH_PCT_WHICH armed (in the _root cases, after arming 1 first),
 *     oxi_test_corrupt_next_pk_slh_dsa(3) returns 5 and leaves it armed:
 *     the call returns ConditionalTestFailed = 3 and both outputs and the
 *     16 bytes past each keep their 0xA5 fill.
 *
 * Which byte was corrupted cannot be seen from C: the failure writes no
 * output and both corruptions return 3. So the _root cases show that
 * arming 2 after 1 still fails the test, not that the corruption landed in
 * PK.root; the Rust tests pct_fault_slh_dsa_<set>_root of
 * oxicrypt-slh-dsa, which fail when the PK.root half of the comparison is
 * removed, show that.
 *   - the next call returns NotOperational = 1 with the outputs untouched,
 *     and so does oxi_sha256.
 */

#include "oxicrypt.h"
#include "oxicrypt-test.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define FILL 0xA5
#define GUARD 16

static int failures;

static void expect(const char *name, const char *check, int rc, int want) {
    if (rc != want) {
        fprintf(stderr, "%s, %s: rc=%d, expected %d\n", name, check, rc, want);
        failures++;
    }
}

typedef struct {
    const char *rbg_name, *seeded_name;
    size_t n;
    int (*keygen_rbg)(OxiDrbg *, uint8_t *, uint8_t *);
    int (*keygen)(const uint8_t *, uint8_t *, uint8_t *);
} SlhSet;

#define SLH_SET(set, n)                                                                       \
    {"oxi_slh_dsa_" #set "_keygen_rbg", "oxi_slh_dsa_" #set "_keygen", n,                    \
     oxi_slh_dsa_##set##_keygen_rbg, oxi_slh_dsa_##set##_keygen}

static const SlhSet SETS[] = {
    SLH_SET(sha2_128s, 16),  SLH_SET(sha2_128f, 16),  SLH_SET(sha2_192s, 24),
    SLH_SET(sha2_192f, 24),  SLH_SET(sha2_256s, 32),  SLH_SET(sha2_256f, 32),
    SLH_SET(shake_128s, 16), SLH_SET(shake_128f, 16), SLH_SET(shake_192s, 24),
    SLH_SET(shake_192f, 24), SLH_SET(shake_256s, 32), SLH_SET(shake_256f, 32),
};
#define N_SETS (sizeof SETS / sizeof SETS[0])

static uint8_t pk[64 + GUARD], sk[128 + GUARD];

static int untouched(const uint8_t *b, size_t len) {
    for (size_t i = 0; i < len + GUARD; i++)
        if (b[i] != FILL) return 0;
    return 1;
}

/* One call of the function under test with filled outputs. */
static int call(const SlhSet *s, OxiDrbg *h) {
    uint8_t xi[96];
    for (size_t i = 0; i < 3 * s->n; i++) xi[i] = (uint8_t)i;
    memset(pk, FILL, sizeof pk);
    memset(sk, FILL, sizeof sk);
    return SLH_PCT_RBG ? s->keygen_rbg(h, pk, sk) : s->keygen(xi, pk, sk);
}

static int child(const SlhSet *s) {
    const char *n = SLH_PCT_RBG ? s->rbg_name : s->seeded_name;
    if (oxi_init(0) != 0) {
        fprintf(stderr, "%s: oxi_init failed\n", n);
        return 1;
    }
    OxiDrbg *h = NULL;
    if (oxi_hmac_drbg_sha256_new_rbg(&h) != 0 || oxi_drbg_instantiate(h, NULL, 0) != 0) {
        fprintf(stderr, "%s: handle setup failed\n", n);
        return 1;
    }
    expect(n, "arming with 3", oxi_test_corrupt_next_pk_slh_dsa(3), OXI_RESULT_INVALID_INPUT);
    expect(n, "arming with -1", oxi_test_corrupt_next_pk_slh_dsa(-1), OXI_RESULT_INVALID_INPUT);
    expect(n, "unfaulted, after the refused arguments", call(s, h), OXI_RESULT_OK);
    expect(n, "arming", oxi_test_corrupt_next_pk_slh_dsa(SLH_PCT_WHICH), OXI_RESULT_OK);
    expect(n, "disarming", oxi_test_corrupt_next_pk_slh_dsa(0), OXI_RESULT_OK);
    expect(n, "after arming and disarming", call(s, h), OXI_RESULT_OK);

    /* A refused argument after arming leaves the arming in place. In the
     * _root cases the PK.seed corruption is armed first and replaced. */
    if (SLH_PCT_WHICH == 2)
        expect(n, "arming PK.seed", oxi_test_corrupt_next_pk_slh_dsa(1), OXI_RESULT_OK);
    expect(n, "arming", oxi_test_corrupt_next_pk_slh_dsa(SLH_PCT_WHICH), OXI_RESULT_OK);
    expect(n, "3 after arming", oxi_test_corrupt_next_pk_slh_dsa(3), OXI_RESULT_INVALID_INPUT);
    expect(n, "with the corruption armed", call(s, h), OXI_RESULT_CONDITIONAL_TEST_FAILED);
    if (!untouched(pk, 2 * s->n) || !untouched(sk, 4 * s->n)) {
        fprintf(stderr, "%s: an output changed on the pairwise consistency failure\n", n);
        failures++;
    }
    expect(n, "the next call", call(s, h), OXI_RESULT_NOT_OPERATIONAL);
    if (!untouched(pk, 2 * s->n) || !untouched(sk, 4 * s->n)) {
        fprintf(stderr, "%s: an output changed in the error state\n", n);
        failures++;
    }
    uint8_t digest[32];
    expect(n, "the next oxi_sha256", oxi_sha256(sk, 3, digest), OXI_RESULT_NOT_OPERATIONAL);
    return failures != 0;
}

/* Runs `child` for one set in a process of its own. The alarm fails a child
 * that hangs instead of hanging the run. */
static void in_child(const SlhSet *s) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "%s: fork failed\n", s->rbg_name);
        failures++;
        return;
    }
    if (pid == 0) {
        failures = 0;
        alarm(600);
        _exit(child(s));
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: child failed (status %d)\n",
                SLH_PCT_RBG ? s->rbg_name : s->seeded_name, status);
        failures++;
    }
}

int main(void) {
    for (size_t i = 0; i < N_SETS; i++) in_child(&SETS[i]);
    if (failures != 0) {
        fprintf(stderr, "%s: %d failures\n", SLH_PCT_TEST, failures);
        return 1;
    }
    printf("%s: OK (%zu functions, one process each: 3, then 1)\n", SLH_PCT_TEST, N_SETS);
    return 0;
}
