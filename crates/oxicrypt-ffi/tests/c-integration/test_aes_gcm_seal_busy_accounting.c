/* What a DRBG handle that cannot be drawn from costs oxi_aes_gcm_seal.
 *
 * Runs against a library built with the fault-injection feature. Each arm
 * reads the key's count with oxi_aes_gcm_key_invocations before and after
 * the call, and checks the code and that no output was written:
 *
 *   - a handle held by another call returns Busy = 32 and spends no
 *     invocation;
 *   - a handle inherited across a fork returns InvalidInput = 5 in the child
 *     and spends none;
 *   - a handle whose reseed finds the entropy source busy returns Busy = 32
 *     and spends one, since the count is reserved before the IV is drawn.
 *
 * After the first and the third the same handle seals, which spends one:
 * each Busy ends with its cause.
 */

#include "oxicrypt.h"
#include "oxicrypt-test.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME "test_aes_gcm_seal_busy_accounting"
#define ARMS 5
#define SENTINEL 0xA5
/* 2^17 bits, the output after which a module-seeded DRBG reseeds. */
#define RESEED_AFTER 16384

static const uint8_t KEY[32] = {0x42};
static const uint8_t pt[32] = {0x17};
static OxiAesGcmKey *key;
static int failures;
static int arms;

static uint64_t spent(void) {
    uint64_t n = UINT64_MAX;
    if (oxi_aes_gcm_key_invocations(key, &n) != 0) {
        fprintf(stderr, NAME ": the count cannot be read\n");
        failures++;
    }
    return n;
}

static void seal(const char *arm, OxiDrbg *drbg, int want, uint64_t want_spent) {
    struct {
        uint8_t ct[sizeof(pt)], iv[12], tag[16];
    } out;
    memset(&out, SENTINEL, sizeof(out));
    uint64_t before = spent();
    int rc = oxi_aes_gcm_seal(key, drbg, NULL, 0, pt, sizeof(pt), out.ct, out.iv, out.tag);
    uint64_t cost = spent() - before;
    if (rc != want || cost != want_spent) {
        fprintf(stderr, NAME ", %s: rc=%d and %ju spent, expected %d and %ju\n", arm, rc,
                (uintmax_t)cost, want, (uintmax_t)want_spent);
        failures++;
    }
    const uint8_t *bytes = (const uint8_t *)&out;
    for (size_t i = 0; want != 0 && i < sizeof(out); i++) {
        if (bytes[i] != SENTINEL) {
            fprintf(stderr, NAME ", %s: output byte %zu written\n", arm, i);
            failures++;
            break;
        }
    }
    arms++;
}

/* The arm of an inherited handle, in a child process. */
static void inherited(OxiDrbg *drbg) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        failures = 0;
        seal("a handle inherited across a fork", drbg, OXI_RESULT_INVALID_INPUT, 0);
        _exit(failures != 0);
    }
    int status;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, NAME ": the child process failed\n");
        failures++;
        return;
    }
    arms++;
}

int main(void) {
    static uint8_t bulk[RESEED_AFTER];
    OxiDrbg *drbg = NULL;
    if (oxi_init(0) != 0 || oxi_aes_gcm_key_new(KEY, sizeof(KEY), &key) != 0 ||
        oxi_hmac_drbg_sha256_new_rbg(&drbg) != 0 || oxi_drbg_instantiate(drbg, NULL, 0) != 0) {
        fprintf(stderr, NAME ": setup failed\n");
        return 1;
    }

    oxi_test_hold_busy(drbg, 1);
    seal("a handle held by another call", drbg, OXI_RESULT_BUSY, 0);
    oxi_test_hold_busy(drbg, 0);
    seal("the same handle, released", drbg, 0, 1);

    inherited(drbg);

    if (oxi_drbg_generate(drbg, NULL, 0, bulk, sizeof(bulk)) != 0) {
        fprintf(stderr, NAME ": generate failed\n");
        return 1;
    }
    oxi_test_fail_next_draw_busy(0);
    seal("a busy entropy source at a reseed", drbg, OXI_RESULT_BUSY, 1);
    seal("the same handle, its reseed done", drbg, 0, 1);

    oxi_drbg_free(drbg);
    oxi_aes_gcm_key_free(key);
    if (arms != ARMS) {
        fprintf(stderr, NAME ": %d arms ran, expected %d\n", arms, ARMS);
        failures++;
    }
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK (%d arms: 0 spent for a handle in use or inherited, 1 for a busy "
                "reseed)\n", arms);
    return 0;
}
