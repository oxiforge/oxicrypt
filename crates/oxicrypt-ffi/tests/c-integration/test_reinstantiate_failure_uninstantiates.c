/* A re-instantiate whose draw returns Busy leaves the handle
 * uninstantiated, in the process that instantiated it and in a forked
 * child; a refusal before the draw leaves it working.
 *
 * Runs against a library built with the fault-injection feature, which can
 * make the first or the second draw of an instantiate return Busy. For
 * each of the nine DRBGs, through the typed handle and through OxiDrbg,
 * and for the fault at each of the two draws: an instantiated handle is
 * instantiated again with the fault armed, in this process and in a child
 * that inherited it. The call returns Busy = 32, and generate, reseed and
 * oxi_drbg_strength_bits then return Uninstantiated = 8, until a new
 * instantiate succeeds and generate succeeds after it. Control: a
 * personalization string one byte over the DRBG's limit returns
 * InvalidInput = 5 and the handle still generates.
 */

#include "drbg_handles.h"
#include "oxicrypt-test.h"
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define OUT_LEN 32

static uint8_t long_perso[LONGEST_INPUT];

/* The calls after a failed re-instantiate. Returns 0, or the step that
 * failed. */
static int after_failure(const handle_ops *ops, void *h, int skip) {
    uint8_t out[OUT_LEN];
    uint32_t bits = 0;
    oxi_test_fail_next_draw_busy(skip);
    if (ops->instantiate(h, NULL, 0) != OXI_RESULT_BUSY) {
        return 10;
    }
    if (ops->generate(h, NULL, 0, out, OUT_LEN) != OXI_RESULT_UNINSTANTIATED) {
        return 11;
    }
    if (ops->reseed(h, NULL, 0) != OXI_RESULT_UNINSTANTIATED) {
        return 12;
    }
    if (ops->strength != NULL && ops->strength(h, &bits) != OXI_RESULT_UNINSTANTIATED) {
        return 13;
    }
    if (ops->instantiate(h, NULL, 0) != 0) {
        return 14;
    }
    if (ops->generate(h, NULL, 0, out, OUT_LEN) != 0) {
        return 15;
    }
    return 0;
}

static int check(const handle_ops *ops, int skip) {
    void *h = NULL;
    uint8_t out[OUT_LEN];
    int failed = 0;
    if (ops->new_handle(&h) != 0 || ops->instantiate(h, NULL, 0) != 0) {
        fprintf(stderr, "%s: setup failed\n", ops->name);
        ops->free_handle(h);
        return 1;
    }
    int rc = ops->instantiate(h, long_perso, ops->max_perso + 1);
    if (rc != OXI_RESULT_INVALID_INPUT || ops->generate(h, NULL, 0, out, OUT_LEN) != 0) {
        fprintf(stderr, "%s: control: over-long personalization returned %d, or the handle "
                "stopped generating\n", ops->name, rc);
        failed = 1;
    }
    pid_t pid = fork();
    if (pid == 0) {
        _exit(after_failure(ops, h, skip));
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
        fprintf(stderr, "%s, draw %d: child did not exit normally\n", ops->name, skip + 1);
        failed = 1;
    } else if (WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s, draw %d, forked child: step %d failed\n", ops->name, skip + 1,
                WEXITSTATUS(status));
        failed = 1;
    }
    int step = after_failure(ops, h, skip);
    if (step != 0) {
        fprintf(stderr, "%s, draw %d, this process: step %d failed\n", ops->name, skip + 1,
                step);
        failed = 1;
    }
    ops->free_handle(h);
    return failed;
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    memset(long_perso, 0x3C, sizeof(long_perso));
    int failures = 0;
    for (size_t i = 0; i < N_HANDLES; i++) {
        for (int skip = 0; skip < 2; skip++) {
            failures += check(&HANDLES[i], skip);
        }
    }
    if (failures != 0) {
        fprintf(stderr, "test_reinstantiate_failure_uninstantiates: %d cases failed\n",
                failures);
        return 2;
    }
    printf("test_reinstantiate_failure_uninstantiates: OK (%zu handle types, Busy at the first "
           "and the second draw, in this process and a forked child: 32, then 8, then a new "
           "instantiate succeeds; over-long personalization 5 and the handle still "
           "generates)\n", N_HANDLES);
    return 0;
}
