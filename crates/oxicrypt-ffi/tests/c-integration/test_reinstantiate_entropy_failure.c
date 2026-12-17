/* A re-instantiate whose draw fails for lack of entropy returns
 * EntropyUnavailable = 33 and puts the module in its error state, so every
 * later call returns NotOperational = 1.
 *
 * Runs against a library built with the fault-injection feature, which can
 * make the first or the second draw of an instantiate fail as an entropy
 * failure does. Each case runs in a process of its own, because the error
 * state lasts until the process ends. For each of the nine DRBGs, through
 * the typed handle and through OxiDrbg, and for the fault at each of the
 * two draws: an instantiated handle is instantiated again with the fault
 * armed, in the process that instantiated it and in a child that inherited
 * it. The call returns 33, and generate, reseed, oxi_drbg_strength_bits
 * and a further instantiate then return 1.
 */

#include "drbg_handles.h"
#include "oxicrypt-test.h"
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#define OUT_LEN 32

/* Returns 0, or the step that failed. */
static int after_failure(const handle_ops *ops, void *h, int skip) {
    uint8_t out[OUT_LEN];
    uint32_t bits = 0;
    oxi_test_fail_next_draw_entropy(skip);
    if (ops->instantiate(h, NULL, 0) != OXI_RESULT_ENTROPY_UNAVAILABLE) {
        return 10;
    }
    if (ops->generate(h, NULL, 0, out, OUT_LEN) != OXI_RESULT_NOT_OPERATIONAL) {
        return 11;
    }
    if (ops->reseed(h, NULL, 0) != OXI_RESULT_NOT_OPERATIONAL) {
        return 12;
    }
    if (ops->strength != NULL && ops->strength(h, &bits) != OXI_RESULT_NOT_OPERATIONAL) {
        return 13;
    }
    if (ops->instantiate(h, NULL, 0) != OXI_RESULT_NOT_OPERATIONAL) {
        return 14;
    }
    return 0;
}

/* Waits for `pid` and returns its exit status, or 99. */
static int wait_status(pid_t pid) {
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
        return 99;
    }
    return WEXITSTATUS(status);
}

/* The body of one case's own process. */
static int one_case(const handle_ops *ops, int skip, int inherited) {
    void *h = NULL;
    if (ops->new_handle(&h) != 0 || ops->instantiate(h, NULL, 0) != 0) {
        return 2;
    }
    if (!inherited) {
        return after_failure(ops, h, skip);
    }
    pid_t pid = fork();
    if (pid == 0) {
        _exit(after_failure(ops, h, skip));
    }
    return wait_status(pid);
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    int failures = 0;
    for (size_t i = 0; i < N_HANDLES; i++) {
        for (int skip = 0; skip < 2; skip++) {
            for (int inherited = 0; inherited < 2; inherited++) {
                pid_t pid = fork();
                if (pid == 0) {
                    _exit(one_case(&HANDLES[i], skip, inherited));
                }
                int status = wait_status(pid);
                if (status != 0) {
                    fprintf(stderr, "%s, draw %d, %s: status %d (2 setup, 10 not 33, 11 to 14 "
                            "a later call not 1, 99 no normal exit)\n", HANDLES[i].name,
                            skip + 1, inherited ? "forked child" : "instantiating process",
                            status);
                    failures++;
                }
            }
        }
    }
    /* Control: the parent never armed a fault and is still operational. */
    void *h = NULL;
    uint8_t out[OUT_LEN];
    if (HANDLES[0].new_handle(&h) != 0 || HANDLES[0].instantiate(h, NULL, 0) != 0 ||
        HANDLES[0].generate(h, NULL, 0, out, OUT_LEN) != 0) {
        fprintf(stderr, "control: the parent cannot instantiate and generate\n");
        failures++;
    }
    HANDLES[0].free_handle(h);
    if (failures != 0) {
        fprintf(stderr, "test_reinstantiate_entropy_failure: %d cases failed\n", failures);
        return 2;
    }
    printf("test_reinstantiate_entropy_failure: OK (%zu handle types, entropy failure at the "
           "first and the second draw, in the instantiating process and a forked child: 33, "
           "then 1)\n", N_HANDLES);
    return 0;
}
