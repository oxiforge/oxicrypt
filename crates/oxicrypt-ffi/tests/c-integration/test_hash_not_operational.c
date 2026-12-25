/* The 19 one-shot functions, 19 constructors and seven one-shot HMAC
 * verifications of the hash family return NotOperational = 1, with the
 * output and *out unwritten, in a process that has not called oxi_init and
 * in one whose module failed a self-test. The same calls on an operational
 * module return 0.
 *
 * Runs against a library built with the fault-injection feature. The module
 * state belongs to the process, so each runs in a child.
 */

#define _GNU_SOURCE

#include "hash_family.h"
#include "oxicrypt-test.h"
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME "test_hash_not_operational"
#define SENTINEL 0xA5

enum { UNINITIALISED, FAILED, OPERATIONAL, STATES };
static const char *const STATE[STATES] = {"not initialised", "failed", "operational"};

static int in_state(int state) {
    if (state != UNINITIALISED && oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, NAME ": oxi_init failed\n");
        return 1;
    }
    if (state == FAILED) {
        const char *label = NULL;
        oxi_test_fail_next_on_demand();
        expect("oxi_entropy_on_demand_test", STATE[state], oxi_entropy_on_demand_test(&label),
               OXI_RESULT_ENTROPY_UNAVAILABLE);
    }
    const int want = state == OPERATIONAL ? 0 : OXI_RESULT_NOT_OPERATIONAL;
    int calls = 0;
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        uint8_t out[SHAKE_LEN];
        memset(out, SENTINEL, sizeof(out));
        expect(a->name, STATE[state],
               a->one_shot(FAMILY_KEY, 32, (const uint8_t *)"abc", 3, out, a->len), want);
        void *const sentinel = out;
        void *h = sentinel;
        expect(a->new_name, STATE[state], a->new_handle(FAMILY_KEY, 32, &h), want);
        calls += 2;
        if (a->type == HMAC) {
            expect(a->verify_name, STATE[state],
                   a->verify(FAMILY_KEY, 32, (const uint8_t *)"abc", 3, out), want);
            calls++;
        }
        if (state == OPERATIONAL) {
            OPS[a->type].release(h);
            continue;
        }
        expect_unwritten(a->name, STATE[state], out, sizeof(out), SENTINEL);
        expect(a->new_name, "*out unwritten", h == sentinel, 1);
    }
    expect(NAME, "calls", calls, 45);
    printf(NAME ": %s: %d functions\n", STATE[state], calls);
    return failures != 0;
}

int main(void) {
    int failed = 0;
    for (int state = 0; state < STATES; state++) {
        fflush(NULL);
        pid_t pid = fork();
        if (pid == 0) {
            exit(in_state(state));
        }
        int status;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 0) {
            fprintf(stderr, NAME ": the %s child failed\n", STATE[state]);
            failed++;
        }
    }
    failures += failed;
    return verdict(NAME);
}
