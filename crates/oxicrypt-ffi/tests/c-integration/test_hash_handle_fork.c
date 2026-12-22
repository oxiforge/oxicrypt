/* A hash, HMAC or SHAKE handle across fork(). One that no call held
 * continues the same message in the child and in the parent, and each gives
 * the output of the unforked message; a SHAKE handle also continues the same
 * output string. One held at the fork returns InvalidInput = 5 in the child,
 * writes nothing there and is zeroized by its _free function, and in the
 * parent still returns Busy = 32.
 *
 * Runs against a library built with the fault-injection feature, whose
 * oxi_test_hold_* functions stand for a thread of the parent.
 */

#define _GNU_SOURCE

#include "hash_family.h"
#include "oxicrypt-test.h"
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME "test_hash_handle_fork"
#define SENTINEL 0xA5

static const uint8_t MESSAGE[] = "a prefix absorbed before the fork, and a suffix";
#define PREFIX 34
#define SUFFIX (sizeof(MESSAGE) - PREFIX)
/* How much of a SHAKE output is squeezed before the fork. */
#define SQUEEZED 5

static void hold(int type, void *h) {
    if (type == HASH) {
        oxi_test_hold_hash(h, 1);
    } else if (type == HMAC) {
        oxi_test_hold_hmac(h, 1);
    } else {
        oxi_test_hold_shake(h, 1);
    }
}

typedef struct {
    void *absorbing[N_ALGORITHMS], *squeezing[N_ALGORITHMS], *held[N_ALGORITHMS];
} forked_handles;

/* What each process does with its copies. */
static void continue_messages(const forked_handles *f, const char *process) {
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        const type_ops *ops = &OPS[a->type];
        uint8_t want[SHAKE_LEN], got[SHAKE_LEN];
        one_shot(a, MESSAGE, sizeof(MESSAGE), want);
        void *h = f->absorbing[i];
        expect(ops->update_name, process, ops->update(h, MESSAGE + PREFIX, SUFFIX), 0);
        expect(ops->output_name, process, ops->output(h, got, a->len), 0);
        expect_equal(a->new_name, process, got, want, a->len);
        ops->release(h);
        if (a->type == SHAKE) {
            h = f->squeezing[i];
            expect(ops->output_name, process, ops->output(h, got, a->len - SQUEEZED), 0);
            expect_equal(a->new_name, process, got, want + SQUEEZED, a->len - SQUEEZED);
            ops->release(h);
        }
    }
}

/* Update and finalize or squeeze on the held handle return `want` and write
 * nothing. */
static void refused(const algorithm *a, void *h, const char *process, int want) {
    const type_ops *ops = &OPS[a->type];
    uint8_t out[SHAKE_LEN];
    memset(out, SENTINEL, sizeof(out));
    expect(ops->update_name, process, ops->update(h, MESSAGE, sizeof(MESSAGE)), want);
    expect(ops->output_name, process, ops->output(h, out, a->len), want);
    expect_unwritten(ops->output_name, process, out, sizeof(out), SENTINEL);
}

static int in_child(const forked_handles *f) {
    continue_messages(f, "child");
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        const type_ops *ops = &OPS[a->type];
        refused(a, f->held[i], "held at the fork, child", OXI_RESULT_INVALID_INPUT);
        (void)oxi_test_last_freed_bytes_zero();
        ops->release(f->held[i]);
        expect(ops->free_name, "held at the fork, bytes zero", oxi_test_last_freed_bytes_zero(),
               1);
    }
    return failures != 0;
}

int main(void) {
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    forked_handles f = {{0}, {0}, {0}};
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        const type_ops *ops = &OPS[a->type];
        f.absorbing[i] = new_handle(a);
        expect(ops->update_name, "prefix", ops->update(f.absorbing[i], MESSAGE, PREFIX), 0);
        f.held[i] = new_handle(a);
        expect(ops->update_name, "prefix", ops->update(f.held[i], MESSAGE, PREFIX), 0);
        hold(a->type, f.held[i]);
        if (a->type == SHAKE) {
            uint8_t out[SQUEEZED];
            f.squeezing[i] = new_handle(a);
            expect(ops->update_name, "message",
                   ops->update(f.squeezing[i], MESSAGE, sizeof(MESSAGE)), 0);
            expect(ops->output_name, "first bytes", ops->output(f.squeezing[i], out, SQUEEZED),
                   0);
        }
    }
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        exit(in_child(&f));
    }
    int status;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, NAME ": the child failed\n");
        failures++;
    }
    continue_messages(&f, "parent");
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        refused(a, f.held[i], "held at the fork, parent", OXI_RESULT_BUSY);
        OPS[a->type].release(f.held[i]);
    }
    return verdict(NAME);
}
