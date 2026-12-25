/* A call on a hash, HMAC or SHAKE handle that another call holds returns
 * Busy = 32, writes nothing and leaves the handle as it was: released, the
 * handle gives the output it would have given, and an HMAC handle verifies
 * the MAC of its message. The hold is made before, between and after the
 * updates, and for SHAKE also between two squeezes.
 *
 * Runs against a library built with the fault-injection feature, whose
 * oxi_test_hold_* functions stand for the other call.
 */

#include "hash_family.h"
#include "oxicrypt-test.h"

#define NAME "test_hash_handle_busy"
#define SENTINEL 0xA5

static const uint8_t MESSAGE[] = "a message absorbed in two parts";
#define FIRST 9
#define REST (sizeof(MESSAGE) - FIRST)

static void hold(int type, void *h, int on) {
    if (type == HASH) {
        oxi_test_hold_hash(h, on);
    } else if (type == HMAC) {
        oxi_test_hold_hmac(h, on);
    } else {
        oxi_test_hold_shake(h, on);
    }
}

/* Every operation on the held handle is refused and writes nothing. */
static void refused_while_held(const algorithm *a, void *h) {
    const type_ops *ops = &OPS[a->type];
    uint8_t out[SHAKE_LEN];
    memset(out, SENTINEL, sizeof(out));
    hold(a->type, h, 1);
    expect(ops->update_name, "held", ops->update(h, MESSAGE, sizeof(MESSAGE)), OXI_RESULT_BUSY);
    expect(ops->output_name, "held", ops->output(h, out, a->len), OXI_RESULT_BUSY);
    expect_unwritten(ops->output_name, "held", out, sizeof(out), SENTINEL);
    if (a->type == HMAC) {
        expect("oxi_hmac_verify", "held", oxi_hmac_verify(h, out, a->len), OXI_RESULT_BUSY);
        expect_unwritten("oxi_hmac_verify", "held", out, sizeof(out), SENTINEL);
    }
    hold(a->type, h, 0);
}

int main(void) {
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        const type_ops *ops = &OPS[a->type];
        uint8_t want[SHAKE_LEN], got[SHAKE_LEN];
        one_shot(a, MESSAGE, sizeof(MESSAGE), want);

        void *h = new_handle(a);
        refused_while_held(a, h);
        expect(ops->update_name, "released", ops->update(h, MESSAGE, FIRST), 0);
        refused_while_held(a, h);
        expect(ops->update_name, "released", ops->update(h, MESSAGE + FIRST, REST), 0);
        refused_while_held(a, h);
        uintptr_t done = 0;
        if (a->type == SHAKE) {
            done = 1;
            expect(ops->output_name, "released", ops->output(h, got, done), 0);
            refused_while_held(a, h);
        }
        expect(ops->output_name, "released", ops->output(h, got + done, a->len - done), 0);
        expect_equal(a->new_name, "output after the refusals", got, want, a->len);
        ops->release(h);

        if (a->type == HMAC) {
            h = new_handle(a);
            expect(ops->update_name, "whole", ops->update(h, MESSAGE, sizeof(MESSAGE)), 0);
            refused_while_held(a, h);
            expect("oxi_hmac_verify", "released", oxi_hmac_verify(h, want, a->len), 0);
            ops->release(h);
        }
    }
    return verdict(NAME);
}
