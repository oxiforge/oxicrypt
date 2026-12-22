/* oxi_shake_squeeze reads one output string in parts.
 *
 * For SHAKE128 and SHAKE256: squeezes of 0, 1, 167, 168, 169 and 65,031
 * bytes in sequence give the matching ranges of the 65,536-byte output of
 * the one-shot function, and one squeeze of 65,536 bytes gives the whole of
 * it. A request for 65,537 bytes returns 12 and leaves the handle as it was,
 * absorbing or squeezing. A NULL `out` returns 10 at length 0 too, without
 * ending the message.
 */

#include "hash_family.h"

#define SENTINEL 0xA5

static uint8_t whole[MAX_SHAKE], out[MAX_SHAKE + 1];

static void squeeze(const algorithm *a) {
    static const uint8_t message[] = "a message in two parts";
    const uintptr_t len = sizeof(message);
    const uintptr_t parts[] = { 0, 1, 167, 168, 169, 65031 };
    const type_ops *ops = &OPS[SHAKE];
    expect(a->name, "whole", a->one_shot(NULL, 0, message, len, whole, MAX_SHAKE), 0);

    void *h = new_handle(a);
    expect(a->new_name, "update", ops->update(h, message, 5), 0);
    memset(out, SENTINEL, sizeof(out));
    expect(a->new_name, "65,537 bytes", ops->output(h, out, MAX_SHAKE + 1),
           OXI_RESULT_OUTPUT_TOO_LONG);
    expect_unwritten(a->new_name, "65,537 bytes", out, sizeof(out), SENTINEL);
    expect(a->new_name, "NULL out, 0 bytes", ops->output(h, NULL, 0), OXI_RESULT_NULL_POINTER);
    expect(a->new_name, "update after the refusals", ops->update(h, message + 5, len - 5), 0);
    uintptr_t at = 0;
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        expect(a->new_name, "squeeze", ops->output(h, out + at, parts[i]), 0);
        at += parts[i];
        expect_unwritten(a->new_name, "past the squeeze", out + at, sizeof(out) - at, SENTINEL);
    }
    if (at != MAX_SHAKE) {
        fprintf(stderr, "%s: the squeezes make %zu bytes\n", a->new_name, (size_t)at);
        failures++;
    }
    expect_equal(a->new_name, "sequence", out, whole, MAX_SHAKE);
    ops->release(h);

    h = new_handle(a);
    expect(a->new_name, "update", ops->update(h, message, len), 0);
    expect(a->new_name, "squeeze of 0 bytes", ops->output(h, out, 0), 0);
    expect(a->new_name, "update after a squeeze of 0 bytes", ops->update(h, message, 1),
           OXI_RESULT_INVALID_INPUT);
    memset(out, SENTINEL, sizeof(out));
    expect(a->new_name, "65,537 bytes, squeezing", ops->output(h, out, MAX_SHAKE + 1),
           OXI_RESULT_OUTPUT_TOO_LONG);
    expect_unwritten(a->new_name, "65,537 bytes, squeezing", out, sizeof(out), SENTINEL);
    expect(a->new_name, "65,536 bytes", ops->output(h, out, MAX_SHAKE), 0);
    expect_equal(a->new_name, "65,536 bytes", out, whole, MAX_SHAKE);
    expect_unwritten(a->new_name, "65,536 bytes", out + MAX_SHAKE, 1, SENTINEL);
    ops->release(h);
}

int main(void) {
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    int functions = 0;
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        if (ALGORITHMS[i].type == SHAKE) {
            squeeze(&ALGORITHMS[i]);
            functions++;
        }
    }
    if (functions != 2 || failures != 0) {
        fprintf(stderr, "test_shake_handle_squeeze: %d functions, %d checks failed\n", functions,
                failures);
        return 2;
    }
    printf("test_shake_handle_squeeze: OK (2 functions)\n");
    return 0;
}
