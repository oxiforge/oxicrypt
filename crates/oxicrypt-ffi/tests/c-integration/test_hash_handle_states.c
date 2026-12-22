/* Every state of a hash, HMAC or SHAKE handle, for each of the 19
 * constructors of oxicrypt.h.
 *
 * A message split across updates of 0, 1, B - 1, B and B + 1 bytes, B being
 * the block length or the rate, gives the output of the one-shot function.
 * A finalize one byte short returns 11 and changes nothing: the next one,
 * into a larger buffer, returns the output and leaves the bytes past it as
 * they were. Every later call returns 5, and only the free function accepts
 * the handle. An update after a squeeze returns 5, and the squeezes go on.
 */

#include "hash_family.h"

#define SENTINEL 0xA5

static uint8_t message[3 * 168 + 1];

static void walk(const algorithm *a) {
    const type_ops *ops = &OPS[a->type];
    const uintptr_t parts[] = { 0, 1, a->block - 1, a->block, a->block + 1 };
    uint8_t want[SHAKE_LEN], out[SHAKE_LEN + 8];

    void *h = new_handle(a);
    uintptr_t at = 0;
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        const uint8_t *part = parts[i] == 0 ? NULL : message + at;
        expect(a->new_name, "update", ops->update(h, part, parts[i]), 0);
        at += parts[i];
    }
    one_shot(a, message, at, want);

    memset(out, SENTINEL, sizeof(out));
    if (a->type == SHAKE) {
        expect(a->new_name, "squeeze of 0 bytes", ops->output(h, out, 0), 0);
        expect(a->new_name, "update after a squeeze", ops->update(h, message, 1),
               OXI_RESULT_INVALID_INPUT);
        expect(a->new_name, "squeeze", ops->output(h, out, 1), 0);
        expect(a->new_name, "second update after a squeeze", ops->update(h, NULL, 0),
               OXI_RESULT_INVALID_INPUT);
        expect(a->new_name, "second squeeze", ops->output(h, out + 1, a->len - 1), 0);
        expect_equal(a->new_name, "squeezes", out, want, a->len);
        expect_unwritten(a->new_name, "squeezes", out + a->len, 8, SENTINEL);
        ops->release(h);
        return;
    }

    expect(a->new_name, "short capacity", ops->output(h, out, a->len - 1),
           OXI_RESULT_BUFFER_TOO_SMALL);
    expect_unwritten(a->new_name, "short capacity", out, sizeof(out), SENTINEL);
    expect(a->new_name, "finalize", ops->output(h, out, sizeof(out)), 0);
    expect_equal(a->new_name, "finalize", out, want, a->len);
    expect_unwritten(a->new_name, "past the digest", out + a->len, sizeof(out) - a->len,
                     SENTINEL);

    memset(out, SENTINEL, sizeof(out));
    expect(a->new_name, "second finalize", ops->output(h, out, sizeof(out)),
           OXI_RESULT_INVALID_INPUT);
    expect(a->new_name, "second finalize, short capacity", ops->output(h, out, 1),
           OXI_RESULT_INVALID_INPUT);
    expect(a->new_name, "update after finalize", ops->update(h, message, 1),
           OXI_RESULT_INVALID_INPUT);
    expect(a->new_name, "empty update after finalize", ops->update(h, NULL, 0),
           OXI_RESULT_INVALID_INPUT);
    expect_unwritten(a->new_name, "after finalize", out, sizeof(out), SENTINEL);
    ops->release(h);
}

int main(void) {
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    for (size_t i = 0; i < sizeof(message); i++) {
        message[i] = (uint8_t)(i % 251);
    }
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        walk(&ALGORITHMS[i]);
    }
    return verdict("test_hash_handle_states");
}
