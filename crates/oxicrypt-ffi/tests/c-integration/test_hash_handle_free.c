/* oxi_hash_free, oxi_hmac_free and oxi_shake_free accept NULL, and zeroize
 * and release a handle of their type whatever its state: new, absorbing,
 * finalized for a digest or a MAC, squeezing for SHAKE. The same on an
 * operational module and after the module failed.
 *
 * Runs against a library built with the fault-injection feature, whose
 * oxi_test_last_freed_bytes_zero reads the allocation between its wipe and
 * its release: 1 all zero, 0 not, -1 nothing released.
 */

#include "hash_family.h"
#include "oxicrypt-test.h"

#define NAME "test_hash_handle_free"

enum { NEW, ABSORBING, DONE, STATES };
static const char *const STATE[STATES] = {"new", "absorbing", "finalized or squeezing"};

static void *in_state(const algorithm *a, int state) {
    const type_ops *ops = &OPS[a->type];
    void *h = new_handle(a);
    uint8_t out[SHAKE_LEN];
    if (state != NEW) {
        expect(ops->update_name, STATE[state], ops->update(h, (const uint8_t *)"abc", 3), 0);
    }
    if (state == DONE) {
        expect(ops->output_name, STATE[state], ops->output(h, out, a->len), 0);
    }
    return h;
}

static void freed(const algorithm *a, void *h, const char *check, int want) {
    const type_ops *ops = &OPS[a->type];
    (void)oxi_test_last_freed_bytes_zero();
    ops->release(h);
    expect(ops->free_name, check, oxi_test_last_freed_bytes_zero(), want);
}

int main(void) {
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    static void *kept[N_ALGORITHMS][STATES];
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        freed(a, NULL, "NULL", -1);
        for (int s = 0; s < STATES; s++) {
            freed(a, in_state(a, s), STATE[s], 1);
            kept[i][s] = in_state(a, s);
        }
    }
    const char *label = NULL;
    oxi_test_fail_next_on_demand();
    (void)oxi_entropy_on_demand_test(&label);
    expect(NAME, "the module failed", oxi_is_operational(), 0);
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        freed(&ALGORITHMS[i], NULL, "NULL, failed module", -1);
        for (int s = 0; s < STATES; s++) {
            freed(&ALGORITHMS[i], kept[i][s], STATE[s], 1);
        }
    }
    return verdict(NAME);
}
