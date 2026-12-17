/* When the draw of an automatic reseed returns Busy, generate returns
 * Busy = 32, leaves `out` untouched, and leaves the handle as it was.
 *
 * Runs against a library built with the fault-injection feature, which can
 * serve the seed path a fixed stream and make a draw return Busy. For each
 * of the nine DRBGs, through the typed handle and through OxiDrbg, three
 * handles instantiate from the same stream and each generates 2^17 bits,
 * so the next generate of each reseeds first. The first handle's reseed
 * draw returns Busy: the call returns 32 and `out` keeps its fill. Given
 * the same reseed entropy, its next output then equals the second
 * handle's, which never met the fault. Control: the third handle, given
 * other reseed entropy, gives another output, so the generate reseeds.
 */

#include "drbg_handles.h"
#include "oxicrypt-test.h"
#include <stdio.h>
#include <string.h>

#define OUT_LEN 32
#define SEED_LEN 64
#define RESEED_LEN 32
/* 2^17 bits, the output after which a module-seeded DRBG reseeds. */
#define LIMIT_BYTES 16384

static uint8_t SEED[SEED_LEN];
static uint8_t RESEED_A[RESEED_LEN];
static uint8_t RESEED_B[RESEED_LEN];
static uint8_t bulk[LIMIT_BYTES];

static int at_limit(const handle_ops *ops, void **h) {
    if (ops->new_handle(h) != 0) {
        return -1;
    }
    oxi_test_set_seed_stream(SEED, SEED_LEN);
    if (ops->instantiate(*h, NULL, 0) != 0) {
        return -1;
    }
    return ops->generate(*h, NULL, 0, bulk, LIMIT_BYTES);
}

static int check(const handle_ops *ops) {
    void *faulted = NULL, *clean = NULL, *other = NULL;
    uint8_t out[OUT_LEN], after_fault[OUT_LEN], unfaulted[OUT_LEN], reseeded[OUT_LEN];
    uint8_t fill[OUT_LEN];
    int failed = 0;
    memset(fill, 0xA5, OUT_LEN);
    memcpy(out, fill, OUT_LEN);
    if (at_limit(ops, &faulted) != 0 || at_limit(ops, &clean) != 0 ||
        at_limit(ops, &other) != 0) {
        fprintf(stderr, "%s: setup failed\n", ops->name);
        failed = 1;
        goto done;
    }
    oxi_test_fail_next_draw_busy(0);
    int rc = ops->generate(faulted, NULL, 0, out, OUT_LEN);
    if (rc != OXI_RESULT_BUSY) {
        fprintf(stderr, "%s: generate with a busy reseed draw: rc=%d, expected 32\n", ops->name,
                rc);
        failed = 1;
    }
    if (memcmp(out, fill, OUT_LEN) != 0) {
        fprintf(stderr, "%s: the failed generate wrote out\n", ops->name);
        failed = 1;
    }
    oxi_test_set_seed_stream(RESEED_A, RESEED_LEN);
    rc = ops->generate(faulted, NULL, 0, after_fault, OUT_LEN);
    oxi_test_set_seed_stream(RESEED_A, RESEED_LEN);
    int rc_clean = ops->generate(clean, NULL, 0, unfaulted, OUT_LEN);
    oxi_test_set_seed_stream(RESEED_B, RESEED_LEN);
    int rc_other = ops->generate(other, NULL, 0, reseeded, OUT_LEN);
    if (rc != 0 || rc_clean != 0 || rc_other != 0) {
        fprintf(stderr, "%s: a reseeding generate failed: %d %d %d\n", ops->name, rc, rc_clean,
                rc_other);
        failed = 1;
    } else {
        if (memcmp(after_fault, unfaulted, OUT_LEN) != 0) {
            fprintf(stderr, "%s: the output after the busy call differs from the one it "
                    "would have given\n", ops->name);
            failed = 1;
        }
        if (memcmp(unfaulted, reseeded, OUT_LEN) == 0) {
            fprintf(stderr, "%s: control: other reseed entropy gave the same output, so the "
                    "generate did not reseed\n", ops->name);
            failed = 1;
        }
    }
done:
    ops->free_handle(faulted);
    ops->free_handle(clean);
    ops->free_handle(other);
    return failed;
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    for (size_t i = 0; i < SEED_LEN; i++) {
        SEED[i] = (uint8_t)(i * 5 + 1);
    }
    for (size_t i = 0; i < RESEED_LEN; i++) {
        RESEED_A[i] = (uint8_t)(0x80 + i);
        RESEED_B[i] = (uint8_t)(0x10 + i);
    }
    int failures = 0;
    for (size_t i = 0; i < N_HANDLES; i++) {
        failures += check(&HANDLES[i]);
    }
    if (failures != 0) {
        fprintf(stderr, "test_auto_reseed_busy_output_untouched: %d handle types failed\n",
                failures);
        return 2;
    }
    printf("test_auto_reseed_busy_output_untouched: OK (%zu handle types: 32 with out "
           "untouched, then the output the call would have given; other reseed entropy "
           "differs)\n", N_HANDLES);
    return 0;
}
