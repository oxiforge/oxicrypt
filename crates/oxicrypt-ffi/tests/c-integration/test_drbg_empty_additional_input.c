/* An empty additional input is the Null input, whatever its pointer.
 *
 * Runs against a library built with the fault-injection feature, which can
 * serve the seed path a fixed stream so that several handles instantiate to
 * the same state. For each of the nine DRBGs, through the typed handle and
 * through OxiDrbg, three handles instantiate from the same stream. One
 * generates with a NULL additional input of length 0 and one with a
 * non-NULL pointer of length 0: both outputs are equal, and so are the
 * next outputs each gives with no additional input. Control: the third,
 * given one byte of additional input, gives a different first output.
 */

#include "drbg_handles.h"
#include "oxicrypt-test.h"
#include <stdio.h>
#include <string.h>

#define OUT_LEN 48
#define SEED_LEN 64

static uint8_t SEED[SEED_LEN];

static int instantiate_fixed(const handle_ops *ops, void **h) {
    if (ops->new_handle(h) != 0) {
        return -1;
    }
    oxi_test_set_seed_stream(SEED, SEED_LEN);
    return ops->instantiate(*h, NULL, 0);
}

static int check(const handle_ops *ops) {
    void *null_ptr = NULL, *empty_ptr = NULL, *one_byte = NULL;
    uint8_t first_null[OUT_LEN], first_empty[OUT_LEN], first_one[OUT_LEN];
    uint8_t next_null[OUT_LEN], next_empty[OUT_LEN];
    const uint8_t additional[1] = {0x42};
    int failed = 0;
    if (instantiate_fixed(ops, &null_ptr) != 0 || instantiate_fixed(ops, &empty_ptr) != 0 ||
        instantiate_fixed(ops, &one_byte) != 0) {
        fprintf(stderr, "%s: setup failed\n", ops->name);
        failed = 1;
    } else if (ops->generate(null_ptr, NULL, 0, first_null, OUT_LEN) != 0 ||
               ops->generate(empty_ptr, additional, 0, first_empty, OUT_LEN) != 0 ||
               ops->generate(one_byte, additional, 1, first_one, OUT_LEN) != 0 ||
               ops->generate(null_ptr, NULL, 0, next_null, OUT_LEN) != 0 ||
               ops->generate(empty_ptr, NULL, 0, next_empty, OUT_LEN) != 0) {
        fprintf(stderr, "%s: a generate failed\n", ops->name);
        failed = 1;
    } else {
        if (memcmp(first_null, first_empty, OUT_LEN) != 0) {
            fprintf(stderr, "%s: NULL and non-NULL empty inputs differ\n", ops->name);
            failed = 1;
        }
        if (memcmp(next_null, next_empty, OUT_LEN) != 0) {
            fprintf(stderr, "%s: the next outputs differ\n", ops->name);
            failed = 1;
        }
        if (memcmp(first_null, first_one, OUT_LEN) == 0) {
            fprintf(stderr, "%s: control: one byte of additional input changed nothing\n",
                    ops->name);
            failed = 1;
        }
    }
    ops->free_handle(null_ptr);
    ops->free_handle(empty_ptr);
    ops->free_handle(one_byte);
    return failed;
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    for (size_t i = 0; i < SEED_LEN; i++) {
        SEED[i] = (uint8_t)(i * 7 + 3);
    }
    int failures = 0;
    for (size_t i = 0; i < N_HANDLES; i++) {
        failures += check(&HANDLES[i]);
    }
    if (failures != 0) {
        fprintf(stderr, "test_drbg_empty_additional_input: %d handle types failed\n", failures);
        return 2;
    }
    printf("test_drbg_empty_additional_input: OK (%zu handle types, NULL and non-NULL empty "
           "input give the same output and the same next output; one byte differs)\n",
           N_HANDLES);
    return 0;
}
