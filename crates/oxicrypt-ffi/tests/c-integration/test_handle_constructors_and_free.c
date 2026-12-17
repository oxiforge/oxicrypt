/* The eighteen DRBG handle constructors and the ten free functions.
 *
 * Runs against a library built with the fault-injection feature, which can
 * make the next constructor fail as an allocation failure does. Each of
 * the nine typed _new and the nine _new_rbg returns NullPointer = 10 for a
 * NULL out, and Internal = 255 after the allocation fault, leaving *out as
 * it was; the next call then succeeds. Each of the nine typed _free and
 * oxi_drbg_free accepts NULL.
 */

#include "drbg_handles.h"
#include "oxicrypt-test.h"
#include <stdio.h>

#define TYPED_NEW_NULL(prefix) oxi_##prefix##_new(NULL)
#define RBG_NEW_NULL(prefix) oxi_##prefix##_new_rbg(NULL)

static int failures;

static void expect(const char *name, const char *check, int rc, int want) {
    if (rc != want) {
        fprintf(stderr, "%s, %s: rc=%d, expected %d\n", name, check, rc, want);
        failures++;
    }
}

static int null_out(size_t i) {
    switch (i) {
    case 0: return TYPED_NEW_NULL(hmac_drbg_sha256);
    case 1: return TYPED_NEW_NULL(hmac_drbg_sha384);
    case 2: return TYPED_NEW_NULL(hmac_drbg_sha512);
    case 3: return TYPED_NEW_NULL(hash_drbg_sha256);
    case 4: return TYPED_NEW_NULL(hash_drbg_sha384);
    case 5: return TYPED_NEW_NULL(hash_drbg_sha512);
    case 6: return TYPED_NEW_NULL(ctr_drbg_aes128);
    case 7: return TYPED_NEW_NULL(ctr_drbg_aes192);
    case 8: return TYPED_NEW_NULL(ctr_drbg_aes256);
    case 9: return RBG_NEW_NULL(hmac_drbg_sha256);
    case 10: return RBG_NEW_NULL(hmac_drbg_sha384);
    case 11: return RBG_NEW_NULL(hmac_drbg_sha512);
    case 12: return RBG_NEW_NULL(hash_drbg_sha256);
    case 13: return RBG_NEW_NULL(hash_drbg_sha384);
    case 14: return RBG_NEW_NULL(hash_drbg_sha512);
    case 15: return RBG_NEW_NULL(ctr_drbg_aes128);
    case 16: return RBG_NEW_NULL(ctr_drbg_aes192);
    case 17: return RBG_NEW_NULL(ctr_drbg_aes256);
    default: return -1;
    }
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    void *const sentinel = (void *)(uintptr_t)0x5a5a5a50u;
    int constructors = 0;
    for (size_t i = 0; i < N_HANDLES; i++) {
        const handle_ops *ops = &HANDLES[i];
        expect(ops->name, "NULL out", null_out(i), OXI_RESULT_NULL_POINTER);
        void *h = sentinel;
        oxi_test_fail_next_alloc();
        expect(ops->name, "allocation fault", ops->new_handle(&h), OXI_RESULT_INTERNAL);
        if (h != sentinel) {
            fprintf(stderr, "%s: the failed constructor wrote *out\n", ops->name);
            failures++;
        }
        /* Control: the fault is one-shot, so the next call succeeds. */
        h = sentinel;
        expect(ops->name, "after the fault", ops->new_handle(&h), 0);
        if (h == sentinel || h == NULL) {
            fprintf(stderr, "%s: the constructor after the fault wrote no handle\n", ops->name);
            failures++;
        } else {
            ops->free_handle(h);
        }
        constructors++;
    }
    int frees = 0;
    for (size_t i = 0; i < N_HANDLES; i++) {
        if (HANDLES[i].typed || i == N_HANDLES - 1) {
            HANDLES[i].free_handle(NULL);
            frees++;
        }
    }
    if (failures != 0 || constructors != 18 || frees != 10) {
        fprintf(stderr, "test_handle_constructors_and_free: %d checks failed, %d constructors, "
                "%d free functions\n", failures, constructors, frees);
        return 2;
    }
    printf("test_handle_constructors_and_free: OK (18 constructors: 10 for NULL, 255 with *out "
           "untouched; 10 free functions accept NULL)\n");
    return 0;
}
