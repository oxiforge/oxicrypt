/* The codes of oxi_secret_eq and the order of its checks.
 *
 * Each call for the order holds two faults, or a fault and two strings that
 * differ. A module that fails after the comparison needs the fault-injection
 * feature: secret_eq_release_check of the crate's unit tests covers it.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_LEN 257
#define TOO_LONG ((uintptr_t)(UINTPTR_MAX / 2) + 1)

static int failures;

static void expect(const char *when, const char *what, const uint8_t *a, const uint8_t *b,
                   uintptr_t len, int want) {
    int rc = oxi_secret_eq(a, b, len);
    if (rc != want) {
        fprintf(stderr, "%s, %s, length %ju: rc=%d, expected %d\n", when, what, (uintmax_t)len, rc,
                want);
        failures++;
    }
}

/* The refusals that come before the module state, on two strings that are
 * equal and on two that differ. */
static void refuses_bad_arguments(const char *when) {
    static const uint8_t one[4] = {1, 2, 3, 4};
    static const uint8_t same[4] = {1, 2, 3, 4};
    static const uint8_t other[4] = {1, 2, 3, 5};
    static const uint8_t *const second[2] = {same, other};
    /* Four bytes from here pass the end of the address space. */
    const uint8_t *top = (const uint8_t *)(UINTPTR_MAX - 2);
    static const uintptr_t lengths[5] = {0, 1, 4, TOO_LONG, UINTPTR_MAX};

    for (int i = 0; i < 5; i++) {
        expect(when, "a is NULL", NULL, one, lengths[i], OXI_RESULT_NULL_POINTER);
        expect(when, "b is NULL", one, NULL, lengths[i], OXI_RESULT_NULL_POINTER);
        expect(when, "both are NULL", NULL, NULL, lengths[i], OXI_RESULT_NULL_POINTER);
    }
    expect(when, "a is NULL and b wraps", NULL, top, 4, OXI_RESULT_NULL_POINTER);
    expect(when, "b is NULL and a wraps", top, NULL, 4, OXI_RESULT_NULL_POINTER);

    for (int i = 0; i < 2; i++) {
        expect(when, "too long", one, second[i], TOO_LONG, OXI_RESULT_INVALID_INPUT);
        expect(when, "far too long", one, second[i], UINTPTR_MAX, OXI_RESULT_INVALID_INPUT);
        expect(when, "a wraps", top, second[i], 4, OXI_RESULT_INVALID_INPUT);
        expect(when, "b wraps", second[i], top, 4, OXI_RESULT_INVALID_INPUT);
    }
    expect(when, "one range too long", one, one, TOO_LONG, OXI_RESULT_INVALID_INPUT);
}

/* Fills `a` and `b` with the same `len` bytes, and then one byte that differs,
 * which no answer for `len` bytes may depend on. */
static void fill(uint8_t *a, uint8_t *b, uintptr_t len) {
    for (uintptr_t i = 0; i < len; i++) {
        a[i] = b[i] = (uint8_t)(0x31 + 7 * i);
    }
    a[len] = 0x00;
    b[len] = 0xff;
}

static void compares(uintptr_t len) {
    uint8_t a[MAX_LEN + 1], b[MAX_LEN + 1], a_was[MAX_LEN + 1], b_was[MAX_LEN + 1];
    const char *when = "after oxi_init";

    fill(a, b, len);
    expect(when, "equal", a, b, len, OXI_RESULT_OK);
    expect(when, "one range", a, a, len, OXI_RESULT_OK);
    expect(when, "empty", a, b, 0, OXI_RESULT_OK);

    for (uintptr_t at = 0; at < len; at++) {
        static const uint8_t changes[3] = {0x01, 0x80, 0xff};
        for (int c = 0; c < 3; c++) {
            char what[48];
            fill(a, b, len);
            b[at] ^= changes[c];
            memcpy(a_was, a, len + 1);
            memcpy(b_was, b, len + 1);
            snprintf(what, sizeof what, "byte %ju changed by %#x", (uintmax_t)at, changes[c]);
            expect(when, what, a, b, len, OXI_RESULT_TAG_MISMATCH);
            expect(when, what, b, a, len, OXI_RESULT_TAG_MISMATCH);
            expect(when, "empty beside a change", a, b, 0, OXI_RESULT_OK);
            if (memcmp(a, a_was, len + 1) != 0 || memcmp(b, b_was, len + 1) != 0) {
                fprintf(stderr, "length %ju: a call wrote to its input\n", (uintmax_t)len);
                failures++;
            }
        }
    }
}

int main(void) {
    static const uint8_t one[4] = {1, 2, 3, 4};
    static const uint8_t same[4] = {1, 2, 3, 4};
    static const uint8_t other[4] = {1, 2, 3, 5};
    static const uint8_t repeated[5] = {9, 9, 9, 9, 9};

    refuses_bad_arguments("before oxi_init");
    expect("before oxi_init", "equal", one, same, 4, OXI_RESULT_NOT_OPERATIONAL);
    expect("before oxi_init", "different", one, other, 4, OXI_RESULT_NOT_OPERATIONAL);
    expect("before oxi_init", "one range", one, one, 4, OXI_RESULT_NOT_OPERATIONAL);
    expect("before oxi_init", "empty", one, other, 0, OXI_RESULT_NOT_OPERATIONAL);

    int rc = oxi_init(0);
    if (rc != 0) {
        fprintf(stderr, "oxi_init(0) rc=%d\n", rc);
        return 1;
    }
    refuses_bad_arguments("after oxi_init");

    expect("after oxi_init", "overlapping, equal", repeated, repeated + 1, 4, OXI_RESULT_OK);
    expect("after oxi_init", "overlapping, different", one, one + 1, 3, OXI_RESULT_TAG_MISMATCH);

    compares(1);
    compares(32);
    compares(64);
    /* On both sides of what one byte counts. */
    compares(255);
    compares(256);
    compares(257);

    if (failures != 0) {
        fprintf(stderr, "test_secret_eq_codes: %d check(s) failed\n", failures);
        return 2;
    }
    printf("test_secret_eq_codes: OK\n");
    return 0;
}
