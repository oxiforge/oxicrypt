/* The implementation list: oxi_implementation_count and
 * oxi_implementation_info.
 *
 * Before oxi_init the count is readable, above zero, and oxi_implementation_info checks,
 * in this order, a NULL pointer (NullPointer = 10), an index not below the
 * count (InvalidInput = 5) and the module state (NotOperational = 1). None
 * of these writes to a target, which sentinels show. After oxi_init(0) every
 * index below the count is described, each operation runs exactly one of its
 * implementations, and that one is the portable one, because oxi_init
 * selects acceleration off.
 *
 * The count is read from the library, and no number is written here.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define STATUS_SENTINEL (-77)
#define STATUS_SELECTED 2

static const char SENTINEL[] = "sentinel";

static int failures;

/* Calls the function with the targets `mask` names (1 algorithm, 2 name,
 * 4 status) replaced by NULL, and requires `want` with nothing written. */
static void refuses(const char *when, uintptr_t index, int mask, int want) {
    const char *algorithm = SENTINEL;
    const char *name = SENTINEL;
    int status = STATUS_SENTINEL;
    int rc = oxi_implementation_info(index, (mask & 1) ? NULL : &algorithm,
                                     (mask & 2) ? NULL : &name, (mask & 4) ? NULL : &status);
    if (rc != want) {
        fprintf(stderr, "%s: index %ju, NULL mask %d: rc=%d, expected %d\n", when,
                (uintmax_t)index, mask, rc, want);
        failures++;
    }
    if (algorithm != SENTINEL || name != SENTINEL || status != STATUS_SENTINEL) {
        fprintf(stderr, "%s: index %ju, NULL mask %d: a refused call wrote to a target\n", when,
                (uintmax_t)index, mask);
        failures++;
    }
}

/* The refusals that do not depend on the module state. */
static void refuses_bad_arguments(const char *when, uintptr_t count) {
    for (int mask = 1; mask < 8; mask++) {
        refuses(when, 0, mask, OXI_RESULT_NULL_POINTER);
        refuses(when, count, mask, OXI_RESULT_NULL_POINTER);
    }
    refuses(when, count, 0, OXI_RESULT_INVALID_INPUT);
    refuses(when, SIZE_MAX, 0, OXI_RESULT_INVALID_INPUT);
}

int main(void) {
    uintptr_t count = oxi_implementation_count();
    if (count == 0) {
        fprintf(stderr, "no implementation is listed\n");
        failures++;
    }
    refuses_bad_arguments("before oxi_init", count);
    for (uintptr_t i = 0; i < count; i++) {
        refuses("before oxi_init", i, 0, OXI_RESULT_NOT_OPERATIONAL);
    }

    int rc = oxi_init(0);
    if (rc != 0) {
        fprintf(stderr, "oxi_init(0) rc=%d\n", rc);
        return 1;
    }
    if (oxi_implementation_count() != count) {
        fprintf(stderr, "the count changed at oxi_init\n");
        failures++;
    }
    refuses_bad_arguments("after oxi_init", count);

    const char *operation = "";
    int selected = 1;
    for (uintptr_t i = 0; i < count; i++) {
        const char *algorithm = NULL;
        const char *name = NULL;
        int status = STATUS_SENTINEL;
        rc = oxi_implementation_info(i, &algorithm, &name, &status);
        if (rc != 0 || algorithm == NULL || name == NULL) {
            fprintf(stderr, "index %ju: rc=%d or a null name\n", (uintmax_t)i, rc);
            return 2;
        }
        if (algorithm[0] == 0 || name[0] == 0 || status < 0 || status > STATUS_SELECTED) {
            fprintf(stderr, "index %ju: \"%s\", \"%s\", status %d\n", (uintmax_t)i, algorithm, name,
                    status);
            failures++;
        }
        if (strcmp(algorithm, operation) != 0) {
            if (selected != 1) {
                fprintf(stderr, "%s: %d entries of status 2, expected 1\n", operation, selected);
                failures++;
            }
            operation = algorithm;
            selected = 0;
        }
        if (status == STATUS_SELECTED) {
            selected++;
            if (strcmp(name, "portable") != 0) {
                fprintf(stderr, "%s: %s runs with acceleration off\n", algorithm, name);
                failures++;
            }
        }
    }
    if (selected != 1) {
        fprintf(stderr, "%s: %d entries of status 2, expected 1\n", operation, selected);
        failures++;
    }

    if (failures != 0) {
        fprintf(stderr, "test_implementation_info: %d check(s) failed\n", failures);
        return 3;
    }
    printf("test_implementation_info: OK (%ju listed)\n", (uintmax_t)count);
    return 0;
}
