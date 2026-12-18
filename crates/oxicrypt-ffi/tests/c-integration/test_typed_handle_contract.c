/* The typed DRBG functions refuse what their OxiDrbg counterparts refuse,
 * with the same codes, in the same order.
 *
 * Runs against a library built with the fault-injection feature, which can
 * make a draw fail as an entropy failure does. Each of the 27 typed
 * _instantiate_from_module, _reseed_from_module and _generate functions is
 * one row, printed as row=<name>, where <name> is the symbol the dynamic
 * linker gives the address the row's call went through, so a row that
 * reaches another DRBG's function prints that function's name; the
 * Makefile compares the rows with the functions oxicrypt.h declares. Each row is called with each refusal
 * below, and so is its OxiDrbg counterpart, oxi_drbg_instantiate,
 * oxi_drbg_reseed or oxi_drbg_generate on an OxiDrbg of the same DRBG, and
 * both must return the code shown:
 *
 *   - a NULL handle, and a NULL output whatever its length: 10;
 *   - a NULL optional input with a non-zero length, a length above
 *     SIZE_MAX / 2, a range that passes the end of the address space, an
 *     output that overlaps the additional input, and an output or input
 *     that overlaps the handle: 5;
 *   - an input one byte over the DRBG's limit, on a handle never
 *     instantiated: 5.
 *
 * Faults made together return the earlier step's code:
 *
 *   - in the parent, an input refusal on a handle never instantiated
 *     returns 5 or 10, not 8;
 *   - in a child that never initialised the module, a handle never
 *     instantiated and an over-long input return 1, and a NULL input with
 *     a length or a NULL output returns its pointer code, not 1;
 *   - in a child that initialised the module under profile 1 (CNSA 2.0),
 *     for the four DRBGs it does not admit, the same calls return 6, and
 *     the pointer refusals return their pointer code, not 6;
 *   - in a child of the parent whose module then entered its error state,
 *     handles instantiated by the parent return 1, not 5.
 *
 * A child of the parent also passes each inherited handle a
 * personalization string one byte over its limit: the call returns 5 and
 * the handle is still refused with 5, so it was not taken over.
 */

#define _GNU_SOURCE
#include "drbg_handles.h"
#include "oxicrypt-test.h"
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define N_KINDS 9
#define HUGE_LEN ((uintptr_t)(SIZE_MAX / 2 + 1))
#define WRAP_PTR ((uint8_t *)(UINTPTR_MAX - 15))
#define WRAP_LEN 32

static const char *const PREFIX[N_KINDS] = {
    "oxi_hmac_drbg_sha256", "oxi_hmac_drbg_sha384", "oxi_hmac_drbg_sha512",
    "oxi_hash_drbg_sha256", "oxi_hash_drbg_sha384", "oxi_hash_drbg_sha512",
    "oxi_ctr_drbg_aes128",  "oxi_ctr_drbg_aes192",  "oxi_ctr_drbg_aes256",
};
static const char *const GENERATE[N_KINDS] = {
    "generate", "generate", "generate", "generate", "generate",
    "generate", "generate_df", "generate_df", "generate_df",
};
/* The DRBGs profile 1, CNSA 2.0, does not admit. */
static const int CNSA2_REFUSES[N_KINDS] = {1, 0, 0, 1, 0, 0, 1, 1, 0};

static uint8_t buf[64];
static uint8_t long_input[LONGEST_INPUT];
static int failures;

/* The typed call returned `typed_rc` and its OxiDrbg counterpart `rbg_rc`;
 * both must be `want`. */
static void both(const char *fn, const char *check, int typed_rc, int rbg_rc, int want) {
    if (typed_rc != want || rbg_rc != want) {
        fprintf(stderr, "%s, %s: typed %d, OxiDrbg %d, expected %d\n", fn, check, typed_rc,
                rbg_rc, want);
        failures++;
    }
}

static void *fresh(const handle_ops *ops) {
    void *h = NULL;
    if (ops->new_handle(&h) != 0) {
        fprintf(stderr, "%s: construction failed\n", ops->name);
        failures++;
    }
    return h;
}

static void *instantiated(const handle_ops *ops) {
    void *h = fresh(ops);
    if (h != NULL && ops->instantiate(h, NULL, 0) != 0) {
        fprintf(stderr, "%s: instantiate failed\n", ops->name);
        failures++;
    }
    return h;
}

/* The refusals at step 1, on handles of either state, which must precede
 * every later step. */
static void pointer_refusals(int k, void *t, void *r, const char *state) {
    const handle_ops *T = &HANDLES[k], *R = &HANDLES[k + N_KINDS];
    char fn[96], check[96];

    snprintf(fn, sizeof fn, "%s_instantiate_from_module", PREFIX[k]);
    snprintf(check, sizeof check, "%s: NULL handle", state);
    both(fn, check, T->instantiate(NULL, NULL, 0), R->instantiate(NULL, NULL, 0), 10);
    snprintf(check, sizeof check, "%s: NULL perso, length 1", state);
    both(fn, check, T->instantiate(t, NULL, 1), R->instantiate(r, NULL, 1), 5);
    snprintf(check, sizeof check, "%s: huge perso length", state);
    both(fn, check, T->instantiate(t, buf, HUGE_LEN), R->instantiate(r, buf, HUGE_LEN), 5);
    snprintf(check, sizeof check, "%s: perso past the end of the address space", state);
    both(fn, check, T->instantiate(t, WRAP_PTR, WRAP_LEN), R->instantiate(r, WRAP_PTR, WRAP_LEN),
         5);
    snprintf(check, sizeof check, "%s: perso overlaps the handle", state);
    both(fn, check, T->instantiate(t, (const uint8_t *)t, 1),
         R->instantiate(r, (const uint8_t *)r, 1), 5);

    snprintf(fn, sizeof fn, "%s_reseed_from_module", PREFIX[k]);
    snprintf(check, sizeof check, "%s: NULL handle", state);
    both(fn, check, T->reseed(NULL, NULL, 0), R->reseed(NULL, NULL, 0), 10);
    snprintf(check, sizeof check, "%s: NULL additional, length 1", state);
    both(fn, check, T->reseed(t, NULL, 1), R->reseed(r, NULL, 1), 5);
    snprintf(check, sizeof check, "%s: huge additional length", state);
    both(fn, check, T->reseed(t, buf, HUGE_LEN), R->reseed(r, buf, HUGE_LEN), 5);
    snprintf(check, sizeof check, "%s: additional past the end of the address space", state);
    both(fn, check, T->reseed(t, WRAP_PTR, WRAP_LEN), R->reseed(r, WRAP_PTR, WRAP_LEN), 5);
    snprintf(check, sizeof check, "%s: additional overlaps the handle", state);
    both(fn, check, T->reseed(t, (const uint8_t *)t, 1), R->reseed(r, (const uint8_t *)r, 1), 5);

    snprintf(fn, sizeof fn, "%s_%s", PREFIX[k], GENERATE[k]);
    uint8_t *o = buf, *a = buf + 32;
    snprintf(check, sizeof check, "%s: NULL handle", state);
    both(fn, check, T->generate(NULL, NULL, 0, o, 16), R->generate(NULL, NULL, 0, o, 16), 10);
    snprintf(check, sizeof check, "%s: NULL out, length 16", state);
    both(fn, check, T->generate(t, NULL, 0, NULL, 16), R->generate(r, NULL, 0, NULL, 16), 10);
    snprintf(check, sizeof check, "%s: NULL out, length 0", state);
    both(fn, check, T->generate(t, NULL, 0, NULL, 0), R->generate(r, NULL, 0, NULL, 0), 10);
    snprintf(check, sizeof check, "%s: NULL out and over-long additional", state);
    both(fn, check, T->generate(t, long_input, T->max_additional + 1, NULL, 16),
         R->generate(r, long_input, R->max_additional + 1, NULL, 16), 10);
    snprintf(check, sizeof check, "%s: NULL additional, length 1", state);
    both(fn, check, T->generate(t, NULL, 1, o, 16), R->generate(r, NULL, 1, o, 16), 5);
    snprintf(check, sizeof check, "%s: huge additional length", state);
    both(fn, check, T->generate(t, a, HUGE_LEN, o, 16), R->generate(r, a, HUGE_LEN, o, 16), 5);
    snprintf(check, sizeof check, "%s: huge out length", state);
    both(fn, check, T->generate(t, NULL, 0, o, HUGE_LEN), R->generate(r, NULL, 0, o, HUGE_LEN),
         5);
    snprintf(check, sizeof check, "%s: out past the end of the address space", state);
    both(fn, check, T->generate(t, NULL, 0, WRAP_PTR, WRAP_LEN),
         R->generate(r, NULL, 0, WRAP_PTR, WRAP_LEN), 5);
    snprintf(check, sizeof check, "%s: additional past the end of the address space", state);
    both(fn, check, T->generate(t, WRAP_PTR, WRAP_LEN, o, 16),
         R->generate(r, WRAP_PTR, WRAP_LEN, o, 16), 5);
    snprintf(check, sizeof check, "%s: out overlaps additional", state);
    both(fn, check, T->generate(t, o, 16, o + 8, 16), R->generate(r, o, 16, o + 8, 16), 5);
    snprintf(check, sizeof check, "%s: out overlaps the handle", state);
    both(fn, check, T->generate(t, NULL, 0, (uint8_t *)t, 1),
         R->generate(r, NULL, 0, (uint8_t *)r, 1), 5);
    snprintf(check, sizeof check, "%s: additional overlaps the handle", state);
    both(fn, check, T->generate(t, (const uint8_t *)t, 1, o, 16),
         R->generate(r, (const uint8_t *)r, 1, o, 16), 5);
}

/* Every call on a handle never instantiated, after step 1, returns
 * `want`: 5 for an over-long input and 8 otherwise in an operational
 * module, or the module's own refusal, 1 or 6, for both. */
static void uninstantiated_calls(int k, void *t, void *r, const char *state, int want_long,
                                 int want_plain) {
    const handle_ops *T = &HANDLES[k], *R = &HANDLES[k + N_KINDS];
    char fn[96], check[96];
    uint8_t out[16];
    snprintf(fn, sizeof fn, "%s_instantiate_from_module", PREFIX[k]);
    snprintf(check, sizeof check, "%s: over-long perso", state);
    both(fn, check, T->instantiate(t, long_input, T->max_perso + 1),
         R->instantiate(r, long_input, R->max_perso + 1), want_long);
    snprintf(fn, sizeof fn, "%s_reseed_from_module", PREFIX[k]);
    snprintf(check, sizeof check, "%s: over-long additional, never instantiated", state);
    both(fn, check, T->reseed(t, long_input, T->max_additional + 1),
         R->reseed(r, long_input, R->max_additional + 1), want_long);
    snprintf(check, sizeof check, "%s: never instantiated", state);
    both(fn, check, T->reseed(t, NULL, 0), R->reseed(r, NULL, 0), want_plain);
    snprintf(fn, sizeof fn, "%s_%s", PREFIX[k], GENERATE[k]);
    snprintf(check, sizeof check, "%s: over-long additional, never instantiated", state);
    both(fn, check, T->generate(t, long_input, T->max_additional + 1, out, sizeof out),
         R->generate(r, long_input, R->max_additional + 1, out, sizeof out), want_long);
    snprintf(check, sizeof check, "%s: never instantiated", state);
    both(fn, check, T->generate(t, NULL, 0, out, sizeof out),
         R->generate(r, NULL, 0, out, sizeof out), want_plain);
}

/* A child that never initialised the module: not operational. */
static int poweroff_child(void) {
    for (int k = 0; k < N_KINDS; k++) {
        void *t = fresh(&HANDLES[k]), *r = fresh(&HANDLES[k + N_KINDS]);
        pointer_refusals(k, t, r, "module not initialised");
        uninstantiated_calls(k, t, r, "module not initialised", 1, 1);
        HANDLES[k].free_handle(t);
        HANDLES[k + N_KINDS].free_handle(r);
    }
    return failures != 0;
}

/* A child under profile 1, CNSA 2.0. */
static int cnsa2_child(void) {
    if (oxi_init(1) != 0 || oxi_active_profile() != 1) {
        fprintf(stderr, "profile 1: oxi_init did not activate it\n");
        return 1;
    }
    int refused = 0;
    for (int k = 0; k < N_KINDS; k++) {
        if (!CNSA2_REFUSES[k]) {
            continue;
        }
        void *t = fresh(&HANDLES[k]), *r = fresh(&HANDLES[k + N_KINDS]);
        pointer_refusals(k, t, r, "profile 1");
        uninstantiated_calls(k, t, r, "profile 1", 6, 6);
        HANDLES[k].free_handle(t);
        HANDLES[k + N_KINDS].free_handle(r);
        refused++;
    }
    if (refused != 4) {
        fprintf(stderr, "profile 1: %d DRBGs checked, expected 4\n", refused);
        return 1;
    }
    return failures != 0;
}

/* A child that inherited handles the parent instantiated. A personalization
 * string one byte too long is refused before the handle is taken over;
 * then the module enters its error state, and the inherited handles return
 * 1 where they returned 5. */
static int inherited_child(void *const *t, void *const *r) {
    uint8_t out[16];
    for (int k = 0; k < N_KINDS; k++) {
        const handle_ops *T = &HANDLES[k], *R = &HANDLES[k + N_KINDS];
        char fn[96];
        snprintf(fn, sizeof fn, "%s_instantiate_from_module", PREFIX[k]);
        both(fn, "inherited: over-long perso", T->instantiate(t[k], long_input, T->max_perso + 1),
             R->instantiate(r[k], long_input, R->max_perso + 1), 5);
        snprintf(fn, sizeof fn, "%s_%s", PREFIX[k], GENERATE[k]);
        both(fn, "inherited, after an over-long perso", T->generate(t[k], NULL, 0, out, 16),
             R->generate(r[k], NULL, 0, out, 16), 5);
        snprintf(fn, sizeof fn, "%s_reseed_from_module", PREFIX[k]);
        both(fn, "inherited", T->reseed(t[k], NULL, 0), R->reseed(r[k], NULL, 0), 5);
    }
    /* Put the module in its error state through a draw of this child. */
    void *probe = fresh(&HANDLES[0]);
    oxi_test_fail_next_draw_entropy(0);
    if (HANDLES[0].instantiate(probe, NULL, 0) != OXI_RESULT_ENTROPY_UNAVAILABLE ||
        oxi_is_operational()) {
        fprintf(stderr, "inherited child: the module did not enter its error state\n");
        return 1;
    }
    HANDLES[0].free_handle(probe);
    for (int k = 0; k < N_KINDS; k++) {
        const handle_ops *T = &HANDLES[k], *R = &HANDLES[k + N_KINDS];
        char fn[96];
        snprintf(fn, sizeof fn, "%s_instantiate_from_module", PREFIX[k]);
        both(fn, "inherited, not operational", T->instantiate(t[k], NULL, 0),
             R->instantiate(r[k], NULL, 0), 1);
        snprintf(fn, sizeof fn, "%s_reseed_from_module", PREFIX[k]);
        both(fn, "inherited, not operational", T->reseed(t[k], NULL, 0), R->reseed(r[k], NULL, 0),
             1);
        snprintf(fn, sizeof fn, "%s_%s", PREFIX[k], GENERATE[k]);
        both(fn, "inherited, not operational", T->generate(t[k], NULL, 0, out, 16),
             R->generate(r[k], NULL, 0, out, 16), 1);
    }
    return failures != 0;
}

/* Prints row=<name> for the library function the last wrapper call reached,
 * as the dynamic linker names its address, or a row no header function
 * matches when the call recorded nothing or the address has no name. */
static void print_row(int k, const char *op) {
    Dl_info info;
    void *addr = NULL;
    if (drbg_last_called != NULL) {
        memcpy(&addr, &drbg_last_called, sizeof addr);
    }
    if (addr == NULL || dladdr(addr, &info) == 0 || info.dli_sname == NULL) {
        printf("row=unresolved_%s_%s\n", PREFIX[k], op);
        return;
    }
    printf("row=%s\n", info.dli_sname);
}

static void in_child(const char *what, int (*body)(void *const *, void *const *),
                     void *const *t, void *const *r) {
    pid_t pid = fork();
    if (pid == 0) {
        _exit(body(t, r));
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s child failed\n", what);
        failures++;
    }
}

static int poweroff_body(void *const *t, void *const *r) {
    (void)t;
    (void)r;
    return poweroff_child();
}

static int cnsa2_body(void *const *t, void *const *r) {
    (void)t;
    (void)r;
    return cnsa2_child();
}

int main(void) {
    memset(buf, 0x5A, sizeof(buf));
    memset(long_input, 0x3C, sizeof(long_input));
    in_child("module not initialised", poweroff_body, NULL, NULL);
    in_child("profile 1", cnsa2_body, NULL, NULL);
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    void *t[N_KINDS], *r[N_KINDS];
    int enumerated = 0;
    for (int k = 0; k < N_KINDS; k++) {
        void *tu = fresh(&HANDLES[k]), *ru = fresh(&HANDLES[k + N_KINDS]);
        pointer_refusals(k, tu, ru, "never instantiated");
        uninstantiated_calls(k, tu, ru, "never instantiated", 5, 8);
        HANDLES[k].free_handle(tu);
        HANDLES[k + N_KINDS].free_handle(ru);
        t[k] = instantiated(&HANDLES[k]);
        r[k] = instantiated(&HANDLES[k + N_KINDS]);
        pointer_refusals(k, t[k], r[k], "instantiated");
        /* Control: the same calls without a fault succeed. */
        uint8_t out[16];
        char fn[96];
        snprintf(fn, sizeof fn, "%s_%s", PREFIX[k], GENERATE[k]);
        both(fn, "control", HANDLES[k].generate(t[k], buf + 32, 16, out, 16),
             HANDLES[k + N_KINDS].generate(r[k], buf + 32, 16, out, 16), 0);
        /* Each row is named by the library symbol its call reached. A NULL
         * handle is refused before any other check. */
        drbg_last_called = NULL;
        HANDLES[k].instantiate(NULL, NULL, 0);
        print_row(k, "instantiate");
        drbg_last_called = NULL;
        HANDLES[k].reseed(NULL, NULL, 0);
        print_row(k, "reseed");
        drbg_last_called = NULL;
        HANDLES[k].generate(NULL, NULL, 0, out, sizeof out);
        print_row(k, "generate");
        enumerated += 3;
    }
    fflush(stdout);
    in_child("inherited handles", inherited_child, t, r);
    for (int k = 0; k < N_KINDS; k++) {
        HANDLES[k].free_handle(t[k]);
        HANDLES[k + N_KINDS].free_handle(r[k]);
    }
    if (failures != 0) {
        fprintf(stderr, "test_typed_handle_contract: %d checks failed\n", failures);
        return 2;
    }
    printf("test_typed_handle_contract: OK enumerated=%d\n", enumerated);
    return 0;
}
