/* The order in which every digest, HMAC and SHAKE function that returns int
 * checks its call, as oxicrypt.h states it in the contract of the hash
 * family: 1 the pointers, NULL for a required one first, 2 the module state,
 * 3 the profile, 4 a handle that another process held at a fork, then a
 * handle in use, 5 the arguments and the state of the message, and for a
 * verification 6 its answer, 22 for a MAC that does not verify.
 *
 * Runs against a library built with the fault-injection feature.
 *
 * Each function has a list of the faults a call to it can carry. A fault is
 * one wrong argument, or one wrong state of the handle, with the code it
 * returns alone. Each is made alone, and then every two faults of one
 * function are made together in one call, which must return the code of the
 * one checked first, when they are
 *
 *   - of two different steps, or
 *   - of one step, with two codes that the step returns in a stated order.
 *
 * The module state and the profile are faults of the process: every call in
 * a child process that has one carries it, alone and beside each other fault.
 *
 * Two faults cannot be made together when both are the value of one
 * argument. The test prints each such pair with its reason. Where one handle
 * carries both faults all the same, that handle is a fault of its own: held
 * and finalized, held and squeezing, or held and of another type. Pairs
 * whose codes are equal show no order; the test makes them and prints them
 * too. Not made at all:
 *
 *   - the profile with a fault of an update, a finalize, a squeeze or a
 *     verification on a handle: a handle exists only for an algorithm the
 *     profile permits, and these functions do not read the profile;
 *   - a handle held here with one held by another process: one word of the
 *     handle holds either;
 *   - a finalized SHAKE handle: a squeeze leaves one only when the module
 *     fails during the call, and every later call then returns 1;
 *   - a handle pointer that is neither NULL nor a live handle: the caller's
 *     contract excludes it;
 *   - a message past its length bound: it is longer than 2^61 - 65 bytes,
 *     which no buffer holds, and the caller's contract excludes a length
 *     longer than the buffer. The Rust tests of the library preset the
 *     message length of a handle to reach it;
 *   - 255, which needs an allocation to fail, and the 1 of the release
 *     check, which needs the module to fail during the call.
 *
 * On every refusal the outputs, filled beforehand, must be unchanged.
 *
 * The profile belongs to the process and the error state is permanent, so
 * the calls run in four child processes: an operational module and a failed
 * one, each under the unrestricted profile and under CNSA 1.0, which permits
 * SHA-384 and HMAC-SHA-384 alone of the family. The first child prints
 * row=<name> for each function; the Makefile compares the names with the
 * functions oxicrypt.h declares. EXPECTED holds how many pairs each child
 * makes and how many it does not, so a fault dropped from a function and a
 * pair wrongly held to share an argument both fail the test.
 */

#define _GNU_SOURCE

#include "hash_family.h"
#include "oxicrypt-test.h"
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME "test_hash_order_of_checks"
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define SENTINEL 0xA5

#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)
/* A range of 8 or more bytes from here ends past the top of the address
 * space. */
#define WRAP_PTR ((uint8_t *)(uintptr_t)(UINTPTR_MAX - 3))

#define KEY_MAX 65536
/* A key and a SHAKE output, each one byte past its limit. */
static const uint8_t long_key_bytes[KEY_MAX + 1];
static uint8_t long_out[MAX_SHAKE + 1];

/* Every output of a call, and every input placed over one. */
static union {
    uint8_t b[256];
    void *p[256 / sizeof(void *)];
} outputs;
#define OUT (outputs.b)
#define OUT_SLOT ((void **)(outputs.b + 240))

/* What a handle carries. FOREIGN handles are of the next type. */
enum { LIVE, HELD, FINALIZED, HELD_FINALIZED, SQUEEZING, HELD_SQUEEZING, OWN_KINDS };
static void *handles[TYPES][OWN_KINDS];
/* Held by the parent at the fork. */
static void *parent_held[TYPES];

static const uint8_t DATA[32] = {0xd1, 0x5f, 0x98, 0xf2};

/* The MAC a verification of valid arguments expects, and one that differs in
 * its first byte. */
static uint8_t right_mac[64], wrong_mac[64];

/* The arguments of one call, of any function. A function ignores those it
 * does not take. */
typedef struct {
    int type;
    const uint8_t *key;
    uintptr_t key_len;
    void *handle;
    const uint8_t *data;
    uintptr_t data_len;
    uint8_t *out;
    uintptr_t cap;
    void **slot;
    const uint8_t *mac;
    uintptr_t mac_len;
} Args;

/* What a fault fixes in a call. Two faults that fix one thing differently
 * cannot be in one call. */
enum {
    F_KEY = 1 << 0,
    F_KEY_LEN = 1 << 1,
    F_HANDLE = 1 << 2,
    F_DATA = 1 << 3,
    F_DATA_LEN = 1 << 4,
    F_OUT = 1 << 5,
    F_CAP = 1 << 6,
    F_SLOT = 1 << 7,
    F_MAC = 1 << 8,
    F_MAC_LEN = 1 << 9,
};

static const struct {
    unsigned field;
    const char *reason;
} REASONS[] = {
    {F_KEY, "both are the key pointer"},
    {F_KEY_LEN, "both are key_len"},
    {F_HANDLE, "both are the handle"},
    {F_DATA, "both are the data pointer"},
    {F_DATA_LEN, "both are data_len"},
    {F_OUT, "both are the output pointer"},
    {F_CAP, "both are out_len or out_cap"},
    {F_SLOT, "both are the out of a constructor"},
    {F_MAC, "both are the received MAC"},
    {F_MAC_LEN, "both are mac_len"},
};

/* Where a check stands: ten times its step, plus its place in the step. */
typedef struct {
    const char *name;
    int place;
    int code;
    unsigned fixes;
    /* Run before the other fault of a pair, which may then replace a
     * pointer this one only chose to make room. */
    int first;
    void (*apply)(Args *);
} Fault;

#define STEP(f) ((f)->place / 10)

#define NUL OXI_RESULT_NULL_POINTER
#define INV OXI_RESULT_INVALID_INPUT
#define BUSY OXI_RESULT_BUSY

#define FAULT_(id, text, place, code, fixes, first, body)                                \
    static void apply_##id(Args *a) { body; }                                            \
    static const Fault id = {text, place, code, fixes, first, apply_##id};
#define FAULT(id, text, place, code, fixes, body) FAULT_(id, text, place, code, fixes, 0, body)

/* Step 1, NULL for a required pointer. */
FAULT(null_key, "NULL key", 10, NUL, F_KEY, a->key = NULL)
FAULT(null_key_empty, "NULL key, key_len 0", 10, NUL, F_KEY | F_KEY_LEN,
      (a->key = NULL, a->key_len = 0))
FAULT(null_handle, "NULL handle", 10, NUL, F_HANDLE, a->handle = NULL)
FAULT(null_out, "NULL output", 10, NUL, F_OUT, a->out = NULL)
FAULT(null_out_empty, "NULL output, length 0", 10, NUL, F_OUT | F_CAP,
      (a->out = NULL, a->cap = 0))
FAULT(null_slot, "NULL out", 10, NUL, F_SLOT, a->slot = NULL)
FAULT(null_mac, "NULL mac", 10, NUL, F_MAC, a->mac = NULL)
FAULT(null_mac_empty, "NULL mac, mac_len 0", 10, NUL, F_MAC | F_MAC_LEN,
      (a->mac = NULL, a->mac_len = 0))

/* Step 1, the rest. */
FAULT(huge_key_len, "key_len above SIZE_MAX / 2", 11, INV, F_KEY_LEN, a->key_len = TOO_LONG)
FAULT(wrapping_key, "key past the address space", 11, INV, F_KEY, a->key = WRAP_PTR)
FAULT(null_data, "NULL data with a length", 11, INV, F_DATA, a->data = NULL)
FAULT(huge_data_len, "data_len above SIZE_MAX / 2", 11, INV, F_DATA_LEN, a->data_len = TOO_LONG)
FAULT(wrapping_data, "data past the address space", 11, INV, F_DATA, a->data = WRAP_PTR)
FAULT(wrapping_out, "output past the address space", 11, INV, F_OUT, a->out = WRAP_PTR)
FAULT(huge_cap, "output length above SIZE_MAX / 2", 11, INV, F_CAP, a->cap = TOO_LONG)
FAULT(wrapping_slot, "out past the address space", 11, INV, F_SLOT, a->slot = (void **)WRAP_PTR)
FAULT(out_over_data, "output over data", 11, INV, F_DATA | F_OUT, (a->data = OUT, a->out = OUT))
FAULT(out_over_key, "output over key", 11, INV, F_KEY | F_OUT, (a->key = OUT, a->out = OUT))
FAULT(slot_over_key, "out over key", 11, INV, F_KEY | F_SLOT,
      (a->key = (uint8_t *)OUT_SLOT - 16, a->slot = OUT_SLOT))
FAULT(data_over_handle, "data over the handle", 11, INV, F_DATA | F_HANDLE, a->data = a->handle)
FAULT(out_over_handle, "output over the handle", 11, INV, F_OUT | F_HANDLE, a->out = a->handle)
FAULT(wrapping_mac, "mac past the address space", 11, INV, F_MAC, a->mac = WRAP_PTR)
FAULT(huge_mac_len, "mac_len above SIZE_MAX / 2", 11, INV, F_MAC_LEN, a->mac_len = TOO_LONG)
FAULT(mac_over_handle, "mac over the handle", 11, INV, F_MAC | F_HANDLE, a->mac = a->handle)
FAULT(foreign, "handle of another type", 11, INV, F_HANDLE,
      a->handle = handles[(a->type + 1) % TYPES][LIVE])
FAULT(foreign_held, "handle of another type, in use", 11, INV, F_HANDLE,
      a->handle = handles[(a->type + 1) % TYPES][HELD])

/* Step 4. */
FAULT(held_at_fork, "handle held across a fork", 40, INV, F_HANDLE,
      a->handle = parent_held[a->type])
FAULT(held, "handle in use", 41, BUSY, F_HANDLE, a->handle = handles[a->type][HELD])
FAULT(held_finalized, "finalized handle in use", 41, BUSY, F_HANDLE,
      a->handle = handles[a->type][HELD_FINALIZED])
FAULT(held_squeezing, "squeezing handle in use", 41, BUSY, F_HANDLE,
      a->handle = handles[a->type][HELD_SQUEEZING])

/* Step 5. A length past its limit is given with a buffer of that length. */
FAULT(short_key, "13-byte key", 50, INV, F_KEY_LEN, a->key_len = 13)
FAULT_(long_key, "65,537-byte key", 50, INV, F_KEY_LEN, 1,
       (a->key_len = sizeof(long_key_bytes), a->key = long_key_bytes))
FAULT(finalized, "finalized handle", 50, INV, F_HANDLE, a->handle = handles[a->type][FINALIZED])
FAULT(squeezing, "squeezing handle", 50, INV, F_HANDLE, a->handle = handles[a->type][SQUEEZING])
FAULT(short_cap, "out_cap one byte short", 51, OXI_RESULT_BUFFER_TOO_SMALL, F_CAP, a->cap--)
FAULT_(long_request, "65,537-byte SHAKE output", 51, OXI_RESULT_OUTPUT_TOO_LONG, F_CAP, 1,
       (a->cap = sizeof(long_out), a->out = long_out))
FAULT(short_mac_len, "mac_len one byte short", 51, INV, F_MAC_LEN, a->mac_len--)

/* Step 6. */
FAULT(other_mac, "wrong mac", 60, OXI_RESULT_TAG_MISMATCH, F_MAC, a->mac = wrong_mac)

/* One function: a one-shot function or a constructor of `a`, or a function
 * of its handle type, in that order. */
enum { ONE_SHOT, VERIFY_ONE_SHOT, NEW, UPDATE, OUTPUT, VERIFY };
typedef struct {
    int form;
    const algorithm *a;
} Function;

static const char *function_name(Function f) {
    switch (f.form) {
    case ONE_SHOT:
        return f.a->name;
    case VERIFY_ONE_SHOT:
        return f.a->verify_name;
    case NEW:
        return f.a->new_name;
    case UPDATE:
        return OPS[f.a->type].update_name;
    case VERIFY:
        return "oxi_hmac_verify";
    default:
        return OPS[f.a->type].output_name;
    }
}

static int call(Function f, const Args *x) {
    switch (f.form) {
    case ONE_SHOT:
        return f.a->one_shot(x->key, x->key_len, x->data, x->data_len, x->out, x->cap);
    case VERIFY_ONE_SHOT:
        return f.a->verify(x->key, x->key_len, x->data, x->data_len, x->mac);
    case NEW:
        return f.a->new_handle(x->key, x->key_len, x->slot);
    case UPDATE:
        return OPS[f.a->type].update(x->handle, x->data, x->data_len);
    case VERIFY:
        return oxi_hmac_verify(x->handle, x->mac, x->mac_len);
    default:
        return OPS[f.a->type].output(x->handle, x->out, x->cap);
    }
}

#define MAX_FAULTS 24
#define ADD(...)                                                                         \
    do {                                                                                 \
        const Fault *const list_[] = {__VA_ARGS__};                                      \
        for (size_t i_ = 0; i_ < COUNT(list_); i_++) {                                   \
            to[n++] = list_[i_];                                                         \
        }                                                                                \
    } while (0)

/* Every fault a call of `f` can carry. */
static size_t faults_of(Function f, const Fault *to[MAX_FAULTS]) {
    const int type = f.a->type;
    size_t n = 0;
    if (f.form <= NEW && type == HMAC) {
        ADD(&null_key, &null_key_empty, &huge_key_len, &wrapping_key, &short_key, &long_key);
    }
    if (f.form == NEW) {
        ADD(&null_slot, &wrapping_slot);
        if (type == HMAC) {
            ADD(&slot_over_key);
        }
        return n;
    }
    if (f.form <= UPDATE) {
        ADD(&null_data, &huge_data_len, &wrapping_data);
    }
    if (f.form == ONE_SHOT || f.form == OUTPUT) {
        ADD(&null_out, &wrapping_out);
    }
    if (f.form == VERIFY_ONE_SHOT || f.form == VERIFY) {
        ADD(&null_mac, &wrapping_mac, &other_mac);
    }
    if (f.form == ONE_SHOT) {
        ADD(&out_over_data);
        if (type == HMAC) {
            ADD(&out_over_key);
        }
    } else if (f.form >= UPDATE) {
        ADD(&null_handle, &foreign, &foreign_held, &held_at_fork, &held);
        if (type != SHAKE) {
            ADD(&held_finalized, &finalized);
        }
        if (f.form == UPDATE) {
            ADD(&data_over_handle);
            if (type == SHAKE) {
                ADD(&held_squeezing, &squeezing);
            }
        } else if (f.form == OUTPUT) {
            ADD(&out_over_handle);
        } else {
            ADD(&null_mac_empty, &huge_mac_len, &mac_over_handle, &short_mac_len);
        }
    }
    if (type == SHAKE && f.form != UPDATE) {
        ADD(&null_out_empty, &huge_cap, &long_request);
    }
    if (type != SHAKE && f.form == OUTPUT) {
        ADD(&null_out_empty, &huge_cap, &short_cap);
    }
    return n;
}

/* The algorithm whose handles stand for each type. */
static const algorithm *of_type(int type) {
    const char *const names[TYPES] = {"oxi_sha256", "oxi_hmac_sha256", "oxi_shake128"};
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        if (strcmp(ALGORITHMS[i].name, names[type]) == 0) {
            return &ALGORITHMS[i];
        }
    }
    return NULL;
}

static void hold(int type, void *h, int on) {
    if (type == HASH) {
        oxi_test_hold_hash(h, on);
    } else if (type == HMAC) {
        oxi_test_hold_hmac(h, on);
    } else {
        oxi_test_hold_shake(h, on);
    }
}

/* Frees the handles of the last call and makes new ones: a call that
 * succeeds changes its handle. */
static void prepare_handles(void) {
    uint8_t out[SHAKE_LEN];
    for (int t = 0; t < TYPES; t++) {
        const algorithm *a = of_type(t);
        for (int k = 0; k < OWN_KINDS; k++) {
            OPS[t].release(handles[t][k]);
            void *h = new_handle(a);
            handles[t][k] = h;
            if (t != SHAKE && (k == FINALIZED || k == HELD_FINALIZED)) {
                expect(OPS[t].output_name, "setup", OPS[t].output(h, out, a->len), 0);
            }
            if (t == SHAKE && (k == SQUEEZING || k == HELD_SQUEEZING)) {
                expect(OPS[t].output_name, "setup", OPS[t].output(h, out, 0), 0);
            }
            if (k == HELD || k == HELD_FINALIZED || k == HELD_SQUEEZING) {
                hold(t, h, 1);
            }
        }
    }
}

static int failed_module, cnsa1;

/* What every call of `f` in this process returns when no pointer is wrong,
 * and the place of that check; 0 when there is none. */
static int ambient(Function f, int *code) {
    if (failed_module) {
        *code = OXI_RESULT_NOT_OPERATIONAL;
        return 20;
    }
    if (cnsa1 && !f.a->in_cnsa1) {
        *code = OXI_RESULT_ALGORITHM_RESTRICTED;
        return 30;
    }
    *code = 0;
    return 0;
}

/* Makes one call with the faults f and g, each of which may be NULL, and
 * checks its code and, for a refusal, that no output was written. */
static void check(Function fn, const Fault *f, const Fault *g) {
    int want;
    int place = ambient(fn, &want);
    const Fault *const both[2] = {f, g};
    for (int i = 0; i < 2; i++) {
        if (both[i] != NULL && (place == 0 || both[i]->place < place)) {
            place = both[i]->place;
            want = both[i]->code;
        }
    }
    if (!failed_module && fn.form >= UPDATE) {
        prepare_handles();
    }
    int code;
    if ((fn.form == VERIFY_ONE_SHOT || fn.form == VERIFY) && ambient(fn, &code) == 0) {
        /* The live handle absorbed nothing. */
        one_shot(fn.a, DATA, fn.form == VERIFY ? 0 : sizeof(DATA), right_mac);
        memcpy(wrong_mac, right_mac, sizeof(wrong_mac));
        wrong_mac[0] ^= 0x01;
    }
    Args a = {
        .type = fn.a->type,
        .key = FAMILY_KEY,
        .key_len = sizeof(FAMILY_KEY),
        .handle = handles[fn.a->type][LIVE],
        .data = DATA,
        .data_len = sizeof(DATA),
        .out = OUT,
        .cap = fn.a->len,
        .slot = OUT_SLOT,
        .mac = right_mac,
        .mac_len = fn.a->len,
    };
    const int g_first = g != NULL && g->first;
    for (int i = 0; i < 2; i++) {
        const Fault *t = both[g_first ? 1 - i : i];
        if (t != NULL) {
            t->apply(&a);
        }
    }
    memset(outputs.b, SENTINEL, sizeof(outputs.b));
    memset(long_out, SENTINEL, sizeof(long_out));
    int rc = call(fn, &a);
    char what[160];
    snprintf(what, sizeof(what), "%s with %s", f != NULL ? f->name : "valid arguments",
             g != NULL ? g->name : "nothing else");
    expect(function_name(fn), what, rc, want);
    if (want != 0) {
        expect_unwritten(function_name(fn), what, outputs.b, sizeof(outputs.b), SENTINEL);
        expect_unwritten(function_name(fn), what, long_out, sizeof(long_out), SENTINEL);
    } else if (fn.form == NEW && rc == 0) {
        OPS[fn.a->type].release(*OUT_SLOT);
    }
}

static const char *shared_reason(const Fault *f, const Fault *g) {
    for (size_t i = 0; i < COUNT(REASONS); i++) {
        if (f->fixes & g->fixes & REASONS[i].field) {
            return REASONS[i].reason;
        }
    }
    return NULL;
}

/* The pairs of one child. `ordered`: made, with two codes, so that the call
 * shows which check comes first, the pairs with the module state and the
 * profile included. `same_code`: made, with one code. `not_made`: both
 * faults fix one argument. */
typedef struct {
    int ordered;
    int same_code;
    int not_made;
} Pairs;

/* The pairs of each child, by profile and then by module state. A fault or
 * function added above changes these numbers: read the pairs the test prints
 * before entering the new ones. */
static const Pairs EXPECTED[2][2] = {
    {{586, 247, 465}, {424, 0, 0}},
    {{298, 0, 0}, {380, 0, 0}},
};

/* Every fault of a function alone and, in an operational module under the
 * unrestricted profile, every two together. */
static void run_function(Function fn, Pairs *pairs) {
    const Fault *faults[MAX_FAULTS];
    const size_t n = faults_of(fn, faults);
    int code;
    const int in_process = ambient(fn, &code) != 0;
    check(fn, NULL, NULL);
    /* The module state with the profile. */
    pairs->ordered += failed_module && cnsa1 && !fn.a->in_cnsa1;
    for (size_t i = 0; i < n; i++) {
        const Fault *f = faults[i];
        check(fn, f, NULL);
        pairs->ordered += in_process;
        for (size_t j = i + 1; j < n && !failed_module && !cnsa1; j++) {
            const Fault *g = faults[j];
            if (STEP(f) == STEP(g) && f->code == g->code) {
                continue;
            }
            const char *reason = shared_reason(f, g);
            if (reason != NULL) {
                printf("%s: not made: %s (%d) with %s (%d): %s\n", function_name(fn), f->name,
                       f->code, g->name, g->code, reason);
                pairs->not_made++;
                continue;
            }
            check(fn, f, g);
            if (f->code == g->code) {
                printf("%s: no order shown: %s with %s: both %d\n", function_name(fn), f->name,
                       g->name, f->code);
                pairs->same_code++;
            } else {
                pairs->ordered++;
            }
        }
    }
    if (!failed_module && !cnsa1) {
        printf("row=%s\n", function_name(fn));
    }
}

static int run_functions(void) {
    /* Under CNSA 1.0 the types have no handle in common to call: the
     * functions of a handle do not read the profile. */
    if (!cnsa1) {
        prepare_handles();
    }
    if (failed_module) {
        const char *label = NULL;
        oxi_test_fail_next_on_demand();
        (void)oxi_entropy_on_demand_test(&label);
    }
    if (oxi_is_operational() != !failed_module) {
        fprintf(stderr, NAME ": the module is in the wrong state\n");
        return 1;
    }
    Pairs pairs = {0, 0, 0};
    int functions = 0;
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        run_function((Function){ONE_SHOT, &ALGORITHMS[i]}, &pairs);
        run_function((Function){NEW, &ALGORITHMS[i]}, &pairs);
        functions += 2;
        if (ALGORITHMS[i].type == HMAC) {
            run_function((Function){VERIFY_ONE_SHOT, &ALGORITHMS[i]}, &pairs);
            functions++;
        }
    }
    for (int t = 0; t < TYPES && !cnsa1; t++) {
        run_function((Function){UPDATE, of_type(t)}, &pairs);
        run_function((Function){OUTPUT, of_type(t)}, &pairs);
        functions += 2;
        if (t == HMAC) {
            run_function((Function){VERIFY, of_type(t)}, &pairs);
            functions++;
        }
    }
    const char *profile = cnsa1 ? "CNSA 1.0" : "unrestricted";
    const char *state = failed_module ? "failed" : "operational";
    printf(NAME ": %s, %s: %d functions, pairs: %d ordered, %d of one code, %d not made; "
                "%d failures\n",
           profile, state, functions, pairs.ordered, pairs.same_code, pairs.not_made, failures);
    expect(NAME, "functions", functions, cnsa1 ? 45 : 52);
    const Pairs *want = &EXPECTED[cnsa1][failed_module];
    expect(NAME, "pairs ordered", pairs.ordered, want->ordered);
    expect(NAME, "pairs of one code", pairs.same_code, want->same_code);
    expect(NAME, "pairs not made", pairs.not_made, want->not_made);
    return failures != 0;
}

/* Runs `body` in a child process. Returns 0 when it returned 0 there. */
static int in_child(int (*body)(void)) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        perror(NAME ": fork");
        return 1;
    }
    if (pid == 0) {
        exit(body());
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, NAME ": a child process failed\n");
        return 1;
    }
    return 0;
}

/* Initialises the module, holds the handles a child inherits, and runs the
 * functions in two children. */
static int under_profile(void) {
    if (oxi_init(cnsa1 ? PROFILE_CNSA1 : PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, NAME ": oxi_init failed\n");
        return 1;
    }
    for (int t = 0; t < TYPES && !cnsa1; t++) {
        parent_held[t] = new_handle(of_type(t));
        hold(t, parent_held[t], 1);
    }
    int failed = failures;
    for (failed_module = 0; failed_module < 2; failed_module++) {
        failed += in_child(run_functions);
    }
    return failed != 0;
}

int main(void) {
    int failed = 0;
    for (cnsa1 = 0; cnsa1 < 2; cnsa1++) {
        failed += in_child(under_profile);
    }
    if (failed != 0) {
        return 2;
    }
    printf(NAME ": OK\n");
    return 0;
}
