/* The codes of the ten TLS record functions that return one, the order of
 * their checks, and what a call leaves behind.
 *
 * FAULTS lists what can be wrong with a call: one argument, or one property
 * of its key handle. Each fault is made alone, and every two that belong to
 * different places of the check order and do not fix one argument are made in
 * one call, which returns the code of the earlier place. A fault of the
 * process, not of the call, is an ambient one, and every fault of a call is
 * made beside it:
 *
 *   - a module not yet initialised (1), for the constructors;
 *   - no memory to be had (255);
 *   - the CNSA 2.0 profile (6), for the constructors, in a child process;
 *   - a key handle the parent process built (5), in a child process;
 *   - a second thread using the handle (32).
 *
 * The outputs are filled before every call. A refusal leaves them as they
 * were and the key as it was, except that a record whose tag is wrong, or
 * that holds no content type, closes its key.
 *
 * Two results need the fault-injection library, which this test runs against
 * too: code 1 from a function that takes a handle, since no handle exists
 * before oxi_init, and code 34 from a seal, whose key ends after 23,726,566
 * records. In that library the pairs with a handle in use are made with a
 * hold taken by the test as well.
 *
 * `seen` records each code each function returned; the run fails unless they
 * are the codes oxicrypt.h states.
 */

#define _GNU_SOURCE

#include "oxicrypt.h"
#ifdef OXICRYPT_FAULT_INJECTION
#include "oxicrypt-test.h"
#endif
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NAME "test_tls_record_codes"
#define SENTINEL 0xA5
#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)
#define MAX_CONTENT 16384
#define SEAL_LIMIT UINT64_C(23726566)
#define PROFILE_UNRESTRICTED 0
#define PROFILE_CNSA2 1

enum { TLS13, TLS12, VERSIONS };
enum { NEW_SEAL, NEW_OPEN, SEAL, OPEN, LEFT, FUNCTIONS };

static const char *const NAMES[VERSIONS][FUNCTIONS] = {
    {"oxi_aes_tls13_seal_key_new", "oxi_aes_tls13_open_key_new", "oxi_aes_tls13_seal",
     "oxi_aes_tls13_open", "oxi_aes_tls13_key_records_left"},
    {"oxi_aes_tls12_seal_key_new", "oxi_aes_tls12_open_key_new", "oxi_aes_tls12_seal",
     "oxi_aes_tls12_open", "oxi_aes_tls12_key_records_left"},
};

static const uint8_t KEY[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
/* The TLS 1.3 IV value, whose first 4 bytes are the TLS 1.2 salt. */
static const uint8_t IV[12] = {0x21, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
static const uint8_t CONTENT[] = "record content";
#define CONTENT_LEN (sizeof(CONTENT) - 1)
#define CONTENT_TYPE 22

/* The first record of each version under the first 16 bytes of KEY and IV,
 * of CONTENT and CONTENT_TYPE, computed with the AES-GCM of another
 * implementation. */
static const uint8_t RECORD[VERSIONS][43] = {
    {0x17, 0x03, 0x03, 0x00, 0x1f, 0xfe, 0xc3, 0x77, 0xa5, 0xbd, 0x0a, 0x2b,
     0x48, 0xdd, 0xe6, 0x04, 0x8f, 0xb3, 0x37, 0xd5, 0x2f, 0xfd, 0x02, 0x23,
     0xa7, 0x06, 0x4c, 0xe4, 0x87, 0xfd, 0x02, 0xdf, 0x2d, 0xdd, 0x9a, 0x92},
    {0x16, 0x03, 0x03, 0x00, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x81,
     0x9f, 0x0d, 0xe6, 0x90, 0x97, 0xc6, 0xd7, 0xc2, 0x31, 0x11, 0xf7, 0xac, 0x00, 0x45, 0xce,
     0x13, 0xf7, 0x5a, 0x9b, 0x95, 0xbd, 0xff, 0x06, 0x9a, 0x2c, 0x60, 0xc4, 0x5d},
};
static const uintptr_t RECORD_LEN[VERSIONS] = {36, 43};
/* A TLS 1.3 record of four zero bytes, made as RECORD was: it verifies and
 * holds no content type. */
static const uint8_t NO_TYPE_RECORD[25] = {
    0x17, 0x03, 0x03, 0x00, 0x14, 0x8c, 0xa6, 0x14, 0xca, 0x9a, 0xcb, 0x4e, 0x94,
    0xf3, 0xa3, 0xc4, 0x22, 0xb3, 0xb4, 0x38, 0xec, 0xf6, 0xc1, 0xbb, 0x93,
};
/* The bytes a record adds to its content, and those a decrypted body does. */
static const uintptr_t OVERHEAD[VERSIONS] = {22, 29};
static const uintptr_t TYPE_LEN[VERSIONS] = {1, 0};

static int failures;
/* The codes each function has returned, shared with the child processes. */
static uint8_t (*seen)[FUNCTIONS][256];

/* Every output of a call. */
static union {
    uint8_t b[96];
    uint64_t q[12];
    void *p[12];
} out;
#define OUT (out.b)
#define OUT_CAP 64
#define OUT_TYPE (out.b + 64)
#define OUT_WORD ((void *)(out.b + 72))

/* The arguments of one call. A function ignores those it does not take. */
typedef struct {
    void *k;
    const uint8_t *key;
    uintptr_t key_len;
    const uint8_t *iv;
    uint8_t type;
    const uint8_t *in;
    uintptr_t in_len;
    uintptr_t padding;
    uint8_t *out;
    uintptr_t cap;
    uint8_t *type_out;
    void *word;
} Args;

static int call(int v, int fn, const Args *a) {
    if (v == TLS13) {
        switch (fn) {
        case NEW_SEAL:
            return oxi_aes_tls13_seal_key_new(a->key, a->key_len, a->iv, a->word);
        case NEW_OPEN:
            return oxi_aes_tls13_open_key_new(a->key, a->key_len, a->iv, 0, a->word);
        case SEAL:
            return oxi_aes_tls13_seal(a->k, a->type, a->in, a->in_len, a->padding, a->out, a->cap,
                                      a->word);
        case OPEN:
            return oxi_aes_tls13_open(a->k, a->in, a->in_len, a->out, a->cap, a->type_out,
                                      a->word);
        default:
            return oxi_aes_tls13_key_records_left(a->k, a->word);
        }
    }
    switch (fn) {
    case NEW_SEAL:
        return oxi_aes_tls12_seal_key_new(a->key, a->key_len, a->iv, a->word);
    case NEW_OPEN:
        return oxi_aes_tls12_open_key_new(a->key, a->key_len, a->iv, a->word);
    case SEAL:
        return oxi_aes_tls12_seal(a->k, a->type, a->in, a->in_len, a->out, a->cap, a->word);
    case OPEN:
        return oxi_aes_tls12_open(a->k, a->in, a->in_len, a->out, a->cap, a->type_out, a->word);
    default:
        return oxi_aes_tls12_key_records_left(a->k, a->word);
    }
}

static void free_key(int v, void *k) {
    if (v == TLS13) {
        oxi_aes_tls13_key_free(k);
    } else {
        oxi_aes_tls12_key_free(k);
    }
}

static void fail(int v, int fn, const char *what, long got, long want) {
    fprintf(stderr, "%s, %s: %ld, expected %ld\n", NAMES[v][fn], what, got, want);
    failures++;
}

static void expect(int v, int fn, const char *what, long got, long want) {
    if (got != want) {
        fail(v, fn, what, got, want);
    }
}

/* A key of `v` built to seal or to open. */
static void *new_key(int v, int fn) {
    void *k = NULL;
    const Args a = {.key = KEY, .key_len = 16, .iv = IV, .word = &k};
    expect(v, fn, "a new key", call(v, fn, &a), 0);
    return k;
}

static uint64_t records_left(int v, void *k) {
    uint64_t left = 0;
    const Args a = {.k = k, .word = &left};
    expect(v, LEFT, "the count", call(v, LEFT, &a), 0);
    return left;
}

/* The handles of the calls. `sealer` and `opener` are new for each call.
 * `closed` is an open key a wrong tag closed. */
static void *sealer[VERSIONS], *opener[VERSIONS], *closed[VERSIONS];
#ifdef OXICRYPT_FAULT_INJECTION
/* A seal key at its limit; and handles in use: of the right direction, of the
 * other one, and at the limit. */
static void *spent[VERSIONS], *held[VERSIONS][2], *held_spent[VERSIONS];
#endif

static uint8_t wrong_tag[VERSIONS][43], long_field[VERSIONS][43], short_field[VERSIONS][43];
static uint8_t long_input[MAX_CONTENT + 1];

static void renew_keys(void) {
    for (int v = 0; v < VERSIONS; v++) {
        free_key(v, sealer[v]);
        free_key(v, opener[v]);
        sealer[v] = new_key(v, NEW_SEAL);
        opener[v] = new_key(v, NEW_OPEN);
    }
}

#define F(fn) (1u << (fn))
#define F_NEW (F(NEW_SEAL) | F(NEW_OPEN))
#define F_USE (F(SEAL) | F(OPEN) | F(LEFT))

/* What a fault fixes in a call; two faults that fix one thing cannot be in
 * one call. */
enum {
    HANDLE = 1,
    WORD = 2,
    IV_VALUE = 4,
    INPUT = 8,
    LENGTH = 16,
    OUTPUT = 32,
    CAPACITY = 64,
    TYPE_OUT = 128,
    PADDING = 256,
    TYPE = 512,
};

typedef enum {
    NONE,
    NULL_KEY,
    NULL_WORD,
    NULL_IV,
    NULL_RECORD,
    NULL_OUT,
    NULL_TYPE_OUT,
    FOREIGN,
    NULL_CONTENT,
    LONG_LEN,
    LONG_KEY_LEN,
    LONG_CAP,
    LONG_PADDING,
    WORD_IN_OUTPUT,
    WORD_IN_KEY,
    KEY_LEN_17,
    KEY_LEN_24,
    HELD,
    HELD_OTHER,
    HELD_SPENT,
    OTHER_DIRECTION,
    CLOSED,
    SPENT,
    TYPE_0,
    LONG_CONTENT,
    MUCH_PADDING,
    LONG_FIELD,
    SHORT_FIELD,
    CUT_RECORD,
    SMALL_CAP,
    WRONG_TAG,
    NO_TYPE,
    N_FAULTS
} FaultId;

/* Ten times the step of the check order, plus the place in the step. */
typedef struct {
    const char *name;
    int place;
    int code;
    unsigned functions;
    unsigned fixes;
    /* The faults of TLS 1.3 alone. */
    int tls13;
} Fault;

#define NUL OXI_RESULT_NULL_POINTER
#define INV OXI_RESULT_INVALID_INPUT
#define BUSY OXI_RESULT_BUSY
#define EXHAUSTED OXI_RESULT_KEY_EXHAUSTED
#define PAYLOAD OXI_RESULT_INVALID_PAYLOAD_LENGTH
#define LEN OXI_RESULT_LENGTH_MISMATCH
#define SMALL OXI_RESULT_BUFFER_TOO_SMALL
#define TAG OXI_RESULT_TAG_MISMATCH

static const Fault FAULTS[N_FAULTS] = {
    [NULL_KEY] = {"NULL key or handle", 10, NUL, F_NEW | F_USE, HANDLE, 0},
    [NULL_WORD] = {"NULL out or written", 10, NUL, F_NEW | F_USE, WORD, 0},
    [NULL_IV] = {"NULL IV value or salt", 10, NUL, F_NEW, IV_VALUE, 0},
    [NULL_RECORD] = {"NULL record", 10, NUL, F(OPEN), INPUT, 0},
    [NULL_OUT] = {"NULL output", 10, NUL, F(SEAL) | F(OPEN), OUTPUT, 0},
    [NULL_TYPE_OUT] = {"NULL content_type_out", 10, NUL, F(OPEN), TYPE_OUT, 0},
    [FOREIGN] = {"handle of the other TLS version", 11, INV, F_USE, HANDLE, 0},
    [NULL_CONTENT] = {"NULL content with a length", 11, INV, F(SEAL), INPUT, 0},
    [LONG_LEN] = {"length above SIZE_MAX / 2", 11, INV, F(SEAL) | F(OPEN), LENGTH, 0},
    [LONG_KEY_LEN] = {"key_len above SIZE_MAX / 2", 11, INV, F_NEW, LENGTH, 0},
    [LONG_CAP] = {"capacity above SIZE_MAX / 2", 11, INV, F(SEAL) | F(OPEN), CAPACITY, 0},
    [LONG_PADDING] = {"padding above SIZE_MAX / 2", 11, INV, F(SEAL), PADDING, 1},
    [WORD_IN_OUTPUT] = {"written in the output", 11, INV, F(SEAL) | F(OPEN), WORD | OUTPUT, 0},
    [WORD_IN_KEY] = {"out over the handle", 11, INV, F(LEFT), WORD | HANDLE, 0},
    [KEY_LEN_17] = {"17-byte key", 30, INV, F_NEW, LENGTH, 0},
    [KEY_LEN_24] = {"24-byte key", 30, INV, F_NEW, LENGTH, 0},
    [HELD] = {"handle in use", 42, BUSY, F_USE, HANDLE, 0},
    [HELD_OTHER] = {"handle in use, of the other direction", 42, BUSY, F(SEAL) | F(OPEN), HANDLE,
                    0},
    [HELD_SPENT] = {"handle in use, at its limit", 42, BUSY, F(SEAL), HANDLE, 0},
    [OTHER_DIRECTION] = {"handle of the other direction", 43, INV, F(SEAL) | F(OPEN), HANDLE, 0},
    [CLOSED] = {"closed key", 44, EXHAUSTED, F(OPEN), HANDLE, 0},
    [SPENT] = {"key at its limit", 44, EXHAUSTED, F(SEAL), HANDLE, 0},
    [TYPE_0] = {"content type 0", 50, INV, F(SEAL), TYPE, 1},
    [LONG_CONTENT] = {"2^14 + 1 bytes of content", 51, PAYLOAD, F(SEAL), LENGTH | INPUT, 0},
    [MUCH_PADDING] = {"2^14 bytes of padding", 51, PAYLOAD, F(SEAL), PADDING, 1},
    [LONG_FIELD] = {"length field over the limit", 51, PAYLOAD, F(OPEN), INPUT, 0},
    [SHORT_FIELD] = {"length field under the least", 52, LEN, F(OPEN), INPUT, 0},
    [CUT_RECORD] = {"record one byte short", 52, LEN, F(OPEN), LENGTH, 0},
    [SMALL_CAP] = {"capacity one byte short", 53, SMALL, F(SEAL) | F(OPEN), CAPACITY, 0},
    [WRONG_TAG] = {"wrong tag", 61, TAG, F(OPEN), INPUT, 0},
    [NO_TYPE] = {"no content type", 61, INV, F(OPEN), INPUT | LENGTH, 1},
};

static Args valid_args(int v, int fn) {
    Args a = {
        .k = fn == SEAL ? sealer[v] : opener[v],
        .key = KEY,
        .key_len = 16,
        .iv = IV,
        .type = CONTENT_TYPE,
        .in = fn == SEAL ? CONTENT : RECORD[v],
        .in_len = fn == SEAL ? CONTENT_LEN : RECORD_LEN[v],
        .out = OUT,
        .cap = OUT_CAP,
        .type_out = OUT_TYPE,
        .word = OUT_WORD,
    };
    return a;
}

static void apply(FaultId f, int v, int fn, Args *a) {
    switch (f) {
    case NULL_KEY:
        a->k = NULL;
        a->key = NULL;
        break;
    case NULL_WORD:
        a->word = NULL;
        break;
    case NULL_IV:
        a->iv = NULL;
        break;
    case NULL_RECORD:
    case NULL_CONTENT:
        a->in = NULL;
        break;
    case NULL_OUT:
        a->out = NULL;
        break;
    case NULL_TYPE_OUT:
        a->type_out = NULL;
        break;
    case FOREIGN:
        a->k = fn == SEAL ? sealer[!v] : opener[!v];
        break;
    case LONG_LEN:
        a->in_len = TOO_LONG;
        break;
    case LONG_KEY_LEN:
        a->key_len = TOO_LONG;
        break;
    case LONG_CAP:
        a->cap = TOO_LONG;
        break;
    case LONG_PADDING:
        a->padding = TOO_LONG;
        break;
    case WORD_IN_OUTPUT:
        a->word = OUT + 8;
        break;
    case WORD_IN_KEY:
        a->word = a->k;
        break;
    case KEY_LEN_17:
        a->key_len = 17;
        break;
    case KEY_LEN_24:
        a->key_len = 24;
        break;
#ifdef OXICRYPT_FAULT_INJECTION
    case HELD:
        a->k = held[v][fn == SEAL];
        break;
    case HELD_OTHER:
        a->k = held[v][fn != SEAL];
        break;
    case HELD_SPENT:
        a->k = held_spent[v];
        break;
    case SPENT:
        a->k = spent[v];
        break;
#endif
    case OTHER_DIRECTION:
        a->k = fn == SEAL ? opener[v] : sealer[v];
        break;
    case CLOSED:
        a->k = closed[v];
        break;
    case TYPE_0:
        a->type = 0;
        break;
    case LONG_CONTENT:
        a->in = long_input;
        a->in_len = MAX_CONTENT + 1;
        break;
    case MUCH_PADDING:
        a->padding = MAX_CONTENT;
        break;
    case LONG_FIELD:
        a->in = long_field[v];
        break;
    case SHORT_FIELD:
        a->in = short_field[v];
        break;
    case CUT_RECORD:
        a->in_len -= 1;
        break;
    case SMALL_CAP:
        a->cap = fn == SEAL ? RECORD_LEN[v] - 1 : CONTENT_LEN + TYPE_LEN[v] - 1;
        break;
    case WRONG_TAG:
        a->in = wrong_tag[v];
        break;
    case NO_TYPE:
        a->in = NO_TYPE_RECORD;
        a->in_len = sizeof(NO_TYPE_RECORD);
        /* Its decrypted body is 4 bytes long. */
        a->cap = a->cap == OUT_CAP ? OUT_CAP : a->cap == TOO_LONG ? TOO_LONG : 3;
        break;
    default:
        break;
    }
}

static int applies(FaultId f, int v, int fn) {
#ifndef OXICRYPT_FAULT_INJECTION
    if (f == HELD || f == HELD_OTHER || f == HELD_SPENT || f == SPENT) {
        return 0;
    }
#endif
    return f != NONE && (FAULTS[f].functions & F(fn)) != 0 && (v == TLS13 || !FAULTS[f].tls13);
}

/* Whether the first `n` bytes at `p` are all `b`. */
static int all(const uint8_t *p, size_t n, uint8_t b) {
    size_t i = 0;
    while (i < n && p[i] == b) {
        i++;
    }
    return i == n;
}

static int checks;

/* Fills the outputs, makes the call and checks its code and that a refusal
 * wrote nothing. */
static void refused(int v, int fn, const Args *a, const char *what, int want) {
    memset(out.b, SENTINEL, sizeof(out.b));
    const int rc = call(v, fn, a);
    checks++;
    expect(v, fn, what, rc, want);
    if (rc >= 0 && rc < 256) {
        seen[v][fn][rc] = 1;
    }
    if (!all(out.b, sizeof(out.b), SENTINEL)) {
        fail(v, fn, what, 1, 0);
        fprintf(stderr, "  an output was written\n");
    }
}

/* A fault of the process and not of the call, or none. */
typedef struct {
    const char *name;
    int place;
    int code;
} Ambient;

/* Makes one call with the faults `f` and `g`, each of which may be NONE, in
 * a process with the fault `ambient`. */
static void check(int v, int fn, FaultId f, FaultId g, const Ambient *ambient) {
    char what[160];
    int place = 99, code = 0;
    if (ambient == NULL) {
        renew_keys();
    } else {
        place = ambient->place;
        code = ambient->code;
    }
    Args a = valid_args(v, fn);
    const FaultId both[2] = {f, g};
    for (int i = 0; i < 2; i++) {
        if (both[i] != NONE) {
            apply(both[i], v, fn, &a);
            if (FAULTS[both[i]].place < place) {
                place = FAULTS[both[i]].place;
                code = FAULTS[both[i]].code;
            }
        }
    }
    snprintf(what, sizeof(what), "%s with %s, %s", f != NONE ? FAULTS[f].name : "valid",
             g != NONE ? FAULTS[g].name : "nothing else",
             ambient != NULL ? ambient->name : "operational");
    refused(v, fn, &a, what, code);
    if (ambient == NULL && (fn == SEAL || fn == OPEN)) {
        void *k = fn == SEAL ? sealer[v] : opener[v];
        const uint64_t whole = fn == SEAL ? SEAL_LIMIT : UINT64_MAX;
        const int reached = a.k == k && place == 61;
        if (records_left(v, k) != (reached ? 0 : whole)) {
            fail(v, fn, what, (long)records_left(v, k), reached ? 0 : (long)whole);
        }
        if (reached) {
            refused(v, fn, &a, "again, on the key it closed", EXHAUSTED);
        }
    }
}

/* Every fault alone and every two of different places, of one function. */
static void check_function(int v, int fn, const Ambient *ambient) {
    for (FaultId f = NULL_KEY; f < N_FAULTS; f++) {
        if (!applies(f, v, fn)) {
            continue;
        }
        check(v, fn, f, NONE, ambient);
        for (FaultId g = f + 1; g < N_FAULTS; g++) {
            if (applies(g, v, fn) && FAULTS[f].place != FAULTS[g].place &&
                (FAULTS[f].fixes & FAULTS[g].fixes) == 0) {
                check(v, fn, f, g, ambient);
            }
        }
    }
}

/* Seals and opens records of every length on a boundary with the two handles
 * of one key and IV value. */
static void round_trips(int v) {
    static const uintptr_t LENGTHS[] = {CONTENT_LEN, 0, 1, 1000, MAX_CONTENT - 7, MAX_CONTENT};
    static uint8_t record[MAX_CONTENT + 64], content[MAX_CONTENT + 64];
    renew_keys();
    for (size_t i = 0; i < sizeof(LENGTHS) / sizeof(LENGTHS[0]); i++) {
        const uintptr_t padding = v == TLS13 && i > 0 && LENGTHS[i] < MAX_CONTENT ? 7 : 0;
        const uint8_t type = i == 0 ? CONTENT_TYPE : 23;
        const uint8_t *in = i == 0 ? CONTENT : long_input;
        uintptr_t written = 0, opened = 0;
        uint8_t got_type = 0;
        memset(record, SENTINEL, sizeof(record));
        memset(content, SENTINEL, sizeof(content));
        Args a = valid_args(v, SEAL);
        a.type = type;
        a.in = LENGTHS[i] == 0 ? NULL : in;
        a.in_len = LENGTHS[i];
        a.padding = padding;
        a.out = record;
        a.cap = LENGTHS[i] + padding + OVERHEAD[v];
        a.word = &written;
        expect(v, SEAL, "a valid seal", call(v, SEAL, &a), 0);
        seen[v][SEAL][0] = 1;
        expect(v, SEAL, "the record's length", (long)written, (long)a.cap);
        expect(v, SEAL, "bytes past the record",
               all(record + written, sizeof(record) - written, SENTINEL), 1);
        if (i == 0) {
            expect(v, SEAL, "the known record", memcmp(record, RECORD[v], RECORD_LEN[v]), 0);
        }
        a = valid_args(v, OPEN);
        a.in = record;
        a.in_len = written;
        a.out = content;
        a.cap = LENGTHS[i] + padding + TYPE_LEN[v];
        a.type_out = &got_type;
        a.word = &opened;
        expect(v, OPEN, "a valid open", call(v, OPEN, &a), 0);
        seen[v][OPEN][0] = 1;
        expect(v, OPEN, "the content's length", (long)opened, (long)LENGTHS[i]);
        expect(v, OPEN, "the content type", got_type, type);
        expect(v, OPEN, "the content", memcmp(content, in, LENGTHS[i]), 0);
        expect(v, OPEN, "the rest of the decrypted body",
               all(content + LENGTHS[i], a.cap - LENGTHS[i], 0), 1);
        expect(v, OPEN, "bytes past the decrypted body",
               all(content + a.cap, sizeof(content) - a.cap, SENTINEL), 1);
        expect(v, LEFT, "records left to seal", (long)(SEAL_LIMIT - records_left(v, sealer[v])),
               (long)i + 1);
        expect(v, LEFT, "records left to open", (long)(UINT64_MAX - records_left(v, opener[v])),
               (long)i + 1);
        seen[v][LEFT][0] = 1;
    }
    /* A record that opened once does not open again. */
    const Args replay = valid_args(v, OPEN);
    refused(v, OPEN, &replay, "a replayed record", TAG);
    refused(v, OPEN, &replay, "after a replayed record", EXHAUSTED);
}

/* A TLS 1.3 open key that skips early data tolerates wrong tags while the
 * bodies of the records add up to `skip_bytes` or less, and none after the
 * first record that opens. */
static void skipping(void) {
    void *k = NULL;
    const uint64_t body = RECORD_LEN[TLS13] - 5;
    expect(TLS13, NEW_OPEN, "skipping",
           oxi_aes_tls13_open_key_new(KEY, 16, IV, 2 * body, (OxiAesTls13Key **)&k), 0);
    Args a = valid_args(TLS13, OPEN);
    a.k = k;
    a.in = wrong_tag[TLS13];
    refused(TLS13, OPEN, &a, "the first record skipped", TAG);
    refused(TLS13, OPEN, &a, "the last record skipped", TAG);
    expect(TLS13, LEFT, "still open", records_left(TLS13, k) == UINT64_MAX, 1);
    refused(TLS13, OPEN, &a, "one record too many", TAG);
    expect(TLS13, LEFT, "closed", records_left(TLS13, k) == 0, 1);
    free_key(TLS13, k);

    k = NULL;
    expect(TLS13, NEW_OPEN, "skipping",
           oxi_aes_tls13_open_key_new(KEY, 16, IV, 2 * body, (OxiAesTls13Key **)&k), 0);
    a.k = k;
    refused(TLS13, OPEN, &a, "a record skipped", TAG);
    a.in = RECORD[TLS13];
    expect(TLS13, OPEN, "the first record of the handshake", call(TLS13, OPEN, &a), 0);
    a.in = wrong_tag[TLS13];
    refused(TLS13, OPEN, &a, "a wrong tag after it", TAG);
    expect(TLS13, LEFT, "closed after it", records_left(TLS13, k) == 0, 1);
    free_key(TLS13, k);
}

/* The longest a thread waits for the other one's call, in seconds. */
#define LONGEST_WAIT 60

static time_t seconds(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec;
}

/* One thread seals records of the greatest length on `sealer` and opens them
 * on `opener` until `stop`, two at least: the second finds a hold that the
 * first did not give back. */
typedef struct {
    int v;
    int stop;
    int rc;
    uint64_t records;
} Traffic;

/* Makes a call again while it returns 32, which the other thread's calls
 * bring about. That thread makes none after it sets `stop`, so a 32 then, or
 * one that lasts for LONGEST_WAIT, is a hold that no call gave back. */
static int once_free(const Traffic *t, int fn, const Args *a) {
    const time_t start = seconds();
    for (;;) {
        const int stopped = __atomic_load_n(&t->stop, __ATOMIC_ACQUIRE);
        const int rc = call(t->v, fn, a);
        if (rc != BUSY || stopped || seconds() - start > LONGEST_WAIT) {
            return rc;
        }
    }
}

static void *traffic(void *arg) {
    Traffic *t = arg;
    static uint8_t record[MAX_CONTENT + 64], content[MAX_CONTENT + 64];
    while (t->rc == 0 &&
           (t->records < 2 || !__atomic_load_n(&t->stop, __ATOMIC_ACQUIRE))) {
        uintptr_t written = 0, opened = 0;
        uint8_t type = 0;
        Args a = {.k = sealer[t->v],
                  .type = 23,
                  .in = long_input,
                  .in_len = MAX_CONTENT,
                  .out = record,
                  .cap = sizeof(record),
                  .word = &written};
        t->rc = once_free(t, SEAL, &a);
        if (t->rc != 0) {
            break;
        }
        a = (Args){.k = opener[t->v],
                   .in = record,
                   .in_len = written,
                   .out = content,
                   .cap = sizeof(content),
                   .type_out = &type,
                   .word = &opened};
        t->rc = once_free(t, OPEN, &a);
        t->records++;
    }
    return NULL;
}

/* Repeats a call that the check of `f` refuses, or a count query, on a handle
 * another thread is using until it returns 32. It returns its own code while
 * the handle is free, and changes nothing either way. Returns whether the 32
 * came. */
static int until_busy(int v, int fn, FaultId f) {
    const time_t start = seconds();
    const int own = f == NONE ? 0 : (int)FAULTS[f].code;
    Args a = valid_args(v, fn);
    apply(f, v, fn, &a);
    for (;;) {
        memset(out.b, SENTINEL, sizeof(out.b));
        const int rc = call(v, fn, &a);
        if (rc == BUSY) {
            seen[v][fn][BUSY] = 1;
            expect(v, fn, "outputs of a call refused as busy",
                   all(out.b, sizeof(out.b), SENTINEL), 1);
            return 1;
        }
        if (rc != own) {
            fail(v, fn, "beside another thread", rc, own);
            return 0;
        }
        if (seconds() - start > LONGEST_WAIT) {
            fail(v, fn, "never found the handle in use", rc, BUSY);
            return 0;
        }
    }
}

/* A call that meets another thread's returns 32 before its own fault of a
 * later place, and the other thread's records all seal and open. */
static void two_threads(int v) {
    renew_keys();
    Traffic t = {.v = v, .stop = 0, .rc = 0, .records = 0};
    pthread_t thread;
    if (pthread_create(&thread, NULL, traffic, &t) != 0) {
        fail(v, SEAL, "pthread_create", 1, 0);
        return;
    }
    static const FaultId LATER[2][5] = {
        {OTHER_DIRECTION, TYPE_0, LONG_CONTENT, SMALL_CAP, NONE},
        {OTHER_DIRECTION, LONG_FIELD, CUT_RECORD, SMALL_CAP, NONE},
    };
    /* The first call that does not meet the other thread's is the last. */
    int met = 1;
    for (int i = 0; i < 2; i++) {
        const int fn = i == 0 ? SEAL : OPEN;
        for (int j = 0; met && LATER[i][j] != NONE; j++) {
            if (applies(LATER[i][j], v, fn)) {
                met = until_busy(v, fn, LATER[i][j]);
            }
        }
    }
    if (met) {
        until_busy(v, LEFT, NONE);
    }
    /* A fault of the pointers comes before a handle in use. */
    for (int i = 0; i < 1000; i++) {
        Args a = valid_args(v, SEAL);
        a.word = NULL;
        expect(v, SEAL, "NULL written, handle in use", call(v, SEAL, &a), NUL);
    }
    __atomic_store_n(&t.stop, 1, __ATOMIC_RELEASE);
    pthread_join(thread, NULL);
    expect(v, OPEN, "the other thread's calls", t.rc, 0);
    expect(v, LEFT, "records the other thread sealed",
           SEAL_LIMIT - records_left(v, sealer[v]) == t.records, 1);
    expect(v, LEFT, "records the other thread opened",
           UINT64_MAX - records_left(v, opener[v]) == t.records, 1);
}

/* Runs `body` in a child process, which fails when it does. */
static void in_child(const char *name, void (*body)(void)) {
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        failures = 0;
        body();
        fflush(NULL);
        _exit(failures != 0);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, NAME ": the child process of %s failed\n", name);
        failures++;
    }
}

/* In the child: every fault beside a handle the parent built, then a key of
 * the child's own. */
static void inherited(void) {
    static const Ambient INHERITED = {"handle the parent built", 41, INV};
    for (int v = 0; v < VERSIONS; v++) {
        for (int fn = SEAL; fn < FUNCTIONS; fn++) {
            check(v, fn, NONE, NONE, &INHERITED);
            for (FaultId f = NULL_KEY; f < N_FAULTS; f++) {
                /* A fault of the handle puts another in its place. */
                if (applies(f, v, fn) && (FAULTS[f].fixes & HANDLE) == 0) {
                    check(v, fn, f, NONE, &INHERITED);
                }
            }
        }
        Args a = valid_args(v, OPEN);
        a.k = closed[v];
        refused(v, OPEN, &a, "closed key the parent built", INV);
        a.k = new_key(v, NEW_OPEN);
        expect(v, OPEN, "a key of the child", call(v, OPEN, &a), 0);
    }
}

/* The handles of the parent are unchanged by the child's calls. */
static void fork_case(void) {
    renew_keys();
    in_child("the inherited handles", inherited);
    for (int v = 0; v < VERSIONS; v++) {
        Args a = valid_args(v, SEAL);
        expect(v, SEAL, "in the parent", call(v, SEAL, &a), 0);
        expect(v, SEAL, "the parent's first record", memcmp(OUT, RECORD[v], RECORD_LEN[v]), 0);
        a = valid_args(v, OPEN);
        expect(v, OPEN, "in the parent", call(v, OPEN, &a), 0);
    }
}

/* Under CNSA 2.0 a 16-byte key returns 6, after each fault of an earlier
 * place, and a 32-byte key is built. */
static void restricted(void) {
    static const Ambient RESTRICTED = {"16-byte key under CNSA 2.0", 31,
                                       OXI_RESULT_ALGORITHM_RESTRICTED};
    if (oxi_init(PROFILE_CNSA2) != 0) {
        fprintf(stderr, NAME ": oxi_init under CNSA 2.0 failed\n");
        failures++;
        return;
    }
    for (int v = 0; v < VERSIONS; v++) {
        for (int fn = NEW_SEAL; fn <= NEW_OPEN; fn++) {
            check(v, fn, NONE, NONE, &RESTRICTED);
            check_function(v, fn, &RESTRICTED);
            Args a = valid_args(v, fn);
            a.key_len = 32;
            expect(v, fn, "32-byte key under CNSA 2.0", call(v, fn, &a), 0);
            free_key(v, *(void **)OUT_WORD);
        }
    }
}

/* Closes an open key of each version with a wrong tag. */
static void close_keys(void) {
    for (int v = 0; v < VERSIONS; v++) {
        closed[v] = new_key(v, NEW_OPEN);
        Args a = valid_args(v, OPEN);
        a.k = closed[v];
        a.in = wrong_tag[v];
        refused(v, OPEN, &a, "the wrong tag that closes a key", TAG);
    }
}

#ifdef OXICRYPT_FAULT_INJECTION
/* Handles at the limit of a seal key and handles in use. */
static void special_handles(void) {
    for (int v = 0; v < VERSIONS; v++) {
        spent[v] = new_key(v, NEW_SEAL);
        held_spent[v] = new_key(v, NEW_SEAL);
        held[v][0] = new_key(v, NEW_OPEN);
        held[v][1] = new_key(v, NEW_SEAL);
    }
    oxi_test_set_tls13_sequence(spent[TLS13], SEAL_LIMIT);
    oxi_test_set_tls12_sequence(spent[TLS12], SEAL_LIMIT);
    oxi_test_set_tls13_sequence(held_spent[TLS13], SEAL_LIMIT);
    oxi_test_set_tls12_sequence(held_spent[TLS12], SEAL_LIMIT);
    for (int i = 0; i < 2; i++) {
        oxi_test_hold_tls13_key(held[TLS13][i], 1);
        oxi_test_hold_tls12_key(held[TLS12][i], 1);
    }
    oxi_test_hold_tls13_key(held_spent[TLS13], 1);
    oxi_test_hold_tls12_key(held_spent[TLS12], 1);
}
#endif

/* With the heap full, every call that gets as far as its memory returns 255,
 * and leaves its key as it was. */
typedef struct Block {
    struct Block *next;
} Block;

/* Takes the large blocks first, then one size after the other, since malloc
 * keeps freed blocks of a size for that size. */
static Block *fill_heap(void) {
    Block *blocks = NULL;
    for (size_t size = (size_t)1 << 20; size >= 16; size = size > 8192 ? size / 2 : size - 16) {
        Block *b;
        while ((b = malloc(size)) != NULL) {
            b->next = blocks;
            blocks = b;
        }
    }
    return blocks;
}

static void without_memory(void) {
    static const Ambient NO_NEW = {"no memory", 29, OXI_RESULT_INTERNAL};
    static const Ambient NO_STAGING = {"no memory", 60, OXI_RESULT_INTERNAL};
    /* Handles of this process: an inherited one is refused first. */
    renew_keys();
    close_keys();
#ifdef OXICRYPT_FAULT_INJECTION
    special_handles();
#endif
    struct rlimit limit;
    getrlimit(RLIMIT_AS, &limit);
    limit.rlim_cur = 1;
    if (setrlimit(RLIMIT_AS, &limit) != 0) {
        perror(NAME ": setrlimit");
        failures++;
        return;
    }
    Block *blocks = fill_heap();
    for (int v = 0; v < VERSIONS; v++) {
        for (int fn = NEW_SEAL; fn <= OPEN; fn++) {
            const Ambient *ambient = fn <= NEW_OPEN ? &NO_NEW : &NO_STAGING;
            check(v, fn, NONE, NONE, ambient);
            check_function(v, fn, ambient);
        }
    }
    while (blocks != NULL) {
        Block *next = blocks->next;
        free(blocks);
        blocks = next;
    }
    for (int v = 0; v < VERSIONS; v++) {
        expect(v, LEFT, "seal key after 255", records_left(v, sealer[v]) == SEAL_LIMIT, 1);
        expect(v, LEFT, "open key after 255", records_left(v, opener[v]) == UINT64_MAX, 1);
        Args a = valid_args(v, SEAL);
        expect(v, SEAL, "with memory again", call(v, SEAL, &a), 0);
        expect(v, SEAL, "the first record", memcmp(OUT, RECORD[v], RECORD_LEN[v]), 0);
        a = valid_args(v, OPEN);
        expect(v, OPEN, "with memory again", call(v, OPEN, &a), 0);
    }
}

#ifdef OXICRYPT_FAULT_INJECTION
/* The last record of a seal key, and the first one refused. */
static void seal_limit(int v) {
    renew_keys();
    if (v == TLS13) {
        oxi_test_set_tls13_sequence(sealer[v], SEAL_LIMIT - 1);
    } else {
        oxi_test_set_tls12_sequence(sealer[v], SEAL_LIMIT - 1);
    }
    const Args a = valid_args(v, SEAL);
    expect(v, SEAL, "the last record", call(v, SEAL, &a), 0);
    expect(v, LEFT, "records left", (long)records_left(v, sealer[v]), 0);
    refused(v, SEAL, &a, "past the last record", EXHAUSTED);
}

/* In the child: a module that has failed. */
static void failed_module(void) {
    static const Ambient FAILED = {"failed module", 20, OXI_RESULT_NOT_OPERATIONAL};
    const char *label = NULL;
    renew_keys();
    oxi_test_fail_next_on_demand();
    (void)oxi_entropy_on_demand_test(&label);
    for (int v = 0; v < VERSIONS; v++) {
        for (int fn = 0; fn < FUNCTIONS; fn++) {
            check(v, fn, NONE, NONE, &FAILED);
            check_function(v, fn, &FAILED);
        }
    }
}
#endif

/* The codes of each function, in the words of oxicrypt.h. */
static void every_code_was_seen(void) {
    static const uint8_t NEW_CODES[] = {1, 5, 6, 10, 255, 0};
    static const uint8_t SEAL_CODES[] = {5, 10, 11, 26, 32, 255, 0};
    static const uint8_t OPEN_CODES[] = {5, 10, 11, 22, 23, 26, 32, 34, 255, 0};
    static const uint8_t LEFT_CODES[] = {5, 10, 32, 0};
    static const uint8_t *const CODES[FUNCTIONS] = {NEW_CODES, NEW_CODES, SEAL_CODES, OPEN_CODES,
                                                    LEFT_CODES};
    for (int v = 0; v < VERSIONS; v++) {
        for (int fn = 0; fn < FUNCTIONS; fn++) {
            uint8_t want[256] = {0};
            for (const uint8_t *c = CODES[fn]; *c != 0; c++) {
                want[*c] = 1;
            }
#ifdef OXICRYPT_FAULT_INJECTION
            want[OXI_RESULT_NOT_OPERATIONAL] = 1;
            if (fn == SEAL) {
                want[EXHAUSTED] = 1;
            }
#endif
            for (int c = 1; c < 256; c++) {
                if (seen[v][fn][c] != want[c]) {
                    fprintf(stderr, "%s: code %d %s\n", NAMES[v][fn], c,
                            want[c] ? "never returned" : "returned, and not stated");
                    failures++;
                }
            }
        }
    }
}

/* The calls made by `refused` in this process, which a fault dropped from
 * the table lowers. */
#ifdef OXICRYPT_FAULT_INJECTION
#define EXPECTED_CHECKS 631
#else
#define EXPECTED_CHECKS 487
#endif

int main(void) {
    static const Ambient NOT_STARTED = {"before oxi_init", 20, OXI_RESULT_NOT_OPERATIONAL};
    seen = mmap(NULL, sizeof(*seen) * VERSIONS, PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (seen == MAP_FAILED) {
        perror(NAME ": mmap");
        return 1;
    }
    memset(long_input, 0x42, sizeof(long_input));
    for (int v = 0; v < VERSIONS; v++) {
        memcpy(wrong_tag[v], RECORD[v], RECORD_LEN[v]);
        wrong_tag[v][RECORD_LEN[v] - 1] ^= 1;
        memcpy(long_field[v], RECORD[v], RECORD_LEN[v]);
        long_field[v][3] = 0xff;
        memcpy(short_field[v], RECORD[v], RECORD_LEN[v]);
        short_field[v][4] = 1;
    }

    for (int v = 0; v < VERSIONS; v++) {
        for (int fn = NEW_SEAL; fn <= NEW_OPEN; fn++) {
            check(v, fn, NONE, NONE, &NOT_STARTED);
            check_function(v, fn, &NOT_STARTED);
        }
    }
    in_child("the CNSA 2.0 profile", restricted);

    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, NAME ": oxi_init failed\n");
        return 1;
    }
    close_keys();
#ifdef OXICRYPT_FAULT_INJECTION
    special_handles();
#endif
    for (int v = 0; v < VERSIONS; v++) {
        for (int fn = 0; fn < FUNCTIONS; fn++) {
            check_function(v, fn, NULL);
        }
        round_trips(v);
#ifdef OXICRYPT_FAULT_INJECTION
        seal_limit(v);
#endif
        two_threads(v);
        free_key(v, NULL);
    }
    skipping();
    fork_case();
    in_child("a full heap", without_memory);
#ifdef OXICRYPT_FAULT_INJECTION
    in_child("a failed module", failed_module);
#endif
    every_code_was_seen();
    if (checks != EXPECTED_CHECKS) {
        fprintf(stderr, NAME ": %d checks, expected %d\n", checks, EXPECTED_CHECKS);
        failures++;
    }
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK, %d checks in the first process\n", checks);
    return 0;
}
