/* The order in which every oxi_aes_* function that returns int checks its
 * arguments, as oxicrypt.h states it in the buffer contract that opens its
 * AES functions: 1 the pointers, 2 the module state, 3 the profile, 4 the
 * DRBG handle or the TLS record key handle, 5 the lengths and other
 * arguments, 6 the operation.
 *
 * Runs against a library built with the fault-injection feature.
 *
 * ROWS names each function with the faults a call to it can carry. A fault
 * is one wrong argument, or one wrong state, with the code it returns alone.
 * Each fault is made alone, which must return its own code, and then every
 * two faults of one function are made together in one call, which must
 * return the code of the one checked first, when they are
 *
 *   - of two different steps, or
 *   - of one step among 1 to 5, with two codes that the step returns in a
 *     stated order.
 *
 * A fault of step 6 stands for the operation: a key at its limit (34), a tag
 * or integrity check value that does not verify (22) and, in
 * oxi_aes_gcm_seal, a DRBG handle never instantiated (8). Two faults of step
 * 6 are not made together.
 *
 * Two faults cannot be made together when both are the value of one
 * argument. The test prints each such pair with its reason. Where one value
 * carries both faults all the same, that value is a fault of its own: a
 * ciphertext length too long and not a multiple of 8, or a handle both in
 * use and inherited. Pairs whose codes are equal show no order; the test
 * makes them and prints them too. Not made at all:
 *
 *   - the module state with itself, and the profile of step 3 on an
 *     operation: a key handle exists only for a key the profile permits;
 *   - 27 on a CCM function, whose limit on associated data is above the
 *     SIZE_MAX / 2 that step 1 refuses;
 *   - 255, which needs an allocation to fail;
 *   - a TLS 1.3 record that verifies and holds no content type, 5 at step 6,
 *     which test_tls_record_codes opens.
 *
 * On every refusal the output buffers, filled beforehand, must be
 * unchanged.
 *
 * The profile belongs to the process and the error state is permanent, so
 * the calls run in four child processes: an operational module and a failed
 * one, each under the unrestricted profile and under CNSA 2.0. A DRBG or TLS
 * record key handle the parent prepared before the fork is the inherited
 * one. The first child
 * prints row=<name> for each function; the Makefile compares the names with
 * the functions oxicrypt.h declares. EXPECTED holds how many pairs each
 * child makes and how many it does not, so a fault dropped from a row and a
 * pair wrongly held to share an argument both fail the test.
 */

#define _GNU_SOURCE

#include "oxicrypt.h"
#include "oxicrypt-test.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME "test_aes_order_of_checks"
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define SENTINEL 0xA5
#define PROFILE_UNRESTRICTED 0
#define PROFILE_CNSA2 1

#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)
/* A range of 8 or more bytes from here ends past the top of the address
 * space. */
#define WRAP_PTR ((uint8_t *)(uintptr_t)(UINTPTR_MAX - 3))
/* Addresses in the upper half of a 64-bit address space, which no process
 * maps, for ranges too long to map. No call reads or writes them. */
#define UPPER_HALF ((uintptr_t)(SIZE_MAX / 2) + 1)
#define LONG_OUT ((uint8_t *)UPPER_HALF)
#define LONG_AAD ((const uint8_t *)(UPPER_HALF + UPPER_HALF / 2))

static const uint8_t KEY[32] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe};
/* An XTS-AES-256 key: Key_1 is KEY and Key_2 is zero, so they differ. The
 * second has equal halves. */
static const uint8_t XTS_KEY[64] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe};
static const uint8_t XTS_EQUAL[64] = {0};
static const uint8_t IV[16] = {0x12, 0x16, 0x42, 0xc4, 0x21, 0x8b, 0x39, 0x1c};
static const uint8_t AAD[16] = {0x71, 0x8d, 0x13};

/* Every output of a call, and every input placed over one. */
static union {
    uint8_t b[160];
    uint64_t q[20];
    void *p[20];
} outputs;
#define OUT (outputs.b)
#define OUT_LEN 64
#define OUT_IV (outputs.b + 96)
#define OUT_TAG (outputs.b + 112)
#define OUT_WORD ((void *)(outputs.b + 144))

/* The inputs that a length may run past, in mapped pages. */
enum {
    PLAIN,
    GCM_CT,
    CCM_CT,
    KW_CT,
    KW_CT_INVERSE,
    KWP_CT,
    KWP_CT_INVERSE,
    /* Of each TLS version, from its place here: the first record of a key,
     * the same with a changed tag, and the same with a length field over the
     * limit. */
    TLS13_RECORD,
    TLS12_RECORD = TLS13_RECORD + 3,
    INPUTS = TLS12_RECORD + 3,
};
#define SLOT 64
static uint8_t *page;
static uint8_t gcm_iv[12], gcm_tag[16], ccm_tag[16], mac[16], wrong_tag[16];

static OxiAesGcmKey *gcm, *gcm_spent;
static OxiAesCcmKey *ccm, *ccm_spent;
static OxiAesCbcKey *cbc;
static OxiAesCtrKey *ctr;
static OxiAesXtsKey *xts;
static OxiAesKwKey *kw;
static OxiAesCmacKey *cmac;

/* The DRBG handles: ready for use; held; never instantiated, and the same
 * held; instantiated by the parent, and the same held here; never
 * instantiated and held by the parent; and, under CNSA 2.0, of an algorithm
 * the profile refuses, the same held here, and the same held by the
 * parent. */
static OxiDrbg *ready, *held, *unseeded, *unseeded_held, *inherited, *inherited_held,
    *parent_held, *refused, *refused_held, *refused_parent_held;

static int failures;

enum { TLS13, TLS12, VERSIONS };
enum { SEAL, OPEN, DIRECTIONS };

/* TLS record key handles in place of the one a call would succeed on. `held`
 * is in use, `other` built for the other direction and `spent` at its limit;
 * a name of two holds both faults. The parent built the inherited ones. */
typedef struct {
    void *inherited, *inherited_held, *inherited_spent, *held, *held_other, *held_spent, *other,
        *other_spent, *spent;
} RecordHandles;
static RecordHandles record_handles[VERSIONS][DIRECTIONS];
/* The handles a call succeeds on, new for each call: a wrong tag closes its
 * key, and a record opens at one sequence number only. */
static void *record_key[VERSIONS][DIRECTIONS];

/* The arguments of one call, of any function. A function ignores those it
 * does not take. */
typedef struct {
    const RecordHandles *record;
    const void *key;
    const void *foreign;
    uintptr_t key_len;
    uintptr_t size;  /* tag_len, mac_len, data_unit_len or padding_len */
    uint64_t number; /* used, limit or content_type */
    OxiDrbg *drbg;
    const uint8_t *iv;
    uintptr_t iv_len;
    const uint8_t *aad;
    uintptr_t aad_len;
    const uint8_t *in;
    uintptr_t in_len;
    uint8_t *out;
    uintptr_t cap;
    uint8_t *iv_out;
    uint8_t *tag;
    void *word;
} Args;

/* What a fault fixes in a call. Two faults that fix one thing differently
 * cannot be in one call. */
enum {
    F_KEY = 1 << 0,
    F_KEY_LEN = 1 << 1,
    F_PARAMETER = 1 << 2,
    F_DRBG = 1 << 3,
    F_IV = 1 << 4,
    F_IV_LEN = 1 << 5,
    F_AAD = 1 << 6,
    F_AAD_LEN = 1 << 7,
    F_IN = 1 << 8,
    F_IN_LEN = 1 << 9,
    F_IN_PRESENT = 1 << 10,
    F_OUT = 1 << 11,
    F_CAP = 1 << 12,
    F_IV_OUT = 1 << 13,
    F_TAG = 1 << 14,
    F_WORD = 1 << 15,
    F_PADDING = 1 << 16,
};

static const struct {
    unsigned field;
    const char *reason;
} REASONS[] = {
    {F_KEY, "both are the key pointer"},
    {F_KEY_LEN, "both are key_len"},
    {F_PARAMETER, "both are the tag, MAC or data unit length, count, limit or content type"},
    {F_DRBG, "both are the DRBG handle"},
    {F_IV, "both are the IV, counter, nonce or data unit number pointer"},
    {F_IV_LEN, "both need a nonce length, and no length is both"},
    {F_AAD, "both are the aad pointer"},
    {F_AAD_LEN, "both are aad_len"},
    {F_IN, "both are the input pointer"},
    {F_IN_LEN, "both are the input length, and no length is both"},
    {F_IN_PRESENT, "one needs an input of no bytes and the other an input of some"},
    {F_OUT, "both are the output pointer"},
    {F_CAP, "both are the capacity of the output"},
    {F_IV_OUT, "both are iv_out"},
    {F_TAG, "both are the tag or MAC pointer"},
    {F_WORD, "both are out or written"},
    {F_PADDING, "both are padding_len"},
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
#define RESTRICTED OXI_RESULT_ALGORITHM_RESTRICTED
#define LEN OXI_RESULT_LENGTH_MISMATCH
#define PAYLOAD OXI_RESULT_INVALID_PAYLOAD_LENGTH

#define FAULT_(id, text, place, code, fixes, first, body)                                \
    static void apply_##id(Args *a) { body; }                                            \
    static const Fault id = {text, place, code, fixes, first, apply_##id};
#define FAULT(id, text, place, code, fixes, body) FAULT_(id, text, place, code, fixes, 0, body)

/* Step 1, NULL for a required pointer. */
FAULT(null_key, "NULL key", 10, NUL, F_KEY, a->key = NULL)
FAULT(null_key_empty, "NULL key, key_len 0", 10, NUL, F_KEY | F_KEY_LEN,
      (a->key = NULL, a->key_len = 0))
FAULT(null_drbg, "NULL DRBG", 10, NUL, F_DRBG, a->drbg = NULL)
FAULT(null_iv, "NULL IV, counter or data unit number", 10, NUL, F_IV, a->iv = NULL)
FAULT(null_iv_out, "NULL iv_out", 10, NUL, F_IV_OUT, a->iv_out = NULL)
FAULT(null_tag, "NULL tag or MAC", 10, NUL, F_TAG, a->tag = NULL)
FAULT(null_word, "NULL out or written", 10, NUL, F_WORD, a->word = NULL)
FAULT(null_record, "NULL record", 10, NUL, F_IN | F_IN_PRESENT, a->in = NULL)
FAULT(null_record_out, "NULL record_out or content_out", 10, NUL, F_OUT, a->out = NULL)

/* Step 1, the rest. */
FAULT(foreign_key, "handle of another mode", 11, INV, F_KEY, a->key = a->foreign)
FAULT(null_nonce, "NULL nonce with a length", 11, INV, F_IV, a->iv = NULL)
FAULT(null_aad, "NULL aad with a length", 11, INV, F_AAD, a->aad = NULL)
FAULT(null_in, "NULL input with a length", 11, INV, F_IN | F_IN_PRESENT, a->in = NULL)
FAULT(null_out, "NULL output with a length", 11, INV, F_OUT | F_IN_PRESENT, a->out = NULL)
FAULT(null_out_cap, "NULL out with an out_cap", 11, INV, F_OUT, a->out = NULL)
FAULT(huge_key_len, "key_len above SIZE_MAX / 2", 11, INV, F_KEY_LEN, a->key_len = TOO_LONG)
FAULT(huge_nonce_len, "nonce_len above SIZE_MAX / 2", 11, INV, F_IV_LEN, a->iv_len = TOO_LONG)
FAULT(huge_aad_len, "aad_len above SIZE_MAX / 2", 11, INV, F_AAD_LEN, a->aad_len = TOO_LONG)
FAULT(huge_in_len, "input length above SIZE_MAX / 2", 11, INV, F_IN_LEN, a->in_len = TOO_LONG)
FAULT(huge_cap, "out_cap above SIZE_MAX / 2", 11, INV, F_CAP, a->cap = TOO_LONG)
FAULT(wrapping_key, "key past the address space", 11, INV, F_KEY, a->key = WRAP_PTR)
FAULT(wrapping_in, "input past the address space", 11, INV, F_IN | F_IN_PRESENT,
      a->in = WRAP_PTR)
FAULT(wrapping_word, "out past the address space", 11, INV, F_WORD, a->word = WRAP_PTR)
FAULT(out_over_key, "out over key", 11, INV, F_KEY | F_WORD, (a->key = OUT, a->word = OUT))
FAULT(out_over_in, "output over input", 11, INV, F_IN | F_IN_PRESENT | F_OUT,
      (a->in = OUT, a->out = OUT))
FAULT(mac_over_msg, "mac over msg", 11, INV, F_IN | F_IN_PRESENT | F_TAG,
      (a->in = OUT, a->tag = OUT))
FAULT(in_over_handle, "input over the handle", 11, INV, F_IN | F_IN_PRESENT | F_KEY,
      a->in = a->key)
FAULT(word_over_handle, "out over the handle", 11, INV, F_KEY | F_WORD,
      a->word = (void *)(uintptr_t)a->key)
FAULT(huge_padding, "padding_len above SIZE_MAX / 2", 11, INV, F_PADDING, a->size = TOO_LONG)
FAULT(wrapping_iv, "IV value or salt past the address space", 11, INV, F_IV, a->iv = WRAP_PTR)
FAULT(out_over_iv, "out over the IV value or salt", 11, INV, F_IV | F_WORD,
      (a->iv = OUT, a->word = OUT))

/* Step 3. */
FAULT(bad_key_len, "17-byte key", 30, INV, F_KEY_LEN, a->key_len = 17)
FAULT(refused_key, "16-byte key the profile refuses", 31, RESTRICTED, F_KEY_LEN, a->key_len = 16)
/* XTS takes no 16-byte key. Its smaller key, for AES-128, is 32 bytes. */
FAULT(refused_xts_key, "32-byte XTS key the profile refuses", 31, RESTRICTED, F_KEY_LEN,
      a->key_len = 32)

/* Step 4. */
FAULT(drbg_refused, "DRBG the profile refuses", 40, RESTRICTED, F_DRBG, a->drbg = refused)
FAULT(drbg_refused_held, "DRBG the profile refuses, in use", 40, RESTRICTED, F_DRBG,
      a->drbg = refused_held)
FAULT(drbg_refused_parent_held, "DRBG the profile refuses, held across a fork", 40, RESTRICTED,
      F_DRBG, a->drbg = refused_parent_held)
FAULT(drbg_inherited, "DRBG inherited across a fork", 41, INV, F_DRBG, a->drbg = inherited)
FAULT(drbg_inherited_held, "DRBG inherited and in use", 41, INV, F_DRBG,
      a->drbg = inherited_held)
FAULT(drbg_parent_held, "DRBG held across a fork, never instantiated", 41, INV, F_DRBG,
      a->drbg = parent_held)
FAULT(drbg_held, "DRBG in use", 42, OXI_RESULT_BUSY, F_DRBG, a->drbg = held)
FAULT(drbg_unseeded_held, "DRBG in use, never instantiated", 42, OXI_RESULT_BUSY, F_DRBG,
      a->drbg = unseeded_held)
FAULT(record_inherited, "record key inherited across a fork", 41, INV, F_KEY,
      a->key = a->record->inherited)
FAULT(record_inherited_held, "record key inherited and in use", 41, INV, F_KEY,
      a->key = a->record->inherited_held)
FAULT(record_inherited_spent, "record key inherited and at its limit", 41, INV, F_KEY,
      a->key = a->record->inherited_spent)
FAULT(record_held, "record key in use", 42, OXI_RESULT_BUSY, F_KEY, a->key = a->record->held)
FAULT(record_held_other, "record key in use, of the other direction", 42, OXI_RESULT_BUSY,
      F_KEY, a->key = a->record->held_other)
FAULT(record_held_spent, "record key in use, at its limit", 42, OXI_RESULT_BUSY, F_KEY,
      a->key = a->record->held_spent)
FAULT(record_other, "record key of the other direction", 43, INV, F_KEY,
      a->key = a->record->other)
FAULT(record_other_spent, "record key of the other direction, at its limit", 43, INV, F_KEY,
      a->key = a->record->other_spent)
FAULT(record_spent, "record key at its limit", 44, OXI_RESULT_KEY_EXHAUSTED, F_KEY,
      a->key = a->record->spent)

/* Step 5. A length over its limit leaves the input where it is, in mapped
 * pages, and moves the output to make room. */
#define SHORT_INPUT 12
FAULT(bad_tag_len, "tag or MAC length 7", 50, INV, F_PARAMETER, a->size = 7)
FAULT(bad_gcm_count, "count 2^32 + 1", 50, INV, F_PARAMETER,
      a->number = ((uint64_t)1 << 32) + 1)
FAULT(bad_ccm_count, "count 2^61 + 1", 50, INV, F_PARAMETER,
      a->number = ((uint64_t)1 << 61) + 1)
FAULT(bad_limit, "limit 0", 50, INV, F_PARAMETER, a->number = 0)
FAULT(xts_short_unit, "data unit length 15", 50, INV, F_PARAMETER, a->size = 15)
FAULT(xts_equal_halves, "XTS key of equal halves", 50, INV, F_KEY, a->key = XTS_EQUAL)
FAULT(short_nonce, "6-byte nonce", 50, OXI_RESULT_INVALID_NONCE_LENGTH, F_IV_LEN,
      a->iv_len = 6)
/* Under a 13-byte nonce: a nonce of no valid length has no such limit. */
FAULT_(ccm_long_in, "2^16-byte payload under a 13-byte nonce", 51, PAYLOAD, F_IN_LEN | F_IV_LEN,
       1, (a->in_len = 1u << 16, a->out = LONG_OUT))
FAULT(cbc_empty, "empty CBC input", 50, PAYLOAD, F_IN_LEN | F_IN_PRESENT, a->in_len = 0)
FAULT(cbc_ragged, "31-byte CBC input", 51, OXI_RESULT_NOT_BLOCK_ALIGNED, F_IN_LEN,
      a->in_len = 31)
FAULT(wrap_short, "12-byte input", 50, LEN, F_IN_LEN, a->in_len = SHORT_INPUT)
FAULT(wrap_empty, "empty input", 50, LEN, F_IN_LEN | F_IN_PRESENT, a->in_len = 0)
FAULT(xts_wrong_len, "31-byte input for a 32-byte data unit", 50, LEN, F_IN_LEN, a->in_len = 31)
FAULT(small_cap, "output capacity 8", 52, OXI_RESULT_BUFFER_TOO_SMALL, F_CAP, a->cap = 8)
FAULT(no_content_type, "content type 0", 50, INV, F_PARAMETER, a->number = 0)
FAULT(long_content, "2^14 + 1 bytes of content", 51, PAYLOAD, F_IN_LEN,
      a->in_len = (1u << 14) + 1)
FAULT(long_padding, "2^14 bytes of padding beside content", 51, PAYLOAD, F_PADDING,
      a->size = 1u << 14)
FAULT(long_record, "length field over the limit", 50, PAYLOAD, F_IN, a->in += 2 * SLOT)
FAULT(cut_record, "record one byte short", 51, LEN, F_IN_LEN, a->in_len -= 1)
FAULT(headless_record, "4 bytes of a record", 51, LEN, F_IN | F_IN_LEN, a->in_len = 4)
/* The bytes at PLAIN are zero, a length field of 0 among them. */
FAULT(empty_record, "length field under the least", 51, LEN, F_IN, a->in = page + PLAIN * SLOT)
#if SIZE_MAX > 0xFFFFFFFFu
#define POW2(n) ((uintptr_t)1 << (n))
#define LONG_INPUT(id, text, place, code, len)                                           \
    FAULT_(id, text, place, code, F_IN_LEN, 1, (a->in_len = (len), a->out = LONG_OUT))
LONG_INPUT(gcm_long_in, "2^36 - 31-byte text", 50, PAYLOAD, POW2(36) - 31)
FAULT_(gcm_long_aad, "2^61-byte aad", 51, OXI_RESULT_INVALID_AAD_LENGTH, F_AAD_LEN, 1,
       (a->aad_len = POW2(61), a->aad = LONG_AAD))
LONG_INPUT(kw_wrap_long, "2^57-byte plaintext", 51, PAYLOAD, POW2(57))
LONG_INPUT(kw_wrap_long_ragged, "2^57 + 1-byte plaintext", 50, LEN, POW2(57) + 1)
LONG_INPUT(kw_unwrap_long, "2^57 + 8-byte ciphertext", 51, PAYLOAD, POW2(57) + 8)
LONG_INPUT(kw_unwrap_long_ragged, "2^57 + 9-byte ciphertext", 50, LEN, POW2(57) + 9)
FAULT(kwp_wrap_long, "2^32-byte plaintext", 51, PAYLOAD, F_IN_LEN, a->in_len = POW2(32))
FAULT(kwp_unwrap_long, "2^32 + 8-byte ciphertext", 51, PAYLOAD, F_IN_LEN,
      a->in_len = POW2(32) + 8)
FAULT(kwp_unwrap_long_ragged, "2^32 + 9-byte ciphertext", 50, LEN, F_IN_LEN,
      a->in_len = POW2(32) + 9)
#define ON_64_BIT(...) __VA_ARGS__
#else
#define ON_64_BIT(...)
#endif

/* Step 6. */
FAULT(gcm_exhausted, "GCM key at its limit", 60, OXI_RESULT_KEY_EXHAUSTED, F_KEY,
      a->key = gcm_spent)
FAULT(ccm_exhausted, "CCM key at its limit", 60, OXI_RESULT_KEY_EXHAUSTED, F_KEY,
      a->key = ccm_spent)
FAULT(drbg_unseeded, "DRBG never instantiated", 60, OXI_RESULT_UNINSTANTIATED, F_DRBG,
      a->drbg = unseeded)
FAULT(bad_tag, "wrong tag or MAC", 60, OXI_RESULT_TAG_MISMATCH, F_TAG, a->tag = wrong_tag)
/* The bytes at PLAIN are no wrapped key. */
FAULT(bad_icv, "wrong integrity check value", 60, OXI_RESULT_TAG_MISMATCH, F_IN,
      a->in = page + PLAIN * SLOT)
FAULT(bad_record_tag, "record with a changed tag", 60, OXI_RESULT_TAG_MISMATCH, F_IN,
      a->in += SLOT)

/* Each function's call, from Args. */
#define CALL(sym, ...)                                                                   \
    static int call_##sym(const Args *a) { return sym(__VA_ARGS__); }
CALL(oxi_aes_gcm_key_new, a->key, a->key_len, a->word)
CALL(oxi_aes_gcm_key_new_with_count, a->key, a->key_len, a->number, a->word)
CALL(oxi_aes_gcm_key_new_with_limit, a->key, a->key_len, a->number, a->word)
CALL(oxi_aes_gcm_key_invocations, a->key, a->word)
CALL(oxi_aes_gcm_seal, a->key, a->drbg, a->aad, a->aad_len, a->in, a->in_len, a->out, a->iv_out,
     a->tag)
CALL(oxi_aes_gcm_open, a->key, a->iv, a->aad, a->aad_len, a->in, a->in_len, a->tag, a->out)
CALL(oxi_aes_ccm_key_new, a->key, a->key_len, a->size, a->word)
CALL(oxi_aes_ccm_key_new_with_count, a->key, a->key_len, a->size, a->number, a->word)
CALL(oxi_aes_ccm_key_invocations, a->key, a->word)
CALL(oxi_aes_ccm_seal, a->key, a->iv, a->iv_len, a->aad, a->aad_len, a->in, a->in_len, a->out,
     a->tag)
CALL(oxi_aes_ccm_open, a->key, a->iv, a->iv_len, a->aad, a->aad_len, a->in, a->in_len, a->tag,
     a->out)
CALL(oxi_aes_cbc_key_new, a->key, a->key_len, a->word)
CALL(oxi_aes_cbc_encrypt, a->key, a->iv, a->in, a->in_len, a->out)
CALL(oxi_aes_cbc_decrypt, a->key, a->iv, a->in, a->in_len, a->out)
CALL(oxi_aes_ctr_key_new, a->key, a->key_len, a->word)
CALL(oxi_aes_ctr, a->key, a->iv, a->in, a->in_len, a->out)
CALL(oxi_aes_xts_key_new, a->key, a->key_len, a->size, a->word)
CALL(oxi_aes_xts_encrypt, a->key, a->iv, a->in, a->in_len, a->out)
CALL(oxi_aes_xts_decrypt, a->key, a->iv, a->in, a->in_len, a->out)
CALL(oxi_aes_kw_key_new, a->key, a->key_len, a->word)
CALL(oxi_aes_kw_wrap, a->key, a->in, a->in_len, a->out)
CALL(oxi_aes_kw_unwrap, a->key, a->in, a->in_len, a->out)
CALL(oxi_aes_kw_wrap_inverse, a->key, a->in, a->in_len, a->out)
CALL(oxi_aes_kw_unwrap_inverse, a->key, a->in, a->in_len, a->out)
CALL(oxi_aes_kwp_wrap, a->key, a->in, a->in_len, a->out, a->cap, a->word)
CALL(oxi_aes_kwp_unwrap, a->key, a->in, a->in_len, a->out, a->cap, a->word)
CALL(oxi_aes_kwp_wrap_inverse, a->key, a->in, a->in_len, a->out, a->cap, a->word)
CALL(oxi_aes_kwp_unwrap_inverse, a->key, a->in, a->in_len, a->out, a->cap, a->word)
CALL(oxi_aes_cmac_key_new, a->key, a->key_len, a->size, a->word)
CALL(oxi_aes_cmac, a->key, a->in, a->in_len, a->tag)
CALL(oxi_aes_cmac_verify, a->key, a->in, a->in_len, a->tag)
/* Of a record function: its handle, and `tag` as `content_type_out`. */
#define RECORD_KEY(a) ((void *)(uintptr_t)(a)->key)
CALL(oxi_aes_tls13_seal_key_new, a->key, a->key_len, a->iv, a->word)
CALL(oxi_aes_tls13_open_key_new, a->key, a->key_len, a->iv, 0, a->word)
CALL(oxi_aes_tls13_seal, RECORD_KEY(a), (uint8_t)a->number, a->in, a->in_len, a->size, a->out,
     a->cap, a->word)
CALL(oxi_aes_tls13_open, RECORD_KEY(a), a->in, a->in_len, a->out, a->cap, a->tag, a->word)
CALL(oxi_aes_tls13_key_records_left, RECORD_KEY(a), a->word)
CALL(oxi_aes_tls12_seal_key_new, a->key, a->key_len, a->iv, a->word)
CALL(oxi_aes_tls12_open_key_new, a->key, a->key_len, a->iv, a->word)
CALL(oxi_aes_tls12_seal, RECORD_KEY(a), (uint8_t)a->number, a->in, a->in_len, a->out, a->cap,
     a->word)
CALL(oxi_aes_tls12_open, RECORD_KEY(a), a->in, a->in_len, a->out, a->cap, a->tag, a->word)
CALL(oxi_aes_tls12_key_records_left, RECORD_KEY(a), a->word)

/* Valid arguments. */
static Args base(const void *key, int input, uintptr_t in_len) {
    Args a = {
        .key = key,
        .foreign = key == (const void *)gcm ? (const void *)ccm : (const void *)gcm,
        .key_len = sizeof(KEY),
        .size = 16,
        .number = 1,
        .drbg = ready,
        .iv = IV,
        .iv_len = 13,
        .aad = AAD,
        .aad_len = sizeof(AAD),
        .in = page + (size_t)input * SLOT,
        .in_len = in_len,
        .out = OUT,
        .cap = OUT_LEN,
        .iv_out = OUT_IV,
        .tag = OUT_TAG,
        .word = OUT_WORD,
    };
    return a;
}

static Args with_tag(Args a, const uint8_t *tag) {
    a.tag = (uint8_t *)(uintptr_t)tag;
    return a;
}

static Args with_iv(Args a, const uint8_t *iv) {
    a.iv = iv;
    return a;
}

static Args with_key_len(Args a, uintptr_t key_len) {
    a.key_len = key_len;
    return a;
}

/* Builds a record key from KEY and the first bytes of IV. */
static int new_record_key(int version, int direction, void **out) {
    const uintptr_t n = sizeof(KEY);
    if (version == TLS13) {
        return direction == SEAL ? oxi_aes_tls13_seal_key_new(KEY, n, IV, (OxiAesTls13Key **)out)
                                 : oxi_aes_tls13_open_key_new(KEY, n, IV, 0,
                                                              (OxiAesTls13Key **)out);
    }
    return direction == SEAL ? oxi_aes_tls12_seal_key_new(KEY, n, IV, (OxiAesTls12Key **)out)
                             : oxi_aes_tls12_open_key_new(KEY, n, IV, (OxiAesTls12Key **)out);
}

/* The length of a record of 32 bytes of content without padding. */
static const uintptr_t RECORD_LEN[VERSIONS] = {54, 61};
/* Room for one with the 16 bytes of padding of `base`. */
#define RECORD_CAP 80

/* Valid arguments of a record function, on a new key while the module can
 * make one. */
static Args record(int version, int direction, int input, uintptr_t in_len) {
    void **key = &record_key[version][direction];
    if (oxi_is_operational()) {
        if (version == TLS13) {
            oxi_aes_tls13_key_free(*key);
        } else {
            oxi_aes_tls12_key_free(*key);
        }
        if (new_record_key(version, direction, key) != 0) {
            fprintf(stderr, NAME ": no new record key\n");
            failures++;
        }
    }
    Args a = base(*key, input, in_len);
    a.record = &record_handles[version][direction];
    a.foreign = record_key[!version][direction];
    a.cap = RECORD_CAP;
    return a;
}

#define VALID(id, value)                                                                \
    static Args valid_##id(void) { return value; }
VALID(new_key, base(KEY, PLAIN, 32))
VALID(gcm_count, base(gcm, PLAIN, 32))
VALID(ccm_count, base(ccm, PLAIN, 32))
VALID(gcm_seal, base(gcm, PLAIN, 32))
VALID(gcm_open, with_iv(with_tag(base(gcm, GCM_CT, 32), gcm_tag), gcm_iv))
VALID(ccm_seal, base(ccm, PLAIN, 32))
VALID(ccm_open, with_tag(base(ccm, CCM_CT, 32), ccm_tag))
VALID(cbc, base(cbc, PLAIN, 32))
VALID(ctr, base(ctr, PLAIN, 32))
VALID(new_xts_key, with_key_len(base(XTS_KEY, PLAIN, 32), sizeof(XTS_KEY)))
VALID(xts, base(xts, PLAIN, 32))
VALID(kw_wrap, base(kw, PLAIN, 32))
VALID(kw_unwrap, base(kw, KW_CT, 40))
VALID(kw_unwrap_inverse, base(kw, KW_CT_INVERSE, 40))
VALID(kwp_unwrap, base(kw, KWP_CT, 40))
VALID(kwp_unwrap_inverse, base(kw, KWP_CT_INVERSE, 40))
VALID(cmac, base(cmac, PLAIN, 32))
VALID(cmac_verify, with_tag(base(cmac, PLAIN, 32), mac))
VALID(tls13_seal, record(TLS13, SEAL, PLAIN, 32))
VALID(tls13_open, record(TLS13, OPEN, TLS13_RECORD, RECORD_LEN[TLS13]))
VALID(tls12_seal, record(TLS12, SEAL, PLAIN, 32))
VALID(tls12_open, record(TLS12, OPEN, TLS12_RECORD, RECORD_LEN[TLS12]))

#define MAX_FAULTS 32
typedef struct {
    const char *name;
    int (*call)(const Args *);
    Args (*valid)(void);
    const Fault *faults[MAX_FAULTS];
} Row;

#define NEW_KEY_FAULTS                                                                   \
    &null_key, &null_key_empty, &null_word, &huge_key_len, &wrapping_key, &wrapping_word, \
        &out_over_key, &bad_key_len, &refused_key
#define COUNT_FAULTS &null_key, &null_word, &foreign_key, &wrapping_word, &word_over_handle
#define IN_OUT_FAULTS                                                                    \
    &null_key, &foreign_key, &null_in, &huge_in_len, &wrapping_in, &out_over_in
#define KW_FAULTS IN_OUT_FAULTS, &null_out, &wrap_short
#define KWP_FAULTS IN_OUT_FAULTS, &null_word, &null_out_cap, &huge_cap
#define NEW_RECORD_KEY_FAULTS NEW_KEY_FAULTS, &null_iv, &wrapping_iv, &out_over_iv
#define RECORD_COUNT_FAULTS                                                              \
    COUNT_FAULTS, &record_inherited, &record_inherited_held, &record_held
/* What a seal and an open refuse alike, on their pointers and their key. */
#define RECORD_FAULTS                                                                    \
    &null_key, &foreign_key, &huge_in_len, &wrapping_in, &out_over_in, &null_record_out, \
        &null_word, &huge_cap, &record_inherited, &record_inherited_held,                \
        &record_inherited_spent, &record_held, &record_held_other, &record_held_spent,   \
        &record_other, &record_other_spent, &record_spent, &small_cap
#define RECORD_SEAL_FAULTS RECORD_FAULTS, &null_in, &long_content
#define RECORD_OPEN_FAULTS                                                               \
    RECORD_FAULTS, &null_record, &null_tag, &long_record, &cut_record, &headless_record, \
        &empty_record, &bad_record_tag

#define ROW(sym, valid, ...) {#sym, call_##sym, valid_##valid, {__VA_ARGS__}}
static const Row ROWS[] = {
    ROW(oxi_aes_gcm_key_new, new_key, NEW_KEY_FAULTS),
    ROW(oxi_aes_gcm_key_new_with_count, new_key, NEW_KEY_FAULTS, &bad_gcm_count),
    ROW(oxi_aes_gcm_key_new_with_limit, new_key, NEW_KEY_FAULTS, &bad_limit),
    ROW(oxi_aes_gcm_key_invocations, gcm_count, COUNT_FAULTS),
    ROW(oxi_aes_gcm_seal, gcm_seal, IN_OUT_FAULTS, &null_drbg, &null_iv_out, &null_tag, &null_aad,
        &null_out, &huge_aad_len, &drbg_refused, &drbg_refused_held, &drbg_refused_parent_held,
        &drbg_inherited, &drbg_inherited_held, &drbg_parent_held, &drbg_held,
        &drbg_unseeded_held, ON_64_BIT(&gcm_long_in, &gcm_long_aad, ) &gcm_exhausted,
        &drbg_unseeded),
    ROW(oxi_aes_gcm_open, gcm_open, IN_OUT_FAULTS, &null_iv, &null_tag, &null_aad, &null_out,
        &huge_aad_len, ON_64_BIT(&gcm_long_in, &gcm_long_aad, ) &bad_tag),
    ROW(oxi_aes_ccm_key_new, new_key, NEW_KEY_FAULTS, &bad_tag_len),
    ROW(oxi_aes_ccm_key_new_with_count, new_key, NEW_KEY_FAULTS, &bad_tag_len, &bad_ccm_count),
    ROW(oxi_aes_ccm_key_invocations, ccm_count, COUNT_FAULTS),
    ROW(oxi_aes_ccm_seal, ccm_seal, IN_OUT_FAULTS, &null_tag, &null_nonce, &null_aad, &null_out,
        &huge_nonce_len, &huge_aad_len, &short_nonce, &ccm_long_in, &ccm_exhausted),
    ROW(oxi_aes_ccm_open, ccm_open, IN_OUT_FAULTS, &null_tag, &null_nonce, &null_aad, &null_out,
        &huge_nonce_len, &huge_aad_len, &ccm_exhausted, &bad_tag),
    ROW(oxi_aes_cbc_key_new, new_key, NEW_KEY_FAULTS),
    ROW(oxi_aes_cbc_encrypt, cbc, IN_OUT_FAULTS, &null_iv, &null_out, &cbc_empty, &cbc_ragged),
    ROW(oxi_aes_cbc_decrypt, cbc, IN_OUT_FAULTS, &null_iv, &null_out, &cbc_empty, &cbc_ragged),
    ROW(oxi_aes_ctr_key_new, new_key, NEW_KEY_FAULTS),
    ROW(oxi_aes_ctr, ctr, IN_OUT_FAULTS, &null_iv, &null_out),
    ROW(oxi_aes_xts_key_new, new_xts_key, &null_key, &null_key_empty, &null_word, &huge_key_len,
        &wrapping_key, &wrapping_word, &out_over_key, &bad_key_len, &refused_xts_key,
        &xts_short_unit, &xts_equal_halves),
    ROW(oxi_aes_xts_encrypt, xts, IN_OUT_FAULTS, &null_iv, &null_out, &wrap_empty,
        &xts_wrong_len),
    ROW(oxi_aes_xts_decrypt, xts, IN_OUT_FAULTS, &null_iv, &null_out, &wrap_empty,
        &xts_wrong_len),
    ROW(oxi_aes_kw_key_new, new_key, NEW_KEY_FAULTS),
    ROW(oxi_aes_kw_wrap, kw_wrap, KW_FAULTS, ON_64_BIT(&kw_wrap_long, &kw_wrap_long_ragged)),
    ROW(oxi_aes_kw_unwrap, kw_unwrap, KW_FAULTS,
        ON_64_BIT(&kw_unwrap_long, &kw_unwrap_long_ragged, ) &bad_icv),
    ROW(oxi_aes_kw_wrap_inverse, kw_wrap, KW_FAULTS,
        ON_64_BIT(&kw_wrap_long, &kw_wrap_long_ragged)),
    ROW(oxi_aes_kw_unwrap_inverse, kw_unwrap_inverse, KW_FAULTS,
        ON_64_BIT(&kw_unwrap_long, &kw_unwrap_long_ragged, ) &bad_icv),
    ROW(oxi_aes_kwp_wrap, kw_wrap, KWP_FAULTS, &wrap_empty, ON_64_BIT(&kwp_wrap_long, )
        &small_cap),
    ROW(oxi_aes_kwp_unwrap, kwp_unwrap, KWP_FAULTS, &wrap_short,
        ON_64_BIT(&kwp_unwrap_long, &kwp_unwrap_long_ragged, ) &bad_icv),
    ROW(oxi_aes_kwp_wrap_inverse, kw_wrap, KWP_FAULTS, &wrap_empty, ON_64_BIT(&kwp_wrap_long, )
        &small_cap),
    ROW(oxi_aes_kwp_unwrap_inverse, kwp_unwrap_inverse, KWP_FAULTS, &wrap_short,
        ON_64_BIT(&kwp_unwrap_long, &kwp_unwrap_long_ragged, ) &bad_icv),
    ROW(oxi_aes_cmac_key_new, new_key, NEW_KEY_FAULTS, &bad_tag_len),
    ROW(oxi_aes_cmac, cmac, &null_key, &foreign_key, &null_tag, &null_in, &huge_in_len,
        &wrapping_in, &mac_over_msg),
    ROW(oxi_aes_cmac_verify, cmac_verify, &null_key, &foreign_key, &null_tag, &null_in,
        &huge_in_len, &wrapping_in, &in_over_handle, &bad_tag),
    ROW(oxi_aes_tls13_seal_key_new, new_key, NEW_RECORD_KEY_FAULTS),
    ROW(oxi_aes_tls13_open_key_new, new_key, NEW_RECORD_KEY_FAULTS),
    ROW(oxi_aes_tls13_seal, tls13_seal, RECORD_SEAL_FAULTS, &huge_padding, &no_content_type,
        &long_padding),
    ROW(oxi_aes_tls13_open, tls13_open, RECORD_OPEN_FAULTS),
    ROW(oxi_aes_tls13_key_records_left, tls13_open, RECORD_COUNT_FAULTS),
    ROW(oxi_aes_tls12_seal_key_new, new_key, NEW_RECORD_KEY_FAULTS),
    ROW(oxi_aes_tls12_open_key_new, new_key, NEW_RECORD_KEY_FAULTS),
    ROW(oxi_aes_tls12_seal, tls12_seal, RECORD_SEAL_FAULTS),
    ROW(oxi_aes_tls12_open, tls12_open, RECORD_OPEN_FAULTS),
    ROW(oxi_aes_tls12_key_records_left, tls12_open, RECORD_COUNT_FAULTS),
};

_Static_assert(COUNT(ROWS) == 41, "a row for each oxi_aes_* function that returns int");

/* Whether a fault needs the CNSA 2.0 profile. */
static int needs_cnsa2(const Fault *f) {
    return f->code == RESTRICTED;
}

/* Makes one call with the faults f and g, each of which may be NULL, and
 * checks its code and, for a refusal, that no output was written. */
static void check(const Row *row, const Fault *f, const Fault *g, int want) {
    Args a = row->valid();
    if (g != NULL && g->first) {
        const Fault *t = f;
        f = g;
        g = t;
    }
    if (f != NULL) {
        f->apply(&a);
    }
    if (g != NULL) {
        g->apply(&a);
    }
    memset(outputs.b, SENTINEL, sizeof(outputs.b));
    int rc = row->call(&a);
    const char *one = f != NULL ? f->name : "valid arguments";
    const char *two = g != NULL ? g->name : "nothing else";
    if (rc != want) {
        fprintf(stderr, "%s, %s with %s: rc=%d, expected %d\n", row->name, one, two, rc, want);
        failures++;
    }
    for (size_t i = 0; want != 0 && i < sizeof(outputs.b); i++) {
        if (outputs.b[i] != SENTINEL) {
            fprintf(stderr, "%s, %s with %s: output byte %zu written\n", row->name, one, two, i);
            failures++;
            break;
        }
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
 * shows which check comes first; in a failed module, the pairs of a fault
 * with the module state. `same_code`: made, with one code. `not_made`: both
 * faults fix one argument. */
typedef struct {
    int ordered;
    int same_code;
    int not_made;
} Pairs;

/* The pairs of each child, by profile and then by module state. The rows of
 * a 32-bit target lack the faults that need a length of 2^32 or more. A
 * fault or row added above changes these numbers: read the pairs the test
 * prints before entering the new ones. */
static const Pairs EXPECTED[2][2] = {
#if SIZE_MAX > 0xFFFFFFFFu
    {{1410, 223, 538}, {470, 0, 0}},
    {{132, 0, 63}, {17, 0, 0}},
#else
    {{1244, 223, 506}, {452, 0, 0}},
    {{126, 0, 63}, {17, 0, 0}},
#endif
};

/* Every fault of a row alone and every two together, in an operational
 * module. Under CNSA 2.0, only those with a fault the profile makes. */
static void operational_row(const Row *row, int cnsa2, Pairs *pairs) {
    check(row, NULL, NULL, 0);
    for (size_t i = 0; i < MAX_FAULTS && row->faults[i] != NULL; i++) {
        const Fault *f = row->faults[i];
        if (needs_cnsa2(f) == cnsa2) {
            check(row, f, NULL, f->code);
        }
        for (size_t j = i + 1; j < MAX_FAULTS && row->faults[j] != NULL; j++) {
            const Fault *g = row->faults[j];
            if ((needs_cnsa2(f) || needs_cnsa2(g)) != cnsa2 ||
                (STEP(f) == STEP(g) && (STEP(f) == 6 || f->code == g->code))) {
                continue;
            }
            const char *reason = shared_reason(f, g);
            if (reason != NULL) {
                printf("%s: not made: %s (%d) with %s (%d): %s\n", row->name, f->name, f->code,
                       g->name, g->code, reason);
                pairs->not_made++;
                continue;
            }
            const Fault *earlier = f->place < g->place ? f : g;
            check(row, f, g, earlier->code);
            if (f->code == g->code) {
                printf("%s: no order shown: %s with %s: both %d\n", row->name, f->name, g->name,
                       f->code);
                pairs->same_code++;
            } else {
                pairs->ordered++;
            }
        }
    }
}

/* Each fault of a row in a module that is not operational. */
static void failed_row(const Row *row, int cnsa2, Pairs *pairs) {
    check(row, NULL, NULL, OXI_RESULT_NOT_OPERATIONAL);
    for (size_t i = 0; i < MAX_FAULTS && row->faults[i] != NULL; i++) {
        const Fault *f = row->faults[i];
        if (needs_cnsa2(f) == cnsa2) {
            check(row, f, NULL, STEP(f) == 1 ? f->code : OXI_RESULT_NOT_OPERATIONAL);
            pairs->ordered++;
        }
    }
}

static void hold_record_key(int version, void *key) {
    if (version == TLS13) {
        oxi_test_hold_tls13_key(key, 1);
    } else {
        oxi_test_hold_tls12_key(key, 1);
    }
}

/* Puts a key at the limit of its direction: 2^24.5 sealed records, rounded
 * down, or 2^64 - 1 opened ones. */
static void spend_record_key(int version, int direction, void *key) {
    const uint64_t limit = direction == SEAL ? 23726566 : UINT64_MAX;
    if (version == TLS13) {
        oxi_test_set_tls13_sequence(key, limit);
    } else {
        oxi_test_set_tls12_sequence(key, limit);
    }
}

/* The record handles of every kind that this process builds, and the holds
 * it takes on the inherited ones. Returns 0 when each was built. */
static int prepare_record_handles(void) {
    int rc = 0;
    for (int v = 0; v < VERSIONS; v++) {
        for (int d = 0; d < DIRECTIONS; d++) {
            RecordHandles *h = &record_handles[v][d];
            rc |= new_record_key(v, d, &record_key[v][d]) | new_record_key(v, d, &h->held) |
                  new_record_key(v, !d, &h->held_other) | new_record_key(v, d, &h->held_spent) |
                  new_record_key(v, !d, &h->other) | new_record_key(v, !d, &h->other_spent) |
                  new_record_key(v, d, &h->spent);
            spend_record_key(v, d, h->held_spent);
            spend_record_key(v, !d, h->other_spent);
            spend_record_key(v, d, h->spent);
            hold_record_key(v, h->held);
            hold_record_key(v, h->held_other);
            hold_record_key(v, h->held_spent);
            hold_record_key(v, h->inherited_held);
        }
    }
    return rc;
}

/* The record handles a child inherits, and the records it opens. Returns 0
 * when each was built. */
static int prepare_inherited_records(void) {
    static const int AT[VERSIONS] = {TLS13_RECORD, TLS12_RECORD};
    int rc = 0;
    for (int v = 0; v < VERSIONS; v++) {
        for (int d = 0; d < DIRECTIONS; d++) {
            RecordHandles *h = &record_handles[v][d];
            rc |= new_record_key(v, d, &h->inherited) | new_record_key(v, d, &h->inherited_held) |
                  new_record_key(v, d, &h->inherited_spent);
            spend_record_key(v, d, h->inherited_spent);
        }
        uint8_t *good = page + (size_t)AT[v] * SLOT, *tag = good + SLOT, *length = tag + SLOT;
        const uint8_t *plain = page + PLAIN * SLOT;
        uintptr_t written = 0;
        void *key = NULL;
        rc |= new_record_key(v, SEAL, &key);
        rc |= v == TLS13 ? oxi_aes_tls13_seal(key, 23, plain, 32, 0, good, SLOT, &written)
                         : oxi_aes_tls12_seal(key, 23, plain, 32, good, SLOT, &written);
        rc |= written != RECORD_LEN[v];
        memcpy(tag, good, RECORD_LEN[v]);
        tag[RECORD_LEN[v] - 1] ^= 1;
        memcpy(length, good, RECORD_LEN[v]);
        length[3] = 0xff;
    }
    return rc;
}

static int run_rows(int cnsa2, int failed) {
    /* The handles this process must prepare itself. */
    if (prepare_record_handles() != 0) {
        fprintf(stderr, NAME ": record key setup failed\n");
        return 1;
    }
    if (oxi_hmac_drbg_sha384_new_rbg(&ready) != 0 || oxi_drbg_instantiate(ready, NULL, 0) != 0 ||
        oxi_hmac_drbg_sha384_new_rbg(&held) != 0 || oxi_drbg_instantiate(held, NULL, 0) != 0 ||
        oxi_hmac_drbg_sha384_new_rbg(&unseeded) != 0 ||
        oxi_hmac_drbg_sha384_new_rbg(&unseeded_held) != 0 ||
        oxi_ctr_drbg_aes128_new_rbg(&refused) != 0 ||
        oxi_ctr_drbg_aes128_new_rbg(&refused_held) != 0) {
        fprintf(stderr, NAME ": DRBG setup failed\n");
        return 1;
    }
    oxi_test_hold_busy(held, 1);
    oxi_test_hold_busy(unseeded_held, 1);
    oxi_test_hold_busy(inherited_held, 1);
    oxi_test_hold_busy(refused_held, 1);
    if (failed) {
        const char *label = NULL;
        oxi_test_fail_next_on_demand();
        (void)oxi_entropy_on_demand_test(&label);
    }
    if (oxi_is_operational() != !failed) {
        fprintf(stderr, NAME ": the module is in the wrong state\n");
        return 1;
    }
    Pairs pairs = {0, 0, 0};
    for (size_t i = 0; i < COUNT(ROWS); i++) {
        if (failed) {
            failed_row(&ROWS[i], cnsa2, &pairs);
        } else {
            operational_row(&ROWS[i], cnsa2, &pairs);
            if (!cnsa2) {
                printf("row=%s\n", ROWS[i].name);
            }
        }
    }
    const int profile = cnsa2 ? PROFILE_CNSA2 : PROFILE_UNRESTRICTED;
    const char *state = failed ? "failed" : "operational";
    printf(NAME ": profile %d, %s: %d functions, pairs: %d ordered, %d of one code, "
                "%d not made; %d failures\n",
           profile, state, (int)COUNT(ROWS), pairs.ordered, pairs.same_code, pairs.not_made,
           failures);
    const Pairs *want = &EXPECTED[cnsa2][failed];
    if (pairs.ordered != want->ordered || pairs.same_code != want->same_code ||
        pairs.not_made != want->not_made) {
        fprintf(stderr,
                NAME ": profile %d, %s: expected %d pairs ordered, %d of one code and %d not "
                     "made\n",
                profile, state, want->ordered, want->same_code, want->not_made);
        failures++;
    }
    return failures != 0;
}

/* Runs `body` in a child process. Returns 0 when it returned 0 there. */
static int in_child(int (*body)(int, int), int first, int second) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        perror(NAME ": fork");
        return 1;
    }
    if (pid == 0) {
        exit(body(first, second));
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, NAME ": a child process failed\n");
        return 1;
    }
    return 0;
}

/* Initialises the module, makes the keys and the valid inputs, and the DRBG
 * handles a child inherits, and runs the rows in two children. */
static int under_profile(int cnsa2, int unused) {
    (void)unused;
    size_t page_len = (size_t)sysconf(_SC_PAGESIZE);
    page = mmap(NULL, page_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED || page_len < INPUTS * SLOT) {
        fprintf(stderr, NAME ": mmap failed\n");
        return 1;
    }
    const uintptr_t n = sizeof(KEY);
    uintptr_t written = 0;
    OxiDrbg *d = NULL;
    const uint8_t *plain = page + PLAIN * SLOT;
    if (oxi_init(cnsa2 ? PROFILE_CNSA2 : PROFILE_UNRESTRICTED) != 0 ||
        oxi_aes_gcm_key_new(KEY, n, &gcm) != 0 ||
        oxi_aes_gcm_key_new_with_count(KEY, n, (uint64_t)1 << 32, &gcm_spent) != 0 ||
        oxi_aes_ccm_key_new(KEY, n, 16, &ccm) != 0 ||
        oxi_aes_ccm_key_new_with_count(KEY, n, 16, (uint64_t)1 << 61, &ccm_spent) != 0 ||
        oxi_aes_cbc_key_new(KEY, n, &cbc) != 0 || oxi_aes_ctr_key_new(KEY, n, &ctr) != 0 ||
        oxi_aes_xts_key_new(XTS_KEY, sizeof(XTS_KEY), 32, &xts) != 0 ||
        oxi_aes_kw_key_new(KEY, n, &kw) != 0 ||
        oxi_aes_cmac_key_new(KEY, n, 16, &cmac) != 0 ||
        oxi_hmac_drbg_sha384_new_rbg(&d) != 0 || oxi_drbg_instantiate(d, NULL, 0) != 0 ||
        oxi_aes_gcm_seal(gcm, d, AAD, sizeof(AAD), plain, 32, page + GCM_CT * SLOT, gcm_iv,
                         gcm_tag) != 0 ||
        oxi_aes_ccm_seal(ccm, IV, 13, AAD, sizeof(AAD), plain, 32, page + CCM_CT * SLOT,
                         ccm_tag) != 0 ||
        oxi_aes_cmac(cmac, plain, 32, mac) != 0 ||
        oxi_aes_kw_wrap(kw, plain, 32, page + KW_CT * SLOT) != 0 ||
        oxi_aes_kw_wrap_inverse(kw, plain, 32, page + KW_CT_INVERSE * SLOT) != 0 ||
        oxi_aes_kwp_wrap(kw, plain, 32, page + KWP_CT * SLOT, SLOT, &written) != 0 ||
        oxi_aes_kwp_wrap_inverse(kw, plain, 32, page + KWP_CT_INVERSE * SLOT, SLOT, &written) !=
            0 ||
        oxi_hmac_drbg_sha384_new_rbg(&inherited) != 0 ||
        oxi_drbg_instantiate(inherited, NULL, 0) != 0 ||
        oxi_hmac_drbg_sha384_new_rbg(&inherited_held) != 0 ||
        oxi_drbg_instantiate(inherited_held, NULL, 0) != 0 ||
        oxi_ctr_drbg_aes128_new_rbg(&parent_held) != 0 ||
        oxi_ctr_drbg_aes128_new_rbg(&refused_parent_held) != 0 ||
        prepare_inherited_records() != 0) {
        fprintf(stderr, NAME ": setup failed\n");
        return 1;
    }
    oxi_test_hold_busy(parent_held, 1);
    oxi_test_hold_busy(refused_parent_held, 1);
    return in_child(run_rows, cnsa2, 0) + in_child(run_rows, cnsa2, 1);
}

int main(void) {
    if (in_child(under_profile, 0, 0) + in_child(under_profile, 1, 0) != 0) {
        return 2;
    }
    printf(NAME ": OK enumerated=%zu\n", COUNT(ROWS));
    return 0;
}
