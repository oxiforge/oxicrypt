/* What each of the seven oxi_hmac_<hash>_verify functions returns: 0 for the
 * MAC the one-shot function writes, 22 for one that differs in a bit of its
 * first or of its last byte, and the code of each refusal oxicrypt.h states
 * for a call on an operational module under the unrestricted profile. Every
 * two of these faults that can stand in one call are made in one call, which
 * returns the code of the one checked first. Before oxi_init each function
 * returns 1, after its checks of the pointers and before the others.
 *
 * test_hash_order_of_checks covers the profile and a failed module.
 */

#include "hash_family.h"

#define NAME "test_hmac_verify_codes"
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define KEY_MIN 14
#define KEY_MAX 65536
#define MAC_MAX 64
/* A range of 9 or more bytes from here ends past the top of the address
 * space. */
#define WRAP_PTR ((uint8_t *)(uintptr_t)(UINTPTR_MAX - 7))

static const uint8_t MESSAGE[100] = "a message whose HMAC is received beside it";
static uint8_t long_key[KEY_MAX + 1];
/* The MAC of MESSAGE under FAMILY_KEY, and the same with a bit of its first
 * byte changed. */
static uint8_t right[MAC_MAX], wrong[MAC_MAX];

typedef struct {
    const uint8_t *key;
    uintptr_t key_len;
    const uint8_t *data;
    uintptr_t data_len;
    const uint8_t *mac;
} Args;

static const Args VALID = {FAMILY_KEY, sizeof(FAMILY_KEY), MESSAGE, sizeof(MESSAGE), right};

enum { KEY = 1, KEY_LEN = 2, DATA = 4, DATA_LEN = 8, MAC = 16 };

/* A fault sets the arguments `sets` names to those of `to`. `step` orders
 * the checks. */
typedef struct {
    const char *name;
    int step, code;
    unsigned sets;
    Args to;
} Fault;

enum { NULL_POINTER, RANGE, MODULE_STATE, KEY_LENGTH, ANSWER };

static const Fault FAULTS[] = {
    {"NULL key", NULL_POINTER, OXI_RESULT_NULL_POINTER, KEY, {.key = NULL}},
    {"NULL mac", NULL_POINTER, OXI_RESULT_NULL_POINTER, MAC, {.mac = NULL}},
    {"NULL data of length 1", RANGE, OXI_RESULT_INVALID_INPUT, DATA | DATA_LEN,
     {.data = NULL, .data_len = 1}},
    {"key past the address space", RANGE, OXI_RESULT_INVALID_INPUT, KEY, {.key = WRAP_PTR}},
    {"data past the address space", RANGE, OXI_RESULT_INVALID_INPUT, DATA, {.data = WRAP_PTR}},
    {"mac past the address space", RANGE, OXI_RESULT_INVALID_INPUT, MAC, {.mac = WRAP_PTR}},
    {"13-byte key", KEY_LENGTH, OXI_RESULT_INVALID_INPUT, KEY_LEN, {.key_len = KEY_MIN - 1}},
    {"65,537-byte key", KEY_LENGTH, OXI_RESULT_INVALID_INPUT, KEY | KEY_LEN,
     {.key = long_key, .key_len = KEY_MAX + 1}},
    {"wrong mac", ANSWER, OXI_RESULT_TAG_MISMATCH, MAC, {.mac = wrong}},
};
/* The 36 pairs less the eight whose two faults set one argument. */
#define PAIRS 28

static void apply(const Fault *f, Args *x) {
    if (f->sets & KEY) {
        x->key = f->to.key;
    }
    if (f->sets & KEY_LEN) {
        x->key_len = f->to.key_len;
    }
    if (f->sets & DATA) {
        x->data = f->to.data;
    }
    if (f->sets & DATA_LEN) {
        x->data_len = f->to.data_len;
    }
    if (f->sets & MAC) {
        x->mac = f->to.mac;
    }
}

static int verify(const algorithm *a, const Args *x) {
    return a->verify(x->key, x->key_len, x->data, x->data_len, x->mac);
}

static void before_init(const algorithm *a) {
    expect(a->verify_name, "before oxi_init", verify(a, &VALID), OXI_RESULT_NOT_OPERATIONAL);
    for (size_t i = 0; i < COUNT(FAULTS); i++) {
        Args x = VALID;
        apply(&FAULTS[i], &x);
        const int want =
            FAULTS[i].step < MODULE_STATE ? FAULTS[i].code : OXI_RESULT_NOT_OPERATIONAL;
        char what[80];
        snprintf(what, sizeof(what), "%s before oxi_init", FAULTS[i].name);
        expect(a->verify_name, what, verify(a, &x), want);
    }
}

static void faults(const algorithm *a) {
    int pairs = 0;
    for (size_t i = 0; i < COUNT(FAULTS); i++) {
        const Fault *f = &FAULTS[i];
        Args one = VALID;
        apply(f, &one);
        expect(a->verify_name, f->name, verify(a, &one), f->code);
        for (size_t j = i + 1; j < COUNT(FAULTS); j++) {
            const Fault *g = &FAULTS[j];
            if (f->sets & g->sets) {
                continue;
            }
            Args both = one;
            apply(g, &both);
            char what[80];
            snprintf(what, sizeof(what), "%s with %s", f->name, g->name);
            expect(a->verify_name, what, verify(a, &both), f->step <= g->step ? f->code : g->code);
            pairs++;
        }
    }
    expect(a->verify_name, "pairs of faults", pairs, PAIRS);
}

static void answers(const algorithm *a) {
    const char *n = a->verify_name;
    expect(n, "the MAC the one-shot function wrote", verify(a, &VALID), OXI_RESULT_OK);
    const uintptr_t changed[2] = {0, a->len - 1};
    for (int i = 0; i < 2; i++) {
        uint8_t mac[MAC_MAX];
        memcpy(mac, right, sizeof(mac));
        mac[changed[i]] ^= 0x01;
        Args x = VALID;
        x.mac = mac;
        expect(n, i == 0 ? "first byte changed" : "last byte changed", verify(a, &x),
               OXI_RESULT_TAG_MISMATCH);
    }

    /* The shortest and the longest key, and an empty message. */
    const uintptr_t key_lens[2] = {KEY_MIN, KEY_MAX};
    for (int i = 0; i < 2; i++) {
        uint8_t mac[MAC_MAX];
        expect(a->name, "key at a limit", a->one_shot(long_key, key_lens[i], NULL, 0, mac, a->len),
               OXI_RESULT_OK);
        const Args x = {long_key, key_lens[i], NULL, 0, mac};
        expect(n, "key at a limit", verify(a, &x), OXI_RESULT_OK);
    }
}

/* The MAC begins at the last byte of the data. A counter in the data is
 * raised until the MAC begins with that byte, one try in 256. */
static void mac_in_data(const algorithm *a) {
    const char *n = a->verify_name;
    uint8_t buffer[8 + MAC_MAX] = {0};
    uint8_t *const mac = buffer + 7;
    uint8_t computed[MAC_MAX];
    int found = 0;
    for (unsigned count = 0; count < 0x10000 && !found; count++) {
        buffer[0] = (uint8_t)count;
        buffer[1] = (uint8_t)(count >> 8);
        one_shot(a, buffer, 8, computed);
        found = computed[0] == buffer[7];
    }
    expect(n, "a message that ends as its MAC begins", found, 1);
    memcpy(mac, computed, a->len);
    const Args x = {FAMILY_KEY, sizeof(FAMILY_KEY), buffer, 8, mac};
    expect(n, "mac from the last byte of data", verify(a, &x), OXI_RESULT_OK);
    mac[a->len - 1] ^= 0x01;
    expect(n, "wrong mac from the last byte of data", verify(a, &x), OXI_RESULT_TAG_MISMATCH);

    Args inside = VALID;
    inside.mac = MESSAGE + 1;
    expect(n, "mac inside data", verify(a, &inside), OXI_RESULT_TAG_MISMATCH);
}

int main(void) {
    size_t macs = 0;
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        if (ALGORITHMS[i].type == HMAC) {
            before_init(&ALGORITHMS[i]);
        }
    }
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        if (a->type != HMAC) {
            continue;
        }
        one_shot(a, MESSAGE, sizeof(MESSAGE), right);
        memcpy(wrong, right, sizeof(wrong));
        wrong[0] ^= 0x01;
        answers(a);
        mac_in_data(a);
        faults(a);
        macs++;
    }
    expect(NAME, "functions", (int)macs, 7);
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK (%zu functions)\n", macs);
    return 0;
}
