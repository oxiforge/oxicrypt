/* What oxi_hmac_verify returns for a handle of each of the seven HMACs, and
 * how it leaves the handle. A refusal for a pointer, for a handle of another
 * type or for a mac_len that is not the MAC length leaves it live: the next
 * update returns 0 and the MAC of the whole message verifies. An answer, 0
 * or 22, leaves it finalized: every later call returns 5.
 *
 * test_hash_handle_busy covers a handle in use, and test_hash_order_of_checks
 * a failed module, a handle held at a fork and the order of the checks. The
 * bound on the length of a message, and a module that fails during the call,
 * are covered by the Rust tests of the library.
 */

#include "hash_family.h"

#define NAME "test_hmac_verify_handle"
#define FN "oxi_hmac_verify"
#define MAC_MAX 64
#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)
/* A range of 9 or more bytes from here ends past the top of the address
 * space. */
#define WRAP_PTR ((uint8_t *)(uintptr_t)(UINTPTR_MAX - 7))

static const uint8_t MESSAGE[] = "a message absorbed in two parts";
#define FIRST 9
#define REST (sizeof(MESSAGE) - FIRST)

static void update(void *h, const uint8_t *data, uintptr_t len, const char *when, int want) {
    expect("oxi_hmac_update", when, oxi_hmac_update(h, data, len), want);
}

/* A handle that absorbed the whole message. */
static void *absorbed(const algorithm *a) {
    void *h = new_handle(a);
    update(h, MESSAGE, sizeof(MESSAGE), "whole message", 0);
    return h;
}

/* Every call but the free is refused, and writes nothing. The update is first
 * because either of the others would itself end a handle left live. */
static void is_finalized(void *h, const uint8_t *mac, uintptr_t len, const char *when) {
    uint8_t out[MAC_MAX];
    memset(out, 0xA5, sizeof(out));
    update(h, MESSAGE, FIRST, when, OXI_RESULT_INVALID_INPUT);
    expect(FN, when, oxi_hmac_verify(h, mac, len), OXI_RESULT_INVALID_INPUT);
    expect("oxi_hmac_finalize", when, oxi_hmac_finalize(h, out, sizeof(out)),
           OXI_RESULT_INVALID_INPUT);
    expect_unwritten("oxi_hmac_finalize", when, out, sizeof(out), 0xA5);
}

static void answers(const algorithm *a, const uint8_t *right) {
    void *h = absorbed(a);
    expect(FN, "the MAC of the message", oxi_hmac_verify(h, right, a->len), OXI_RESULT_OK);
    is_finalized(h, right, a->len, "after a MAC that verified");
    oxi_hmac_free(h);

    const uintptr_t changed[2] = {0, a->len - 1};
    for (int i = 0; i < 2; i++) {
        uint8_t mac[MAC_MAX];
        memcpy(mac, right, a->len);
        mac[changed[i]] ^= 0x80;
        h = absorbed(a);
        expect(FN, i == 0 ? "first byte changed" : "last byte changed",
               oxi_hmac_verify(h, mac, a->len), OXI_RESULT_TAG_MISMATCH);
        is_finalized(h, right, a->len, "after a MAC that did not verify");
        oxi_hmac_free(h);
    }
}

static void refusals(const algorithm *a, const uint8_t *right) {
    const uintptr_t len = a->len;
    /* One byte more than the MAC can be read. */
    uint8_t mac[MAC_MAX + 1] = {0};
    memcpy(mac, right, len);
    void *h = new_handle(a);
    update(h, MESSAGE, FIRST, "first part", 0);

    expect(FN, "NULL handle", oxi_hmac_verify(NULL, mac, len), OXI_RESULT_NULL_POINTER);
    expect(FN, "NULL mac", oxi_hmac_verify(h, NULL, len), OXI_RESULT_NULL_POINTER);
    expect(FN, "NULL mac of length 0", oxi_hmac_verify(h, NULL, 0), OXI_RESULT_NULL_POINTER);
    expect(FN, "mac past the address space", oxi_hmac_verify(h, WRAP_PTR, len),
           OXI_RESULT_INVALID_INPUT);
    expect(FN, "mac_len above SIZE_MAX / 2", oxi_hmac_verify(h, mac, TOO_LONG),
           OXI_RESULT_INVALID_INPUT);
    expect(FN, "mac in the handle", oxi_hmac_verify(h, (const uint8_t *)h + 8, len),
           OXI_RESULT_INVALID_INPUT);

    void *digest = NULL;
    expect("oxi_sha256_new", "handle of another type", oxi_sha256_new((OxiHash **)&digest), 0);
    expect(FN, "handle of another type", oxi_hmac_verify(digest, mac, len),
           OXI_RESULT_INVALID_INPUT);
    oxi_hash_free(digest);

    const uintptr_t lens[] = {0, 16, len - 1, len + 1};
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        expect(FN, "mac_len that is not the MAC length", oxi_hmac_verify(h, mac, lens[i]),
               OXI_RESULT_INVALID_INPUT);
        update(h, NULL, 0, "after a refused mac_len", 0);
    }

    update(h, MESSAGE + FIRST, REST, "after the refusals", 0);
    expect(FN, "after the refusals", oxi_hmac_verify(h, mac, len), OXI_RESULT_OK);
    oxi_hmac_free(h);
}

int main(void) {
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    int macs = 0;
    for (size_t i = 0; i < N_ALGORITHMS; i++) {
        const algorithm *a = &ALGORITHMS[i];
        if (a->type != HMAC) {
            continue;
        }
        uint8_t right[MAC_MAX];
        one_shot(a, MESSAGE, sizeof(MESSAGE), right);
        answers(a, right);
        refusals(a, right);
        macs++;
    }
    expect(NAME, "HMACs", macs, 7);
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK (%d HMACs)\n", macs);
    return 0;
}
