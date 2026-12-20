/* The KWP length limits at the C boundary, in both cipher directions: a
 * plaintext of 1 to 2^32 - 8 bytes and a ciphertext of 16 to 2^32 bytes.
 *
 * The lengths are passed over a region of address space that is mapped for
 * reading and never touched, so no memory stands behind it. Before each
 * call `out` and `written` hold a sentinel, which must be unchanged after
 * it returns. The arms:
 *
 *   - a plaintext of 0 bytes, and a ciphertext of 8 bytes or of 2^32 + 1,
 *     return LengthMismatch = 23;
 *   - a plaintext of 2^32 - 7, 2^32 - 1 or 2^32 bytes, and a ciphertext of
 *     2^32 + 8, return InvalidPayloadLength = 26, although `out_cap` is too
 *     small as well;
 *   - a plaintext of 2^32 - 8 bytes returns BufferTooSmall = 11, which the
 *     function compares only for a length it accepts;
 *   - a ciphertext of 2^32 bytes returns Internal = 255 under a limit on
 *     the address space that the buffer for its output does not fit in: the
 *     function allocates that buffer only for a length it accepts.
 *
 * On a 32-bit target no length reaches 2^32. There the longest plaintext is
 * 2^32 - 16 bytes, above the SIZE_MAX / 2 the interface accepts for any
 * buffer, so only the lower limits are checked.
 */

#define _GNU_SOURCE

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>

#define NAME "test_aes_kwp_length_limits"
#define SENTINEL 0xA5
#define WRITTEN_SENTINEL ((uintptr_t)0xA5A5A5A5u)
#define OUT_LEN 8

static const uint8_t KEK[32] = {0x5A};

static int failures;

typedef int (*Kwp)(const OxiAesKwKey *, const uint8_t *, uintptr_t, uint8_t *, uintptr_t,
                   uintptr_t *);

/* Calls `f` on `len` bytes at `in` with an output of OUT_LEN bytes, and
 * checks the code and that nothing was written. */
static void refused(const char *f_name, Kwp f, const OxiAesKwKey *key, const uint8_t *in,
                    uintptr_t len, int want) {
    uint8_t out[OUT_LEN];
    uintptr_t written = WRITTEN_SENTINEL;
    memset(out, SENTINEL, sizeof(out));
    int rc = f(key, in, len, out, sizeof(out), &written);
    if (rc != want) {
        fprintf(stderr, NAME ", %s, %ju bytes: rc=%d, expected %d\n", f_name, (uintmax_t)len,
                rc, want);
        failures++;
    }
    for (size_t i = 0; i < sizeof(out); i++) {
        if (out[i] != SENTINEL) {
            fprintf(stderr, NAME ", %s, %ju bytes: out[%zu] written\n", f_name, (uintmax_t)len,
                    i);
            failures++;
            break;
        }
    }
    if (written != WRITTEN_SENTINEL) {
        fprintf(stderr, NAME ", %s, %ju bytes: written changed\n", f_name, (uintmax_t)len);
        failures++;
    }
}

#if SIZE_MAX > 0xFFFFFFFFu
#define TWO_POW_32 ((uintptr_t)1 << 32)
#define REGION_LEN (TWO_POW_32 + 8)
/* Room beside the mapped region for the process itself, and less than the
 * 2^32 - 8 bytes the output of the longest ciphertext takes. */
#define PROCESS_ROOM ((uintptr_t)1 << 31)

static void wrap_limits(const char *f_name, Kwp f, const OxiAesKwKey *key, const uint8_t *in) {
    refused(f_name, f, key, in, TWO_POW_32 - 8, OXI_RESULT_BUFFER_TOO_SMALL);
    refused(f_name, f, key, in, TWO_POW_32 - 7, OXI_RESULT_INVALID_PAYLOAD_LENGTH);
    refused(f_name, f, key, in, TWO_POW_32 - 1, OXI_RESULT_INVALID_PAYLOAD_LENGTH);
    refused(f_name, f, key, in, TWO_POW_32, OXI_RESULT_INVALID_PAYLOAD_LENGTH);
}

static void unwrap_limits(const char *f_name, Kwp f, const OxiAesKwKey *key,
                          const uint8_t *in) {
    struct rlimit before, lowered;
    if (getrlimit(RLIMIT_AS, &before) != 0) {
        perror(NAME ": getrlimit");
        failures++;
        return;
    }
    lowered = before;
    lowered.rlim_cur = REGION_LEN + PROCESS_ROOM;
    if (setrlimit(RLIMIT_AS, &lowered) != 0) {
        perror(NAME ": setrlimit");
        failures++;
        return;
    }
    /* The limit stays in force for the lengths over 2^32, so a library that
     * accepts one fails at once, without unwrapping 4 GiB. */
    refused(f_name, f, key, in, TWO_POW_32, OXI_RESULT_INTERNAL);
    refused(f_name, f, key, in, TWO_POW_32 + 8, OXI_RESULT_INVALID_PAYLOAD_LENGTH);
    refused(f_name, f, key, in, TWO_POW_32 + 1, OXI_RESULT_LENGTH_MISMATCH);
    if (setrlimit(RLIMIT_AS, &before) != 0) {
        perror(NAME ": setrlimit back");
        failures++;
    }
}

static int upper_limits(const OxiAesKwKey *key) {
    void *region = mmap(NULL, REGION_LEN, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                        -1, 0);
    if (region == MAP_FAILED) {
        perror(NAME ": mmap");
        return 1;
    }
    const uint8_t *in = region;
    wrap_limits("oxi_aes_kwp_wrap", oxi_aes_kwp_wrap, key, in);
    wrap_limits("oxi_aes_kwp_wrap_inverse", oxi_aes_kwp_wrap_inverse, key, in);
    unwrap_limits("oxi_aes_kwp_unwrap", oxi_aes_kwp_unwrap, key, in);
    unwrap_limits("oxi_aes_kwp_unwrap_inverse", oxi_aes_kwp_unwrap_inverse, key, in);
    munmap(region, REGION_LEN);
    return 0;
}
#else
static int upper_limits(const OxiAesKwKey *key) {
    (void)key;
    return 0;
}
#endif

/* The shortest plaintext, 1 byte, wraps to 16, and that ciphertext, the
 * shortest, unwraps to the byte. */
static void shortest_accepted(const char *name, Kwp wrap, Kwp unwrap, const OxiAesKwKey *key) {
    const uint8_t pt = 0x42;
    uint8_t ct[16], out[OUT_LEN];
    uintptr_t ct_len = 0, pt_len = 0;
    int wrapped = wrap(key, &pt, 1, ct, sizeof(ct), &ct_len);
    int unwrapped = unwrap(key, ct, sizeof(ct), out, sizeof(out), &pt_len);
    if (wrapped != 0 || ct_len != sizeof(ct) || unwrapped != 0 || pt_len != 1 || out[0] != pt) {
        fprintf(stderr, NAME ", %s, shortest: wrap rc=%d, unwrap rc=%d\n", name, wrapped,
                unwrapped);
        failures++;
    }
    refused(name, wrap, key, &pt, 0, OXI_RESULT_LENGTH_MISMATCH);
    refused(name, unwrap, key, ct, 8, OXI_RESULT_LENGTH_MISMATCH);
}

int main(void) {
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    OxiAesKwKey *key = NULL;
    if (oxi_aes_kw_key_new(KEK, sizeof(KEK), &key) != 0) {
        fprintf(stderr, NAME ": setup failed\n");
        return 1;
    }
    shortest_accepted("kwp", oxi_aes_kwp_wrap, oxi_aes_kwp_unwrap, key);
    shortest_accepted("kwp inverse", oxi_aes_kwp_wrap_inverse, oxi_aes_kwp_unwrap_inverse, key);
    int setup = upper_limits(key);
    oxi_aes_kw_key_free(key);
    if (setup != 0) {
        return 1;
    }

    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK\n");
    return 0;
}
