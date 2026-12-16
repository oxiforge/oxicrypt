/* Return codes of the four oxi_tls13_* functions, in the order oxicrypt.h
 * documents, and their outputs (RFC 8446 §7.1).
 *
 * Every call writes into one buffer: the output, with 16 fill bytes on each
 * side. After each refusal the test checks which of two things happened:
 * nothing was written (the output and both guards hold the fill), or the
 * output holds zeros for its out_len bytes and both guards hold the fill.
 *
 * In a child process before oxi_init, for each function: a NULL label or
 * out with a non-zero length returns NullPointer = 10 and a secret_len above
 * SIZE_MAX / 2 returns InvalidInput = 5, writing nothing, before the module
 * state; a valid call, an empty label, a NULL label with length 0 and a
 * NULL out with length 0 each return NotOperational = 1 and zeroize the
 * output, so the state comes before the label; an out_len one over 255
 * blocks returns 1 and writes nothing.
 *
 * In one child process for each restricting profile (1, CNSA 2.0; 2,
 * CNSA 1.0; 3, Migration), each of which admits no TLS 1.3 service, the
 * same calls return the same codes with AlgorithmRestricted = 6 in place
 * of 1.
 *
 * Under profile 0, for each function:
 *   - each of secret, label, context and out passed NULL with a non-zero
 *     length returns 10, and a secret_len, label_len or context_len above
 *     SIZE_MAX / 2 returns 5, each writing nothing; for each pair of
 *     adjacent inputs, the first NULL with the second too long returns 10,
 *     and the first too long with the second NULL returns 5; a context_len
 *     too long with out NULL returns 5, and a NULL context with an empty
 *     label returns 10;
 *   - an empty label, a NULL label with length 0, a label of 250 bytes and
 *     a context of 256 bytes each return 5 and zeroize the output; a label
 *     of 249 bytes and a context of 255 bytes each return 0;
 *   - an out_len one over 255 blocks returns 5 and writes nothing, also with
 *     an empty label; an out_len of exactly 255 blocks returns 0, writes
 *     within its last eight bytes and writes nothing past its end;
 *   - an out_len of 0 returns 5 and writes nothing, with out NULL or not.
 *
 * Expected values: the two SHA-256 functions return, for three RFC 8448 §3
 * derivations, the bytes that document gives: "c hs traffic" with the
 * transcript hash of ClientHello and ServerHello (32 bytes), and the
 * server's handshake "key" (16 bytes) and "iv" (12 bytes) with an empty
 * context passed as NULL. RFC 8448 has no SHA-384 trace and no SHA-384
 * value is compared here: the two SHA-384 functions are driven for their
 * refusals, with a successful call checked for its code and for writing
 * within its length.
 *
 * Each function driven prints row=<name> in the parent and
 * state_row=<state>:<name> in each child; the Makefile compares them with
 * the oxi_tls13_* functions oxicrypt.h declares. Built with
 * OXICRYPT_EXPECT_SONAME defined (the Makefile's dynamic link), the library
 * that defines the functions must be named, and record the SONAME,
 * liboxicrypt_ffi.so.4.
 *
 * Not produced here: NotOperational = 1 from a module that leaves the
 * operational state before the output is copied, which the library's unit
 * test tls13_copy_refused_zeroes_output covers by a refusal injected into
 * the copy. The Error state is test_integrity_unsigned's.
 */

#define _GNU_SOURCE
#include "oxicrypt.h"
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define FILL 0xA5
#define GUARD 16
#define EXPECTED_SONAME "liboxicrypt_ffi.so.4"
#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)
/* The longest output of either hash, plus one. */
#define OUT_MAX (255 * 48 + 1)

static int failures;

static uint8_t buffer[GUARD + OUT_MAX + GUARD];
#define OUT (buffer + GUARD)
static uint8_t secret[48], label[256], context[256];

typedef int (*Tls13)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, const uint8_t *,
                     uintptr_t, uint8_t *, uintptr_t);

typedef struct {
    const char *name;
    Tls13 f;
    size_t max_out;
    int has_vectors;
} Function;

static const Function FUNCTIONS[] = {
    {"oxi_tls13_hkdf_expand_label_sha256", oxi_tls13_hkdf_expand_label_sha256, 255 * 32, 1},
    {"oxi_tls13_hkdf_expand_label_sha384", oxi_tls13_hkdf_expand_label_sha384, 255 * 48, 0},
    {"oxi_tls13_derive_secret_sha256", oxi_tls13_derive_secret_sha256, 255 * 32, 1},
    {"oxi_tls13_derive_secret_sha384", oxi_tls13_derive_secret_sha384, 255 * 48, 0},
};
#define N_FUNCTIONS (sizeof FUNCTIONS / sizeof FUNCTIONS[0])

/* RFC 8448 §3. */
typedef struct {
    const char *what, *secret, *label, *context, *expanded;
} Vector;

static const Vector VECTORS[] = {
    {"c hs traffic", "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac",
     "c hs traffic", "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
     "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"},
    {"server handshake key", "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
     "key", "", "3fce516009c21727d0f2e4e86ee403bc"},
    {"server handshake iv", "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
     "iv", "", "5d313eb2671276ee13000b30"},
};
#define N_VECTORS (sizeof VECTORS / sizeof VECTORS[0])

static void expect(const char *name, const char *check, int rc, int want) {
    if (rc != want) {
        fprintf(stderr, "%s, %s: rc=%d, expected %d\n", name, check, rc, want);
        failures++;
    }
}

static void expect_true(const char *name, const char *check, int ok) {
    if (!ok) {
        fprintf(stderr, "%s, %s: failed\n", name, check);
        failures++;
    }
}

static int all(const uint8_t *b, size_t len, uint8_t v) {
    for (size_t i = 0; i < len; i++)
        if (b[i] != v) return 0;
    return 1;
}

/* Nothing written: the output's `len` bytes and both guards hold the fill. */
static int untouched(size_t len) { return all(buffer, GUARD + len + GUARD, FILL); }

/* Zeroized: the output's `len` bytes are zero and both guards hold the
 * fill. */
static int zeroized(size_t len) {
    return all(buffer, GUARD, FILL) && all(OUT, len, 0) && all(OUT + len, GUARD, FILL);
}

static void fill(void) { memset(buffer, FILL, sizeof buffer); }

/* One refusal that writes nothing to an output of `len` bytes. */
#define REFUSE(fn, check, call, want, len)                                                \
    do {                                                                                  \
        fill();                                                                           \
        expect(fn, check, (call), (want));                                                \
        expect_true(fn, check, untouched(len));                                           \
    } while (0)

/* One refusal that zeroizes an output of `len` bytes. */
#define ZEROIZE(fn, check, call, want, len)                                               \
    do {                                                                                  \
        fill();                                                                           \
        expect(fn, check, (call), (want));                                                \
        expect_true(fn, check, zeroized(len));                                            \
    } while (0)

#define S secret, 32
#define L label, 5
#define C context, 32
#define LEN 32

/* The rows of a process that refuses a valid call: before oxi_init, where
 * `state_code` is NotOperational = 1, or under a restricting profile, where
 * it is AlgorithmRestricted = 6. */
static void restricted_rows(const Function *fn, const char *state, int state_code) {
    char check[128];
    const char *n = fn->name;
#define AT(what) (snprintf(check, sizeof check, "%s: %s", state, what), check)
    REFUSE(n, AT("NULL label"), fn->f(S, NULL, 5, C, OUT, LEN), OXI_RESULT_NULL_POINTER, LEN);
    REFUSE(n, AT("NULL out"), fn->f(S, L, C, NULL, LEN), OXI_RESULT_NULL_POINTER, LEN);
    REFUSE(n, AT("secret_len above SIZE_MAX / 2"), fn->f(secret, TOO_LONG, L, C, OUT, LEN),
           OXI_RESULT_INVALID_INPUT, LEN);
    ZEROIZE(n, AT("a valid call"), fn->f(S, L, C, OUT, LEN), state_code, LEN);
    ZEROIZE(n, AT("an empty label"), fn->f(S, label, 0, C, OUT, LEN), state_code, LEN);
    ZEROIZE(n, AT("NULL label, length 0"), fn->f(S, NULL, 0, C, OUT, LEN), state_code, LEN);
    REFUSE(n, AT("NULL out, length 0"), fn->f(S, L, C, NULL, 0), state_code, 0);
    REFUSE(n, AT("out_len one over 255 blocks"), fn->f(S, L, C, OUT, fn->max_out + 1),
           state_code, fn->max_out + 1);
#undef AT
    printf("state_row=%s:%s\n", state, n);
}

static void operational_rows(const Function *fn) {
    const char *n = fn->name;
    size_t over = fn->max_out + 1;
    /* Each pointer, in parameter order. */
    REFUSE(n, "NULL secret", fn->f(NULL, 32, L, C, OUT, LEN), OXI_RESULT_NULL_POINTER, LEN);
    REFUSE(n, "NULL label", fn->f(S, NULL, 5, C, OUT, LEN), OXI_RESULT_NULL_POINTER, LEN);
    REFUSE(n, "NULL context", fn->f(S, L, NULL, 32, OUT, LEN), OXI_RESULT_NULL_POINTER, LEN);
    REFUSE(n, "NULL out", fn->f(S, L, C, NULL, LEN), OXI_RESULT_NULL_POINTER, LEN);
    REFUSE(n, "secret_len above SIZE_MAX / 2", fn->f(secret, TOO_LONG, L, C, OUT, LEN),
           OXI_RESULT_INVALID_INPUT, LEN);
    REFUSE(n, "label_len above SIZE_MAX / 2", fn->f(S, label, TOO_LONG, C, OUT, LEN),
           OXI_RESULT_INVALID_INPUT, LEN);
    REFUSE(n, "context_len above SIZE_MAX / 2", fn->f(S, L, context, TOO_LONG, OUT, LEN),
           OXI_RESULT_INVALID_INPUT, LEN);
    REFUSE(n, "NULL secret with label_len too long",
           fn->f(NULL, 32, label, TOO_LONG, C, OUT, LEN), OXI_RESULT_NULL_POINTER, LEN);
    REFUSE(n, "secret_len too long with NULL label",
           fn->f(secret, TOO_LONG, NULL, 5, C, OUT, LEN), OXI_RESULT_INVALID_INPUT, LEN);
    REFUSE(n, "NULL label with context_len too long",
           fn->f(S, NULL, 5, context, TOO_LONG, OUT, LEN), OXI_RESULT_NULL_POINTER, LEN);
    REFUSE(n, "label_len too long with NULL context",
           fn->f(S, label, TOO_LONG, NULL, 32, OUT, LEN), OXI_RESULT_INVALID_INPUT, LEN);
    REFUSE(n, "context_len too long with NULL out",
           fn->f(S, L, context, TOO_LONG, NULL, LEN), OXI_RESULT_INVALID_INPUT, LEN);
    REFUSE(n, "NULL context with an empty label", fn->f(S, label, 0, NULL, 32, OUT, LEN),
           OXI_RESULT_NULL_POINTER, LEN);

    /* The label, the context and the output length. */
    ZEROIZE(n, "an empty label", fn->f(S, label, 0, C, OUT, LEN), OXI_RESULT_INVALID_INPUT,
            LEN);
    ZEROIZE(n, "NULL label, length 0", fn->f(S, NULL, 0, C, OUT, LEN),
            OXI_RESULT_INVALID_INPUT, LEN);
    ZEROIZE(n, "a label of 250 bytes", fn->f(S, label, 250, C, OUT, LEN),
            OXI_RESULT_INVALID_INPUT, LEN);
    ZEROIZE(n, "a context of 256 bytes", fn->f(S, L, context, 256, OUT, LEN),
            OXI_RESULT_INVALID_INPUT, LEN);
    REFUSE(n, "out_len one over 255 blocks", fn->f(S, L, C, OUT, over),
           OXI_RESULT_INVALID_INPUT, over);
    REFUSE(n, "out_len one over 255 blocks with an empty label",
           fn->f(S, label, 0, C, OUT, over), OXI_RESULT_INVALID_INPUT, over);

    /* Controls at each bound. */
    fill();
    expect(n, "a label of 249 bytes", fn->f(S, label, 249, C, OUT, LEN), OXI_RESULT_OK);
    fill();
    expect(n, "a context of 255 bytes", fn->f(S, L, context, 255, OUT, LEN), OXI_RESULT_OK);
    fill();
    expect(n, "out_len of 255 blocks", fn->f(S, L, C, OUT, fn->max_out), OXI_RESULT_OK);
    expect_true(n, "out_len of 255 blocks: written to its end and no further",
                !all(OUT + fn->max_out - 8, 8, FILL) && all(OUT + fn->max_out, GUARD, FILL) &&
                    all(buffer, GUARD, FILL));
    REFUSE(n, "out_len 0", fn->f(S, L, C, OUT, 0), OXI_RESULT_INVALID_INPUT, 0);
    REFUSE(n, "NULL out, length 0", fn->f(S, L, C, NULL, 0), OXI_RESULT_INVALID_INPUT, 0);
}

static size_t from_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    if (n > cap) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    return n;
}

static void vector_rows(const Function *fn) {
    for (size_t i = 0; i < N_VECTORS; i++) {
        const Vector *v = &VECTORS[i];
        uint8_t s[32], c[32], want[32];
        size_t s_len = from_hex(v->secret, s, sizeof s);
        size_t c_len = from_hex(v->context, c, sizeof c);
        size_t len = from_hex(v->expanded, want, sizeof want);
        if (s_len != 32 || len == 0 || c_len != strlen(v->context) / 2) {
            fprintf(stderr, "%s, %s: a vector does not parse\n", fn->name, v->what);
            failures++;
            continue;
        }
        fill();
        int rc = fn->f(s, s_len, (const uint8_t *)v->label, strlen(v->label),
                       c_len > 0 ? c : NULL, c_len, OUT, len);
        expect(fn->name, v->what, rc, OXI_RESULT_OK);
        expect_true(fn->name, v->what,
                    memcmp(OUT, want, len) == 0 && all(buffer, GUARD, FILL) &&
                        all(OUT + len, GUARD, FILL));
    }
}

static int not_operational_child(int unused) {
    (void)unused;
    for (size_t i = 0; i < N_FUNCTIONS; i++)
        restricted_rows(&FUNCTIONS[i], "poweroff", OXI_RESULT_NOT_OPERATIONAL);
    return failures != 0;
}

static int profile_child(int profile) {
    if (oxi_init(profile) != 0 || oxi_active_profile() != profile) {
        fprintf(stderr, "profile %d: oxi_init did not activate it\n", profile);
        return 1;
    }
    char state[16];
    snprintf(state, sizeof state, "profile%d", profile);
    for (size_t i = 0; i < N_FUNCTIONS; i++)
        restricted_rows(&FUNCTIONS[i], state, OXI_RESULT_ALGORITHM_RESTRICTED);
    return failures != 0;
}

/* Runs `body` in a child process with a 600-second alarm, so that a hang
 * is meant to fail the child rather than the run; no test drives a hang. */
static void in_child(const char *name, int (*body)(int), int arg) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "%s: fork failed\n", name);
        failures++;
        return;
    }
    if (pid == 0) {
        failures = 0;
        alarm(600);
        int rc = body(arg);
        fflush(NULL);
        _exit(rc);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: child failed (status %d)\n", name, status);
        failures++;
    }
}

#ifdef OXICRYPT_EXPECT_SONAME
/* The path and DT_SONAME of the object that defines
 * oxi_tls13_hkdf_expand_label_sha256, or NULLs. */
static void loaded_library(const char **path, const char **soname) {
    Dl_info info;
    struct link_map *map = NULL;
    *path = NULL;
    *soname = NULL;
    if (dladdr1((void *)oxi_tls13_hkdf_expand_label_sha256, &info, (void **)&map,
                RTLD_DL_LINKMAP) == 0 ||
        map == NULL)
        return;
    *path = map->l_name;
    const char *strtab = NULL;
    ElfW(Xword) offset = 0;
    int has_soname = 0;
    for (const ElfW(Dyn) *d = map->l_ld; d->d_tag != DT_NULL; d++) {
        /* The dynamic loader has already relocated DT_STRTAB to an address. */
        if (d->d_tag == DT_STRTAB) strtab = (const char *)d->d_un.d_ptr;
        if (d->d_tag == DT_SONAME) {
            offset = d->d_un.d_val;
            has_soname = 1;
        }
    }
    if (strtab != NULL && has_soname) *soname = strtab + offset;
}

static void library_name_rows(void) {
    const char *path, *soname;
    loaded_library(&path, &soname);
    const char *base = path != NULL ? strrchr(path, '/') : NULL;
    base = base != NULL ? base + 1 : path;
    if (base == NULL || strcmp(base, EXPECTED_SONAME) != 0 || soname == NULL ||
        strcmp(soname, EXPECTED_SONAME) != 0) {
        fprintf(stderr, "the loaded library is %s with SONAME %s, expected %s for both\n",
                path != NULL ? path : "(none)", soname != NULL ? soname : "(none)",
                EXPECTED_SONAME);
        failures++;
        return;
    }
    printf("library=%s\n", soname);
}
#endif

int main(void) {
#ifdef OXICRYPT_EXPECT_SONAME
    library_name_rows();
#endif
    for (size_t i = 0; i < sizeof secret; i++) secret[i] = (uint8_t)(0x11 + i);
    for (size_t i = 0; i < sizeof label; i++) label[i] = (uint8_t)('a' + i % 26);
    for (size_t i = 0; i < sizeof context; i++) context[i] = (uint8_t)(0x22 + i);

    /* Before oxi_init in this process, so each child's state is its own. */
    in_child("before oxi_init", not_operational_child, 0);
    in_child("profile 1", profile_child, 1);
    in_child("profile 2", profile_child, 2);
    in_child("profile 3", profile_child, 3);

    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init(Unrestricted) failed\n");
        return 1;
    }
    for (size_t i = 0; i < N_FUNCTIONS; i++) {
        operational_rows(&FUNCTIONS[i]);
        if (FUNCTIONS[i].has_vectors) vector_rows(&FUNCTIONS[i]);
        printf("row=%s\n", FUNCTIONS[i].name);
    }

    if (failures != 0) {
        fprintf(stderr, "test_tls13_kdf_codes: %d failures\n", failures);
        return 1;
    }
    printf("test_tls13_kdf_codes: OK (%zu functions)\n", N_FUNCTIONS);
    return 0;
}
