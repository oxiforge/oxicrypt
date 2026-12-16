/* Return codes and outputs of the six HKDF-Extract and HKDF-Expand functions,
 * oxi_hkdf_<hash>_extract and oxi_hkdf_<hash>_expand for SHA-256, SHA-384
 * and SHA-512, in the order oxicrypt.h documents.
 *
 * Every call writes into one buffer: the output, with 16 fill bytes on each
 * side. After each refusal the test checks that nothing was written: the
 * output and both guards hold the fill.
 *
 * In a child process before oxi_init, each function given valid inputs, and
 * expand given an okm_len of 255 × H + 1, returns NotOperational = 1; a NULL
 * salt or info with a non-zero length returns NullPointer = 10.
 *
 * In a child process under profile 1 (CNSA 2.0), the four SHA-256 and
 * SHA-384 functions, gated on the TLS 1.3 KDF services, return
 * AlgorithmRestricted = 6 for the same calls and 10 for the same NULL
 * inputs, and the two SHA-512 functions, gated on HKDF-SHA-512, which the
 * profile admits, return the NIST answer.
 *
 * Under profile 0, for each hash: extract and then expand return the
 * ACVP-Server KDA-HKDF-Sp800-56Cr2 answer of the hash, all 128 bytes
 * compared; and for each function each pointer passed NULL with a non-zero
 * length returns NullPointer = 10, a salt_len, ikm_len or info_len above
 * SIZE_MAX / 2 returns InvalidInput = 5, and for expand an okm_len of
 * 255 × H + 1 returns OutputTooLong = 12, each writing nothing.
 *
 * The test asserts it drove all six functions.
 *
 * Not produced here: NotOperational = 1 with a zeroized output from a module
 * that leaves the operational state before the output is copied, which the
 * library's unit test kdf_copy_refused_zeroes_output covers by a refusal
 * injected into the copy, and a failed extract derivation, which
 * hkdf_extract_failure_zeroes_prk_out covers with a failing stand-in.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define FILL 0xA5
#define GUARD 16
/* One byte over the longest length a pointer argument may have. */
#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)
/* The longest expand output of any hash, plus one. */
#define OUT_MAX (255 * 64 + 1)
/* The length of every KDA answer. */
#define DKM_LEN 128

static int failures;

static uint8_t buffer[GUARD + OUT_MAX + GUARD];
#define OUT (buffer + GUARD)

typedef int (*Extract)(const uint8_t *, uintptr_t, const uint8_t *, uintptr_t, uint8_t *);
typedef int (*Expand)(const uint8_t *, const uint8_t *, uintptr_t, uint8_t *, uintptr_t);

typedef struct {
    const char *extract_name, *expand_name;
    Extract extract;
    Expand expand;
    size_t h;
    /* Gated on a TLS 1.3 KDF service, which no CNSA profile admits. */
    int tls13;
    /* ACVP-Server KDA-HKDF-Sp800-56Cr2: the salt, the input keying
     * material Z || T, the fixed info uPartyInfo || vPartyInfo || l and the
     * derived keying material of 1,024 bits. */
    const char *salt, *ikm, *info, *dkm;
} Hash;

static const Hash HASHES[] = {
    {"oxi_hkdf_sha256_extract", "oxi_hkdf_sha256_expand", oxi_hkdf_sha256_extract,
     oxi_hkdf_sha256_expand, 32, 1,
     "8BBFE9D4349C1F9B3004922EE79FF9AA185D84B840AF0FCBC3D75B61C3CC0EC872D6AD97C1E5D8D4D8891B749DB7227BA894EBFB1AA8E13957AABA0C71F8244B",
     "9FC03A9C7EB2DAF9713282352350E2EEA3BE41289B0A3644EF0E9E17CC7A501F496C64D2F34A2047D01FEC52360AAC32758E16901AA52F10E6E97241D7D76A7509538FEC3DD3091D9D144914F004A76105A783E21CF11B7D21D107B94C0051C4",
     "E8C8ED349434B02E623C7B8BD036F41D0A5D7A070DFAA3E5DF1DBEEFC4D0AC77646B85ABE53551980015697AF589D736275542D8A6F018362EE862C9166FA752B7FA7BB23843DE9A5BDFA5D35E7200000400",
     "06040D7FC5A617C417FF3CAA86CEF905127B4AEAAA5AEF812A890361AC14BBB0283D0C8653FAECF981EABABE7608AD5C9C6B7058A43C6F605C5A887F717EC46FF9B72785346CF7542689BD1113DEA7F9C798872D2BAD21F03EACEB4B7C1CACBB23597D4B6C195BC4B0BC70D3F433B45290838727F279601D8A9B504C82814B42"},
    {"oxi_hkdf_sha384_extract", "oxi_hkdf_sha384_expand", oxi_hkdf_sha384_extract,
     oxi_hkdf_sha384_expand, 48, 1,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "09C735BE296268803E6BACA869FF59FBB60E8D3ADAFDFE8998855F2E7AC9E77F12653E31EB8E1C1640F9CB",
     "5CFCC6F93666386D84A5844848198675E5B0078C476442EC750FDCF3B756EB9A432ACE6E6D99F74D400EF43754D615DBAF223834BAF347BD8BE2342594EDA3BEFC62A3DCB7489949D9B44645B4C78FF467644C1FD242E07A9E2A00000400",
     "2BF97BD6D69AEBEF792C1B3CFB9AEB9DBE0C129FEFDAB97D89E267868D38EA007DD43C3CE465A1B56FB5D834C80C6AC144AA3F32086C51DE3E54E905345D558E94FBF3DA531C7921B18386DC43970A1E82587E738C1380944F6D7E353E09B5E5793E512F5517011794E6267A585B4872CA0413D01D8E70ED8C1AB49EAF00AE05"},
    {"oxi_hkdf_sha512_extract", "oxi_hkdf_sha512_expand", oxi_hkdf_sha512_extract,
     oxi_hkdf_sha512_expand, 64, 0,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
     "7EF34183DB836EDDE517096352C05A33C353F6DA42D4EC47068D0206D6BCED9B1704FA202B812855F80683B17F98F9D6D692B3B278CDFFC5AA906AEE1013E5D354C600D6C933CA5819",
     "062541BE30F303EED504238FFDFA595CC04ED2C4C4818B950A01D26E23B47D74A3CA8A64E8C5BA1ADE50A24768DDF25C38A4A58E1A291AE9453F5BB3F17F07C3F2DDD1DCFD7AE1E7E828E458CA8323C2C6720B046B481A8B20BBD3D2F08ACA80B388B19E00000400",
     "05248F79514D281ABD1ADCFE7ED390565BFEB5FA1E26460C53D5FD561A1BCF49B1F4C75EB8ECA2F7681C50DF951683B70D1CC3569D1F2A600A0E94BCB336FD5915321EFD1DCF0C470640E6A4706B47934C1AAC162BA570807C663C1F7D0539A32205DEC7E154BF740ED15BEF903E501DB5A962C2FEF9884E84DEC90CB1A3B057"},
};
#define N_HASHES (sizeof HASHES / sizeof HASHES[0])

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

static void fill(void) { memset(buffer, FILL, sizeof buffer); }

/* Nothing written outside an output of `len` bytes: the guard before it and
 * every byte of the buffer after it hold the fill. */
static int only_output(size_t len) {
    return all(buffer, GUARD, FILL) && all(OUT + len, sizeof buffer - GUARD - len, FILL);
}

/* One refusal that writes nothing to an output of `len` bytes. */
#define REFUSE(fn, check, call, want, len)                                                \
    do {                                                                                  \
        fill();                                                                           \
        expect(fn, check, (call), (want));                                                \
        expect_true(fn, check, untouched(len));                                           \
    } while (0)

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

/* The decoded KDA case of one hash. */
typedef struct {
    uint8_t salt[128], ikm[96], info[104], dkm[DKM_LEN];
    size_t salt_len, ikm_len, info_len;
} Case;

static int decode(const Hash *h, Case *c) {
    c->salt_len = from_hex(h->salt, c->salt, sizeof c->salt);
    c->ikm_len = from_hex(h->ikm, c->ikm, sizeof c->ikm);
    c->info_len = from_hex(h->info, c->info, sizeof c->info);
    if (c->salt_len == 0 || c->ikm_len == 0 || c->info_len == 0 ||
        from_hex(h->dkm, c->dkm, sizeof c->dkm) != DKM_LEN) {
        fprintf(stderr, "%s: the KDA case does not parse\n", h->extract_name);
        failures++;
        return 0;
    }
    return 1;
}

/* Extract and then expand give the KDA answer of the hash, every byte
 * compared, and neither writes past its output. */
static void kda_rows(const Hash *h) {
    Case c;
    if (!decode(h, &c)) return;
    uint8_t prk[64];
    fill();
    expect(h->extract_name, "NIST KDA case",
           h->extract(c.salt, c.salt_len, c.ikm, c.ikm_len, OUT), OXI_RESULT_OK);
    expect_true(h->extract_name, "NIST KDA case: nothing past the PRK", only_output(h->h));
    memcpy(prk, OUT, h->h);
    fill();
    expect(h->expand_name, "NIST KDA case", h->expand(prk, c.info, c.info_len, OUT, DKM_LEN),
           OXI_RESULT_OK);
    expect_true(h->expand_name, "NIST KDA case: the 128 bytes",
                memcmp(OUT, c.dkm, DKM_LEN) == 0);
    expect_true(h->expand_name, "NIST KDA case: nothing past the output", only_output(DKM_LEN));
}

static const uint8_t SALT[16] = {1}, IKM[32] = {2}, PRK[64] = {3}, INFO[8] = {4};

/* A process that refuses every valid call with `code`: a valid call and an
 * okm_len one over 255 blocks return `code`, which comes after the pointer
 * checks, so a NULL input with a non-zero length still returns
 * NullPointer = 10. Each writes nothing. */
static void refused_rows(const Hash *h, const char *state, int code) {
    char check[96];
    const char *x = h->extract_name, *e = h->expand_name;
    size_t over = 255 * h->h + 1;
#define AT(what) (snprintf(check, sizeof check, "%s: %s", state, what), check)
    REFUSE(x, AT("a valid call"), h->extract(SALT, sizeof SALT, IKM, sizeof IKM, OUT), code,
           h->h);
    REFUSE(e, AT("a valid call"), h->expand(PRK, INFO, sizeof INFO, OUT, DKM_LEN), code,
           DKM_LEN);
    REFUSE(e, AT("okm_len one over 255 blocks"), h->expand(PRK, INFO, sizeof INFO, OUT, over),
           code, over);
    REFUSE(x, AT("NULL salt"), h->extract(NULL, sizeof SALT, IKM, sizeof IKM, OUT),
           OXI_RESULT_NULL_POINTER, h->h);
    REFUSE(e, AT("NULL info"), h->expand(PRK, NULL, sizeof INFO, OUT, DKM_LEN),
           OXI_RESULT_NULL_POINTER, DKM_LEN);
#undef AT
}

static int not_operational_child(int unused) {
    (void)unused;
    for (size_t i = 0; i < N_HASHES; i++)
        refused_rows(&HASHES[i], "before oxi_init", OXI_RESULT_NOT_OPERATIONAL);
    return failures != 0;
}

static int cnsa2_child(int unused) {
    (void)unused;
    if (oxi_init(1) != 0 || oxi_active_profile() != 1) {
        fprintf(stderr, "profile 1: oxi_init did not activate it\n");
        return 1;
    }
    for (size_t i = 0; i < N_HASHES; i++) {
        if (HASHES[i].tls13)
            refused_rows(&HASHES[i], "profile 1", OXI_RESULT_ALGORITHM_RESTRICTED);
        else
            kda_rows(&HASHES[i]);
    }
    return failures != 0;
}

/* Each pointer passed NULL with a non-zero length, and for expand an output
 * one byte over 255 blocks; each writes nothing. Returns the number of
 * functions driven. */
static int operational_rows(const Hash *h) {
    const char *x = h->extract_name, *e = h->expand_name;
    REFUSE(x, "NULL salt", h->extract(NULL, sizeof SALT, IKM, sizeof IKM, OUT),
           OXI_RESULT_NULL_POINTER, h->h);
    REFUSE(x, "NULL ikm", h->extract(SALT, sizeof SALT, NULL, sizeof IKM, OUT),
           OXI_RESULT_NULL_POINTER, h->h);
    REFUSE(x, "NULL prk_out", h->extract(SALT, sizeof SALT, IKM, sizeof IKM, NULL),
           OXI_RESULT_NULL_POINTER, h->h);
    REFUSE(e, "NULL prk", h->expand(NULL, INFO, sizeof INFO, OUT, DKM_LEN),
           OXI_RESULT_NULL_POINTER, DKM_LEN);
    REFUSE(e, "NULL info", h->expand(PRK, NULL, sizeof INFO, OUT, DKM_LEN),
           OXI_RESULT_NULL_POINTER, DKM_LEN);
    REFUSE(e, "NULL okm_out", h->expand(PRK, INFO, sizeof INFO, NULL, DKM_LEN),
           OXI_RESULT_NULL_POINTER, DKM_LEN);
    REFUSE(x, "salt_len above SIZE_MAX / 2", h->extract(SALT, TOO_LONG, IKM, sizeof IKM, OUT),
           OXI_RESULT_INVALID_INPUT, h->h);
    REFUSE(x, "ikm_len above SIZE_MAX / 2", h->extract(SALT, sizeof SALT, IKM, TOO_LONG, OUT),
           OXI_RESULT_INVALID_INPUT, h->h);
    REFUSE(e, "info_len above SIZE_MAX / 2", h->expand(PRK, INFO, TOO_LONG, OUT, DKM_LEN),
           OXI_RESULT_INVALID_INPUT, DKM_LEN);
    size_t over = 255 * h->h + 1;
    REFUSE(e, "okm_len one over 255 blocks", h->expand(PRK, INFO, sizeof INFO, OUT, over),
           OXI_RESULT_OUTPUT_TOO_LONG, over);
    kda_rows(h);
    return 2;
}

/* Runs `body` in a child process with a 600-second alarm, so that a hang
 * fails the child rather than the run. */
static void in_child(const char *name, int (*body)(int)) {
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
        int rc = body(0);
        fflush(NULL);
        _exit(rc);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: child failed (status %d)\n", name, status);
        failures++;
    }
}

int main(void) {
    /* Before oxi_init in this process, so each child's state is its own. */
    in_child("before oxi_init", not_operational_child);
    in_child("profile 1", cnsa2_child);

    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init(Unrestricted) failed\n");
        return 1;
    }
    int ran = 0;
    for (size_t i = 0; i < N_HASHES; i++) ran += operational_rows(&HASHES[i]);
    expect_true("test_hkdf_legacy_codes", "six functions driven", ran == 6);

    if (failures != 0) {
        fprintf(stderr, "test_hkdf_legacy_codes: %d failures\n", failures);
        return 1;
    }
    printf("test_hkdf_legacy_codes: OK (%d functions)\n", ran);
    return 0;
}
