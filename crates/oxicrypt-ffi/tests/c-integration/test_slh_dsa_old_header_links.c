/* A program compiled against the oxicrypt.h of an earlier release links
 * against this library and completes a seed-taking SLH-DSA key generation.
 *
 * The Makefile compiles this file with the header of PREVIOUS_RELEASE, the
 * last release without the SLH-DSA _keygen_rbg functions, in place of the
 * current one, and refuses a header that declares them. The program checks that
 * oxi_abi_version() is 4 and that the library it loaded records the SONAME
 * liboxicrypt_ffi.so.4, so the loader would refuse a library of another ABI
 * by name; then it generates an SLH-DSA-SHA2-128f key pair with the
 * seed-taking oxi_slh_dsa_sha2_128f_keygen and checks that the private key
 * ends with the public key (FIPS 205 §9.1). Dynamic link only: a static
 * executable has no SONAME to read.
 */

#define _GNU_SOURCE
#include "oxicrypt.h"
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define EXPECTED_ABI 4
#define EXPECTED_SONAME "liboxicrypt_ffi.so.4"

/* The DT_SONAME of the object that defines oxi_abi_version, or NULL. */
static const char *loaded_soname(void) {
    Dl_info info;
    struct link_map *map = NULL;
    if (dladdr1((void *)oxi_abi_version, &info, (void **)&map, RTLD_DL_LINKMAP) == 0 ||
        map == NULL)
        return NULL;
    const char *strtab = NULL;
    ElfW(Xword) soname = 0;
    int has_soname = 0;
    for (const ElfW(Dyn) *d = map->l_ld; d->d_tag != DT_NULL; d++) {
        /* The dynamic loader has already relocated DT_STRTAB to an address. */
        if (d->d_tag == DT_STRTAB) strtab = (const char *)d->d_un.d_ptr;
        if (d->d_tag == DT_SONAME) {
            soname = d->d_un.d_val;
            has_soname = 1;
        }
    }
    return strtab != NULL && has_soname ? strtab + soname : NULL;
}

int main(void) {
    int abi = oxi_abi_version();
    if (abi != EXPECTED_ABI) {
        fprintf(stderr, "oxi_abi_version() = %d, expected %d\n", abi, EXPECTED_ABI);
        return 1;
    }
    const char *soname = loaded_soname();
    if (soname == NULL || strcmp(soname, EXPECTED_SONAME) != 0) {
        fprintf(stderr, "the loaded library's SONAME is %s, expected %s\n",
                soname != NULL ? soname : "(none)", EXPECTED_SONAME);
        return 1;
    }
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init(Unrestricted) failed\n");
        return 1;
    }
    uint8_t xi[48], pk[32], sk[64];
    for (size_t i = 0; i < sizeof xi; i++) xi[i] = (uint8_t)i;
    int rc = oxi_slh_dsa_sha2_128f_keygen(xi, pk, sk);
    if (rc != OXI_RESULT_OK) {
        fprintf(stderr, "oxi_slh_dsa_sha2_128f_keygen: rc=%d, expected 0\n", rc);
        return 1;
    }
    if (memcmp(sk + 32, pk, sizeof pk) != 0) {
        fprintf(stderr, "the private key does not end with the public key\n");
        return 1;
    }
    printf("test_slh_dsa_old_header_links: OK (ABI %d, SONAME %s, seed-taking key "
           "generation)\n",
           abi, soname);
    return 0;
}
