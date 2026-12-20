/* The data unit number of oxi_aes_xts_encrypt and oxi_aes_xts_decrypt is 16
 * bytes, least significant first.
 *
 * The numbers 1, 2^64 and one of sixteen different bytes, for both key sizes
 * and directions, against the output of xts_encrypt and xts_decrypt of the
 * oxicrypt-aes crate for the same numbers given as integers. The test
 * xts_data_unit_number of that crate pins the same outputs.
 *
 * The key is the bytes 0, 1, 2, ... and the input of both directions the 33
 * bytes from 0x80 up.
 */

#include "oxicrypt.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NAME "test_aes_xts_data_unit_number"
#define UNIT 33

static int failures;

static const struct {
    const char *name;
    uint8_t bytes[16];
} NUMBERS[3] = {
    {"1", {0x01}},
    {"2^64", {0, 0, 0, 0, 0, 0, 0, 0, 0x01}},
    {"0x2d3a4754616e7b8895a2afbcc9d6e3f0",
     {0xf0, 0xe3, 0xd6, 0xc9, 0xbc, 0xaf, 0xa2, 0x95, 0x88, 0x7b, 0x6e, 0x61, 0x54, 0x47, 0x3a,
      0x2d}},
};

/* By key size, number and direction (encrypt, decrypt). */
static const char *const EXPECTED[2][3][2] = {
    {
        {"570ccfd021c72391ea364c08cf89512329492a713f185e4eaac4ae8064251d239e",
         "233d6915aa718fa470bb66d5304a5889bfc58e6cbca89fb35a3ee857223276afdc"},
        {"a7408c09b42a91b176d799e88e1728da51678bd9668d1e65317ae5f518d83bcbff",
         "25c788e0d4550b479cf65f7e4555a67354a5ba196aae962630686095f724a92051"},
        {"2ad177c2c4d11209041365b115b12c2433ec99ac11f1c2f040a881df05307464db",
         "751a5f69ce3f8e8f3797a2a6678584d858f8a2fd075a1370784682227b8294f92c"},
    },
    {
        {"b95340cb93c42db4ed039c440c99cdd0de0b185c19b88a3244fc5a856314d5d0a4",
         "4d3db05d31a2f259c288ab70a9d824144a7e376a4d5b34982bc0f64ddd1f952c9a"},
        {"58231e2209879d8118f2ecaaf8097cf0148ff0c8c351098b945ec3ff416714ec21",
         "898670c9dcf9a3c237f5aa4b0a83e403a1d3ec4e27280bc212ee060a300a71db9d"},
        {"6f2bddea19568455be5d3cc7239c66c1379c7c3d7e76d720853857bf59f97364e7",
         "19aacd1298ee4abb0a2cab11d4cadfc581ee77729c44351a3008785e4dbf52c281"},
    },
};

int main(void) {
    uint8_t key[64], in[UNIT];
    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)i;
    }
    for (size_t i = 0; i < sizeof(in); i++) {
        in[i] = (uint8_t)(0x80 + i);
    }
    if (oxi_init(0) != 0) {
        fprintf(stderr, NAME ": oxi_init failed\n");
        return 1;
    }
    for (size_t size = 0; size < 2; size++) {
        const uintptr_t key_len = size == 0 ? 32 : 64;
        OxiAesXtsKey *handle = NULL;
        if (oxi_aes_xts_key_new(key, key_len, UNIT, &handle) != 0) {
            fprintf(stderr, NAME ": %zu-byte key not built\n", (size_t)key_len);
            return 1;
        }
        for (size_t n = 0; n < 3; n++) {
            for (size_t direction = 0; direction < 2; direction++) {
                uint8_t out[UNIT] = {0};
                int rc = direction == 0
                             ? oxi_aes_xts_encrypt(handle, NUMBERS[n].bytes, in, UNIT, out)
                             : oxi_aes_xts_decrypt(handle, NUMBERS[n].bytes, in, UNIT, out);
                char hex[2 * UNIT + 1];
                for (size_t i = 0; i < UNIT; i++) {
                    snprintf(hex + 2 * i, 3, "%02x", out[i]);
                }
                if (rc != 0 || strcmp(hex, EXPECTED[size][n][direction]) != 0) {
                    fprintf(stderr, NAME ", %zu-byte key, number %s, %s: rc=%d, got %s\n",
                            (size_t)key_len, NUMBERS[n].name,
                            direction == 0 ? "encrypt" : "decrypt", rc, hex);
                    failures++;
                }
            }
        }
        oxi_aes_xts_key_free(handle);
    }
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK\n");
    return 0;
}
