/* oxi_aes_cmac_verify returns NotOperational = 1 in place of its verdict
 * when the module fails after the comparison.
 *
 * Runs against a library built with the fault-injection feature.
 *
 * While the module is operational a correct MAC returns 0 and a wrong one
 * TagMismatch = 22. The error state is permanent for a process, so each MAC
 * is then verified in a child process of its own, which arms
 * oxi_test_fail_before_final_check first: the module enters its error state
 * between the comparison and the final state check, and both calls must
 * return 1.
 */

#include "oxicrypt.h"
#include "oxicrypt-test.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAC_LEN 16

static const uint8_t msg[3] = {'a', 'b', 'c'};
static OxiAesCmacKey *key;

/* Verifies mac in a child process whose module fails before the final state
 * check. Returns 0 when the call returned 1 and left the module in error. */
static int verdict_withheld(const char *name, const uint8_t *mac) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        if (oxi_is_operational() != 1) {
            fprintf(stderr, "%s: the module is not operational before the call\n", name);
            _exit(1);
        }
        oxi_test_fail_before_final_check();
        int rc = oxi_aes_cmac_verify(key, msg, sizeof(msg), mac);
        if (rc != OXI_RESULT_NOT_OPERATIONAL) {
            fprintf(stderr, "%s: rc=%d, expected 1\n", name, rc);
            _exit(1);
        }
        if (oxi_is_operational() != 0) {
            fprintf(stderr, "%s: the module is still operational\n", name);
            _exit(1);
        }
        _exit(0);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: the child process failed\n", name);
        return 1;
    }
    return 0;
}

int main(void) {
    uint8_t key_bytes[32], right[MAC_LEN], wrong[MAC_LEN];
    memset(key_bytes, 0x71, sizeof(key_bytes));
    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    if (oxi_aes_cmac_key_new(key_bytes, sizeof(key_bytes), MAC_LEN, &key) != 0 ||
        oxi_aes_cmac(key, msg, sizeof(msg), right) != 0) {
        fprintf(stderr, "CMAC setup failed\n");
        return 2;
    }
    memcpy(wrong, right, MAC_LEN);
    wrong[MAC_LEN - 1] ^= 1;

    int right_rc = oxi_aes_cmac_verify(key, msg, sizeof(msg), right);
    int wrong_rc = oxi_aes_cmac_verify(key, msg, sizeof(msg), wrong);
    if (right_rc != 0 || wrong_rc != OXI_RESULT_TAG_MISMATCH) {
        fprintf(stderr, "operational module: rc=%d and %d, expected 0 and 22\n", right_rc,
                wrong_rc);
        return 3;
    }

    int failures = verdict_withheld("correct MAC", right);
    failures += verdict_withheld("wrong MAC", wrong);
    oxi_aes_cmac_key_free(key);
    if (failures != 0) {
        return 4;
    }
    printf("test_aes_cmac_verify_final_state_check: OK (1 for a correct and a wrong MAC)\n");
    return 0;
}
