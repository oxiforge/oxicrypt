/* The acceleration setting: oxi_init_accel, oxi_init and
 * oxi_active_acceleration. The setting is fixed by the first
 * initialisation of a process, so each arm runs in a process of its own.
 *
 * bad argument   a profile outside 0 to 3 and a setting outside 0 and 1
 *                return InvalidInput = 5 and initialise nothing; the
 *                reader returns 0 and the module then initialises.
 * on first       oxi_init_accel(0, 1) returns 0 and the reader 1; later
 *                calls that name the setting off return 0 and leave it on.
 * off            oxi_init(0) alone leaves the reader 0, and a later call
 *                that names the setting on returns 0 and leaves it off.
 * failed test    against a copy of the library that was never signed, whose
 *                integrity test fails, oxi_init_accel(0, 1) returns
 *                SelfTestFailed = 2, the reader stays 0 and a further call
 *                returns NotOperational = 1.
 *
 * The last arm runs this program again with the loader pointed at the
 * directory UNSIGNED_LIB_DIR names.
 */

#include "oxicrypt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* Returns from the calling arm with `code` unless `call` returns `want`. */
#define EXPECT(call, want, code)                                                      \
    do {                                                                              \
        int got_ = (call);                                                            \
        if (got_ != (want)) {                                                         \
            fprintf(stderr, "%s: %s returned %d, expected %d\n", __func__, #call,     \
                    got_, (int)(want));                                               \
            return (code);                                                            \
        }                                                                             \
    } while (0)

static int bad_argument(void) {
    EXPECT(oxi_active_acceleration(), 0, 10);
    EXPECT(oxi_init_accel(4, 2), OXI_RESULT_INVALID_INPUT, 11);
    EXPECT(oxi_init_accel(-1, 1), OXI_RESULT_INVALID_INPUT, 12);
    EXPECT(oxi_init_accel(0, 2), OXI_RESULT_INVALID_INPUT, 13);
    EXPECT(oxi_init_accel(0, -1), OXI_RESULT_INVALID_INPUT, 14);
    EXPECT(oxi_is_operational(), 0, 15);
    EXPECT(oxi_integrity_status(), 0, 16);
    EXPECT(oxi_active_acceleration(), 0, 17);
    EXPECT(oxi_init_accel(0, 1), 0, 18);
    EXPECT(oxi_is_operational(), 1, 19);
    EXPECT(oxi_active_acceleration(), 1, 20);
    EXPECT(oxi_init_accel(0, 2), OXI_RESULT_INVALID_INPUT, 21);
    EXPECT(oxi_active_acceleration(), 1, 22);
    return 0;
}

static int on_first(void) {
    EXPECT(oxi_init_accel(0, 1), 0, 30);
    EXPECT(oxi_active_acceleration(), 1, 31);
    EXPECT(oxi_init_accel(0, 0), 0, 32);
    EXPECT(oxi_active_acceleration(), 1, 33);
    EXPECT(oxi_init(0), 0, 34);
    EXPECT(oxi_active_acceleration(), 1, 35);
    return 0;
}

static int off(void) {
    EXPECT(oxi_init(0), 0, 40);
    EXPECT(oxi_active_acceleration(), 0, 41);
    EXPECT(oxi_init_accel(0, 1), 0, 42);
    EXPECT(oxi_active_acceleration(), 0, 43);
    return 0;
}

static int failed_test(void) {
    EXPECT(oxi_init_accel(0, 1), OXI_RESULT_SELF_TEST_FAILED, 50);
    EXPECT(oxi_active_acceleration(), 0, 51);
    EXPECT(oxi_init_accel(0, 1), OXI_RESULT_NOT_OPERATIONAL, 52);
    EXPECT(oxi_active_acceleration(), 0, 53);
    return 0;
}

/* Replaces the process with this program's failed-test arm, loading the
 * unsigned library; returns only on an error. */
static int run_unsigned(const char *self) {
    const char *dir = getenv("UNSIGNED_LIB_DIR");
    if (dir == NULL || dir[0] == 0 || setenv("LD_LIBRARY_PATH", dir, 1) != 0) {
        fprintf(stderr, "UNSIGNED_LIB_DIR must name the unsigned library's directory\n");
        return 60;
    }
    execl(self, self, "failed-test", (char *)NULL);
    perror("execl");
    return 61;
}

/* Runs one arm in a child process and returns whether it passed. */
static int passes(const char *name, int (*arm)(void), const char *self) {
    pid_t pid = fork();
    if (pid == 0) {
        _exit(arm != NULL ? arm() : run_unsigned(self));
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "test_init_accel: the arm \"%s\" failed (wait status %d)\n", name, status);
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "failed-test") == 0) {
        return failed_test();
    }
    int passed = passes("bad argument", bad_argument, argv[0]);
    passed += passes("on first", on_first, argv[0]);
    passed += passes("off", off, argv[0]);
    passed += passes("failed test", NULL, argv[0]);
    if (passed != 4) {
        return 1;
    }
    printf("test_init_accel: OK (4 arms)\n");
    return 0;
}
