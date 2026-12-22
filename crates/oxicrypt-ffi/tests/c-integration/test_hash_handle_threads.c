/* Eight threads update one OxiHash at once, each time with the same block.
 * Every update returns 0 or Busy = 32, and the digest is that of as many
 * blocks as updates returned 0: an update that returned 32 absorbed
 * nothing, and no two were absorbed at once.
 *
 * A round in which no update returned 32 shows nothing about the hold, so
 * rounds are run until one did, and the test fails if none does.
 */

#include "hash_family.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>

#define NAME "test_hash_handle_threads"
#define THREADS 8
#define UPDATES 200
#define ROUNDS 200
/* A length that keeps an update in the call long enough to be met. */
#define BLOCK 4096

static uint8_t block[BLOCK];
static OxiHash *shared;
static pthread_barrier_t start;
static atomic_int absorbed, refused, other;

static void *update_all(void *unused) {
    (void)unused;
    pthread_barrier_wait(&start);
    for (int i = 0; i < UPDATES; i++) {
        int rc = oxi_hash_update(shared, block, sizeof(block));
        atomic_fetch_add(rc == 0 ? &absorbed : rc == OXI_RESULT_BUSY ? &refused : &other, 1);
    }
    return NULL;
}

/* One round over `a`. */
static void run_round(const algorithm *a) {
    atomic_store(&absorbed, 0);
    shared = new_handle(a);
    pthread_t threads[THREADS];
    pthread_barrier_init(&start, NULL, THREADS);
    for (int i = 0; i < THREADS; i++) {
        if (pthread_create(&threads[i], NULL, update_all, NULL) != 0) {
            perror(NAME ": pthread_create");
            exit(1);
        }
    }
    for (int i = 0; i < THREADS; i++) {
        pthread_join(threads[i], NULL);
    }
    pthread_barrier_destroy(&start);
    expect(a->name, "an update absorbed its block", atomic_load(&absorbed) > 0, 1);

    uint8_t got[SHAKE_LEN], want[SHAKE_LEN];
    expect(a->name, "finalize", oxi_hash_finalize(shared, got, sizeof(got)), 0);
    oxi_hash_free(shared);
    void *alone = new_handle(a);
    for (int i = 0; i < atomic_load(&absorbed); i++) {
        expect(a->name, "update", oxi_hash_update(alone, block, sizeof(block)), 0);
    }
    expect(a->name, "finalize", oxi_hash_finalize(alone, want, sizeof(want)), 0);
    oxi_hash_free(alone);
    expect_equal(a->name, "digest of the absorbed blocks", got, want, a->len);
}

int main(void) {
    if (oxi_init(PROFILE_UNRESTRICTED) != 0) {
        fprintf(stderr, "oxi_init failed\n");
        return 1;
    }
    memset(block, 0x3C, sizeof(block));
    int rounds = 0;
    while (rounds < ROUNDS && failures == 0 && atomic_load(&refused) == 0) {
        run_round(&ALGORITHMS[rounds % 10]);
        rounds++;
    }
    expect("oxi_hash_update", "codes other than 0 and 32", atomic_load(&other), 0);
    expect("oxi_hash_update", "an update met the hold", atomic_load(&refused) != 0, 1);
    if (failures != 0) {
        fprintf(stderr, NAME ": %d checks failed\n", failures);
        return 2;
    }
    printf(NAME ": OK (%d threads, %d rounds, %d refused)\n", THREADS, rounds,
           atomic_load(&refused));
    return 0;
}
