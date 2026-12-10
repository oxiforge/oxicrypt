/* The twelve deprecated seed-taking oxi_slh_dsa_<set>_keygen functions
 * with the public key corrupted inside PK.root before the pairwise
 * consistency test; see slh_dsa_pct_fault.h. */

#define SLH_PCT_TEST "test_slh_dsa_pct_fault_seeded_root"
#define SLH_PCT_RBG 0
#define SLH_PCT_WHICH 2
#include "slh_dsa_pct_fault.h"
