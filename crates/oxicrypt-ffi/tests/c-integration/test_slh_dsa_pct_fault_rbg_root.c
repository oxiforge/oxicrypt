/* The twelve oxi_slh_dsa_<set>_keygen_rbg functions with the public key
 * corrupted inside PK.root before the pairwise consistency test; see
 * slh_dsa_pct_fault.h. */

#define SLH_PCT_TEST "test_slh_dsa_pct_fault_rbg_root"
#define SLH_PCT_RBG 1
#define SLH_PCT_WHICH 2
#include "slh_dsa_pct_fault.h"
