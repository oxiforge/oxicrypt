# C integration tests for oxicrypt-ffi.
#
# Targets:
#   make test-cdylib    — run every test against a signed copy of liboxicrypt_ffi.so
#   make test-staticlib — link every test against liboxicrypt_ffi.a, sign each
#                         executable, run it
#   make test-unsigned  — run the refusal test against an unsigned copy of the
#                         cdylib and an unsigned static executable, and check
#                         that it fails against the signed copy
#   make test-fault     — build the cdylib with the fault-injection feature
#                         into $(CARGO_TARGET_DIR)/fault, sign a copy, and run
#                         the tests that simulate failures against it
#   make all            — all four
#   make clean          — remove $(OUT_DIR); the cargo build in
#                         $(CARGO_TARGET_DIR)/fault stays
#
# Prerequisites: a key pair, and the libraries built with its public half
# in release mode into $(CARGO_TARGET_DIR)/release:
#
#   cargo build --release -p oxicrypt-integrity-sign
#   target/release/oxicrypt-integrity-sign --keygen <dir outside the tree>
#   OXICRYPT_INTEGRITY_VERIFY_KEY=<dir>/integrity-verify.pub \
#       cargo build --release -p oxicrypt-ffi -p oxicrypt-integrity-sign
#   make SIGNING_KEY=<dir>/integrity-signing.key all
#
# Every artifact that links the module must be signed after it is linked:
# `oxi_init` runs the pre-operational integrity test, which fails with
# SelfTestFailed = 2 on an artifact whose integrity slot was never written.
# The refusal test expects SlotInvalid, which is what a library built with
# a verifying key and left unsigned reports; one built without a key
# reports NoVerifyKey instead.
# For the cdylib the signed artifact is the shared library; for the static
# library it is each test executable, because the archive is linked into
# it. The targets below sign copies under $(OUT_DIR) and never modify the
# cargo outputs in place.
#
# test-fault builds its own library with the public half of the same key,
# $(VERIFY_KEY), into a separate target directory, so the release build
# above is untouched. The fault-injection library exports the oxi_test_*
# functions of include/oxicrypt-test.h; no release artifact contains them.

CARGO_TARGET_DIR ?= $(shell cd ../../../.. && pwd)/target
LIB_DIR := $(CARGO_TARGET_DIR)/release
OUT_DIR := $(LIB_DIR)/c-integration
INCLUDE_DIR := ../../include
SIGN := $(LIB_DIR)/oxicrypt-integrity-sign
# The private half of the key the libraries were built with. Required by
# every target that signs.
SIGNING_KEY ?=
# Its public half, the file the libraries were built with. The refusal test
# checks the fingerprint the library reports against its SHA-256.
VERIFY_KEY ?= $(dir $(SIGNING_KEY))integrity-verify.pub
FINGERPRINT = $(shell sha256sum $(VERIFY_KEY) | cut -d' ' -f1)
SIGN_CMD = $(if $(SIGNING_KEY),$(SIGN) --sign --key $(SIGNING_KEY),$(error SIGNING_KEY is not set; see the prerequisites at the top of this Makefile))

# test_pq_input_checks reads the ML-KEM key-generation vectors from here at
# run time. The path is compiled in as a quoted C string, so a checkout path
# containing a quote character breaks the build.
ML_KEM_DATA_DIR := $(abspath ../../../oxicrypt-ml-kem/tests/data)

CC := cc
CFLAGS := -I$(INCLUDE_DIR) -Wall -Wextra -O2 -DML_KEM_DATA_DIR='"$(ML_KEM_DATA_DIR)"'
LDLIBS := -lpthread -ldl -lm

TESTS := test_init test_aes_gcm test_aes_modes test_handles \
         test_ml_kem_512_smoke test_ml_kem_768_smoke test_ml_kem_1024_smoke \
         test_ml_dsa_44_smoke test_ml_dsa_65_smoke test_ml_dsa_87_smoke \
         test_slh_dsa_sha2_256s_smoke test_slh_dsa_shake_128f_smoke \
         test_lms_sha256_m32_h5_w4_smoke test_lms_shake_m32_h10_w4_smoke \
         test_lms_verify test_drbg_smoke \
         test_kw_fail_writes_nothing test_ccm_decrypt_code_is_22 test_buffer_contract \
         test_aes_kwp_length_limits test_aes_length_limits \
         test_aes_xts test_aes_xts_key_refusals \
         test_aes_xts_data_unit_length test_aes_xts_data_unit_number \
         test_gcm_key_count_ops test_key_handle_kind_checked \
         test_pq_rbg_entry_points test_pq_input_checks test_concurrent_services \
         test_slh_dsa_keygen_rbg_codes test_slh_dsa_seeded_keygen_still_runs \
         test_tls12_kdf_codes test_tls13_kdf_codes test_kdf_codes test_kdf_bounds \
         test_hkdf_legacy_codes test_implementation_info \
         test_hash_known_answers test_hash_handle_states test_shake_handle_squeeze \
         test_secret_eq_codes test_hmac_verify_codes test_hmac_verify_handle \
         test_tls_record_codes test_ecdh_handles_p256 test_ecdh_handles_p384 \
         test_rsa_verify

# Compiled against the oxicrypt.h of $(PREVIOUS_RELEASE), the last release
# without the SLH-DSA _keygen_rbg functions, read from git, and run in
# test-cdylib only: it checks the SONAME of the library it loaded, which a
# static executable does not have. The header is refused if it declares
# those functions, or lacks the seed-taking function the test calls.
OLD_HEADER_TEST := test_slh_dsa_old_header_links
PREVIOUS_RELEASE := v0.27.0
PREVIOUS_INCLUDE_DIR := $(OUT_DIR)/previous-include
PREVIOUS_HEADER := $(PREVIOUS_INCLUDE_DIR)/oxicrypt.h

# Each prints one row=<name> line per oxi_aes_* function it drives and
# enumerated=<n>; the sorted row names are compared, as a list, with the
# int-returning oxi_aes_* functions oxicrypt.h declares: the first test in
# test-cdylib and test-staticlib, the second in test-fault. A missing, extra
# or duplicated row, or a header with no such function, fails the run and
# prints the difference.
AES_CONTRACT_TESTS := test_buffer_contract test_aes_order_of_checks
AES_SYMBOL_NAME_PATTERN := '^int oxi_aes_[a-z0-9_]+'
# Run inside a test loop after $$t passed, with its output in $$out.
AES_CONTRACT_CHECK = if echo " $(AES_CONTRACT_TESTS) " | grep -qF " $$t "; then \
	    cmp_dir=$$(mktemp -d); \
	    echo "$$out" | sed -n 's/^row=\(oxi_aes_[a-z0-9_]*\)$$/\1/p' | sort > "$$cmp_dir/got"; \
	    grep -oE $(AES_SYMBOL_NAME_PATTERN) $(INCLUDE_DIR)/oxicrypt.h | sed 's/^int //' | sort > "$$cmp_dir/want"; \
	    if [ ! -s "$$cmp_dir/want" ]; then \
	      echo "FAILED: $$t: oxicrypt.h declares no int oxi_aes_* function"; \
	      failed=$$((failed + 1)); \
	    elif ! cmp -s "$$cmp_dir/got" "$$cmp_dir/want"; then \
	      echo "FAILED: $$t: its rows differ from the oxi_aes_* functions in oxicrypt.h (< rows, > header):"; \
	      diff "$$cmp_dir/got" "$$cmp_dir/want" | grep '^[<>]'; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: $$(wc -l < "$$cmp_dir/want") rows match the oxi_aes_* functions oxicrypt.h declares"; \
	    fi; \
	    rm -f "$$cmp_dir/got" "$$cmp_dir/want"; \
	    rmdir "$$cmp_dir"; \
	  fi

# The same for the digest, HMAC and SHAKE functions that return int, of which
# oxicrypt.h must declare 52. The pattern leaves out the oxi_hash_drbg_* and
# oxi_hmac_drbg_* functions.
HASH_CONTRACT_TESTS := test_buffer_contract test_hash_order_of_checks
HASH_SYMBOL_NAME_PATTERN := '^int oxi_(sha[0-9]|hmac_sha[0-9]|shake[0-9]|shake_|hash_(update|finalize)|hmac_(update|finalize|verify))[a-z0-9_]*\('
# Run inside a test loop after $$t passed, with its output in $$out.
HASH_CONTRACT_CHECK = if echo " $(HASH_CONTRACT_TESTS) " | grep -qF " $$t "; then \
	    cmp_dir=$$(mktemp -d); \
	    echo "$$out" | sed -n 's/^row=\(oxi_[a-z0-9_]*\)$$/\1/p' | grep -v '^oxi_aes_' | sort > "$$cmp_dir/got"; \
	    grep -oE $(HASH_SYMBOL_NAME_PATTERN) $(INCLUDE_DIR)/oxicrypt.h | sed 's/^int //; s/($$//' | sort > "$$cmp_dir/want"; \
	    if [ "$$(wc -l < "$$cmp_dir/want")" -ne 52 ]; then \
	      echo "FAILED: $$t: oxicrypt.h declares $$(wc -l < "$$cmp_dir/want") hash family functions that return int, not 52"; \
	      failed=$$((failed + 1)); \
	    elif ! cmp -s "$$cmp_dir/got" "$$cmp_dir/want"; then \
	      echo "FAILED: $$t: its rows differ from the hash family functions in oxicrypt.h (< rows, > header):"; \
	      diff "$$cmp_dir/got" "$$cmp_dir/want" | grep '^[<>]'; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: 52 rows match the hash family functions oxicrypt.h declares"; \
	    fi; \
	    rm -f "$$cmp_dir/got" "$$cmp_dir/want"; \
	    rmdir "$$cmp_dir"; \
	  fi

# Prints one kind_row=<name> line per function it drives with an AES key
# handle of another mode or a hash family handle of another type; the sorted
# row names are compared, as a list, with the functions oxicrypt.h declares
# whose first parameter is such a handle, in test-cdylib and test-staticlib.
# A missing, extra or duplicated row, or a header with no such function,
# fails the run and prints the difference.
KIND_TEST := test_key_handle_kind_checked
HANDLE_TAKING_PATTERN := '^(int|void) oxi_[a-z0-9_]+\((const )?Oxi(Aes[A-Za-z0-9]+Key|Hash|Hmac|Shake) \*[a-z]'
# Run inside a test loop after $$t passed, with its output in $$out.
KIND_CHECK = if [ $$t = $(KIND_TEST) ]; then \
	    cmp_dir=$$(mktemp -d); \
	    echo "$$out" | sed -n 's/^kind_row=\(oxi_[a-z0-9_]*\)$$/\1/p' | sort > "$$cmp_dir/got"; \
	    grep -oE $(HANDLE_TAKING_PATTERN) $(INCLUDE_DIR)/oxicrypt.h | sed -E 's/^(int|void) //; s/\(.*//' | sort > "$$cmp_dir/want"; \
	    if [ ! -s "$$cmp_dir/want" ]; then \
	      echo "FAILED: $$t: oxicrypt.h declares no function taking an AES key or hash family handle"; \
	      failed=$$((failed + 1)); \
	    elif ! cmp -s "$$cmp_dir/got" "$$cmp_dir/want"; then \
	      echo "FAILED: $$t: its rows differ from the functions in oxicrypt.h taking an AES key or hash family handle (< rows, > header):"; \
	      diff "$$cmp_dir/got" "$$cmp_dir/want" | grep '^[<>]'; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: $$(wc -l < "$$cmp_dir/want") rows match the functions oxicrypt.h declares that take an AES key or hash family handle"; \
	    fi; \
	    rm -f "$$cmp_dir/got" "$$cmp_dir/want"; \
	    rmdir "$$cmp_dir"; \
	  fi

# Prints one row=<name> line per ML-DSA and ML-KEM function it drives; the
# sorted row names are compared, as a list, with the keygen_rbg, expand_key
# and encapsulate_rbg functions oxicrypt.h declares, in test-cdylib and
# test-staticlib. A missing, extra or duplicated row, or a header with no
# such function, fails the run and prints the difference.
PQ_CONTRACT_TEST := test_pq_rbg_entry_points
PQ_SYMBOL_NAME_PATTERN := '^int oxi_ml_(dsa|kem)_[0-9]+_(keygen_rbg|expand_key|encapsulate_rbg)\('
# Run inside a test loop after $$t passed, with its output in $$out.
PQ_CONTRACT_CHECK = if [ $$t = $(PQ_CONTRACT_TEST) ]; then \
	    cmp_dir=$$(mktemp -d); \
	    echo "$$out" | sed -n 's/^row=\(oxi_ml_[a-z0-9_]*\)$$/\1/p' | sort > "$$cmp_dir/got"; \
	    grep -oE $(PQ_SYMBOL_NAME_PATTERN) $(INCLUDE_DIR)/oxicrypt.h | sed 's/^int //; s/($$//' | sort > "$$cmp_dir/want"; \
	    if [ ! -s "$$cmp_dir/want" ]; then \
	      echo "FAILED: $$t: oxicrypt.h declares no ML-DSA or ML-KEM keygen_rbg, expand_key or encapsulate_rbg"; \
	      failed=$$((failed + 1)); \
	    elif ! cmp -s "$$cmp_dir/got" "$$cmp_dir/want"; then \
	      echo "FAILED: $$t: its rows differ from the ML-DSA and ML-KEM functions in oxicrypt.h (< rows, > header):"; \
	      diff "$$cmp_dir/got" "$$cmp_dir/want" | grep '^[<>]'; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: $$(wc -l < "$$cmp_dir/want") rows match the ML-DSA and ML-KEM functions oxicrypt.h declares"; \
	    fi; \
	    rm -f "$$cmp_dir/got" "$$cmp_dir/want"; \
	    rmdir "$$cmp_dir"; \
	  fi

# Prints one row=<name> line per SLH-DSA _keygen_rbg function it drives; the
# sorted row names are compared, as a list, with the SLH-DSA _keygen_rbg
# functions oxicrypt.h declares, in test-cdylib and test-staticlib. A
# missing, extra or duplicated row, or a header with no such function, fails
# the run and prints the difference.
SLH_CONTRACT_TEST := test_slh_dsa_keygen_rbg_codes
SLH_SYMBOL_NAME_PATTERN := '^int oxi_slh_dsa_[a-z0-9_]+_keygen_rbg\('
# Run inside a test loop after $$t passed, with its output in $$out.
SLH_CONTRACT_CHECK = if [ $$t = $(SLH_CONTRACT_TEST) ]; then \
	    cmp_dir=$$(mktemp -d); \
	    echo "$$out" | sed -n 's/^row=\(oxi_slh_dsa_[a-z0-9_]*\)$$/\1/p' | sort > "$$cmp_dir/got"; \
	    grep -oE $(SLH_SYMBOL_NAME_PATTERN) $(INCLUDE_DIR)/oxicrypt.h | sed 's/^int //; s/($$//' | sort > "$$cmp_dir/want"; \
	    if [ ! -s "$$cmp_dir/want" ]; then \
	      echo "FAILED: $$t: oxicrypt.h declares no SLH-DSA _keygen_rbg function"; \
	      failed=$$((failed + 1)); \
	    elif ! cmp -s "$$cmp_dir/got" "$$cmp_dir/want"; then \
	      echo "FAILED: $$t: its rows differ from the SLH-DSA _keygen_rbg functions in oxicrypt.h (< rows, > header):"; \
	      diff "$$cmp_dir/got" "$$cmp_dir/want" | grep '^[<>]'; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: $$(wc -l < "$$cmp_dir/want") rows match the SLH-DSA _keygen_rbg functions oxicrypt.h declares"; \
	    fi; \
	    rm -f "$$cmp_dir/got" "$$cmp_dir/want"; \
	    rmdir "$$cmp_dir"; \
	  fi

# Prints one row=<name> line per RSA verification function it drives; the
# sorted row names are compared, as a list, with the RSA verification
# functions oxicrypt.h declares, in test-cdylib and test-staticlib. A
# missing, extra or duplicated row, or a header with no such function, fails
# the run and prints the difference.
RSA_CONTRACT_TEST := test_rsa_verify
RSA_SYMBOL_NAME_PATTERN := '^int oxi_rsa_[a-z0-9_]*verify[a-z0-9_]*\('
# Run inside a test loop after $$t passed, with its output in $$out.
RSA_CONTRACT_CHECK = if [ $$t = $(RSA_CONTRACT_TEST) ]; then \
	    cmp_dir=$$(mktemp -d); \
	    echo "$$out" | sed -n 's/^row=\(oxi_rsa_[a-z0-9_]*\)$$/\1/p' | sort > "$$cmp_dir/got"; \
	    grep -oE $(RSA_SYMBOL_NAME_PATTERN) $(INCLUDE_DIR)/oxicrypt.h | sed 's/^int //; s/($$//' | sort > "$$cmp_dir/want"; \
	    if [ ! -s "$$cmp_dir/want" ]; then \
	      echo "FAILED: $$t: oxicrypt.h declares no RSA verification function"; \
	      failed=$$((failed + 1)); \
	    elif ! cmp -s "$$cmp_dir/got" "$$cmp_dir/want"; then \
	      echo "FAILED: $$t: its rows differ from the RSA verification functions in oxicrypt.h (< rows, > header):"; \
	      diff "$$cmp_dir/got" "$$cmp_dir/want" | grep '^[<>]'; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: $$(wc -l < "$$cmp_dir/want") rows match the RSA verification functions oxicrypt.h declares"; \
	    fi; \
	    rm -f "$$cmp_dir/got" "$$cmp_dir/want"; \
	    rmdir "$$cmp_dir"; \
	  fi

# The TLS KDF tests print row=<name> in the parent, under profile 0, and
# state_row=<state>:<name> in a child process for each state of TLS_STATES,
# for every function they drive. In test-cdylib and test-staticlib the
# sorted rows are compared, as a list, with the functions of the test's
# prefix that oxicrypt.h declares, and the sorted state rows with those
# functions under every state. A missing, extra or duplicated row, or a
# header with no such function, fails the run and prints the difference.
TLS12_CONTRACT_TEST := test_tls12_kdf_codes
TLS13_CONTRACT_TEST := test_tls13_kdf_codes
TLS_STATES := poweroff profile1 profile2 profile3
# $(call TLS_CONTRACT_CHECK,<test>,<prefix>), run inside a test loop after
# $$t passed, with its output in $$out.
TLS_CONTRACT_CHECK = if [ $$t = $(1) ]; then \
	    cmp_dir=$$(mktemp -d); \
	    echo "$$out" | sed -n 's/^row=\($(2)[a-z0-9_]*\)$$/\1/p' | sort > "$$cmp_dir/got"; \
	    grep -oE '^int $(2)[a-z0-9_]+\(' $(INCLUDE_DIR)/oxicrypt.h | sed 's/^int //; s/($$//' | sort > "$$cmp_dir/want"; \
	    echo "$$out" | sed -n 's/^state_row=\([a-z0-9]*:$(2)[a-z0-9_]*\)$$/\1/p' | sort > "$$cmp_dir/got_states"; \
	    for s in $(TLS_STATES); do sed "s/^/$$s:/" "$$cmp_dir/want"; done | sort > "$$cmp_dir/want_states"; \
	    if [ ! -s "$$cmp_dir/want" ]; then \
	      echo "FAILED: $$t: oxicrypt.h declares no $(2)* function"; \
	      failed=$$((failed + 1)); \
	    elif ! cmp -s "$$cmp_dir/got" "$$cmp_dir/want" || ! cmp -s "$$cmp_dir/got_states" "$$cmp_dir/want_states"; then \
	      echo "FAILED: $$t: its rows differ from the $(2)* functions in oxicrypt.h under each state (< rows, > header):"; \
	      diff "$$cmp_dir/got" "$$cmp_dir/want" | grep '^[<>]'; \
	      diff "$$cmp_dir/got_states" "$$cmp_dir/want_states" | grep '^[<>]'; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: $$(wc -l < "$$cmp_dir/want") rows and $$(wc -l < "$$cmp_dir/want_states") state rows match the $(2)* functions oxicrypt.h declares"; \
	    fi; \
	    rm -f "$$cmp_dir/got" "$$cmp_dir/want" "$$cmp_dir/got_states" "$$cmp_dir/want_states"; \
	    rmdir "$$cmp_dir"; \
	  fi

# The TLS 1.2 test names each vector it compares with by its slot, a case
# and field of TLS12_KAT_FILE or a hash, a pre-master secret length and a
# field of TLS12_INDEPENDENT_FILE;
# check-tls12-vectors.py fails unless every slot is defined once and each
# value equals the slot's. Run inside a test loop after $$t passed.
TLS12_KAT_FILE := ../../../../vendor/nist/acvp-server/gen-val/json-files/TLS-v1.2-KDF-RFC7627/kat-slice.json
TLS12_INDEPENDENT_FILE := ../../../oxicrypt-tls-kdf/tests/data/tls12_kdf_vectors.json
TLS12_VECTOR_CHECK = if [ $$t = $(TLS12_CONTRACT_TEST) ] && \
	    ! python3 check-tls12-vectors.py $(TLS12_CONTRACT_TEST).c $(TLS12_KAT_FILE) $(TLS12_INDEPENDENT_FILE); then \
	    echo "FAILED: $$t: a vector differs from the slot it names"; \
	    failed=$$((failed + 1)); \
	  fi

# The dynamically linked builds check the name of the library they loaded.
$(OUT_DIR)/cdylib/$(TLS12_CONTRACT_TEST): CFLAGS += -DOXICRYPT_EXPECT_SONAME
$(OUT_DIR)/cdylib/$(TLS13_CONTRACT_TEST): CFLAGS += -DOXICRYPT_EXPECT_SONAME

# Passes only against an artifact that was NOT signed.
REFUSAL_TEST := test_integrity_unsigned

# The SLH-DSA pairwise consistency failures, one process per function;
# each includes slh_dsa_pct_fault.h.
SLH_PCT_TESTS := test_slh_dsa_pct_fault_rbg_seed test_slh_dsa_pct_fault_rbg_root \
                 test_slh_dsa_pct_fault_seeded_seed test_slh_dsa_pct_fault_seeded_root

# The fault-injection DRBG tests that drive every handle type through
# drbg_handles.h.
DRBG_HANDLE_TESTS := test_drbg_empty_additional_input test_auto_reseed_busy_output_untouched \
                     test_reinstantiate_failure_uninstantiates \
                     test_reinstantiate_entropy_failure test_typed_handle_contract \
                     test_handle_constructors_and_free

# The fault-injection tests of the digest, HMAC and SHAKE functions.
HASH_FAULT_TESTS := test_hash_order_of_checks test_hash_not_operational test_hash_handle_busy \
                    test_hash_handle_threads test_hash_handle_fork test_hash_handle_free

# Run against the fault-injection library, compiled with
# OXICRYPT_FAULT_INJECTION defined.
FAULT_TESTS := test_pq_rbg_entry_points test_pq_input_checks test_concurrent_services \
               test_pct_failure_code_ecdsa test_pct_failure_code_ecdh test_pct_failure_code_rsa \
               test_oxi_drbg_handle test_drbg_buffer_contract \
               test_typed_handle_fork_refusal_ecdsa test_typed_handle_fork_refusal_ecdh \
               test_typed_handle_fork_refusal_rsa test_typed_handle_fork_refusal_dh \
               test_drbg_free_zeroizes test_new_rbg_alloc_failure \
               test_output_inhibited_after_failure test_aes_cmac_verify_final_state_check \
               test_aes_order_of_checks test_aes_gcm_seal_busy_accounting \
               test_aes_ccm_open_malformed \
               test_typed_from_module_replace test_typed_uninstantiated_codes \
               test_inherited_handle_reinstantiate test_drbg_fork_two_threads \
               test_entropy_on_demand_codes test_drbg_generate_additional_bounds \
               test_slh_dsa_keygen_rbg_codes test_init_accel test_tls_record_codes \
               $(SLH_PCT_TESTS) \
               $(DRBG_HANDLE_TESTS) $(HASH_FAULT_TESTS)
# Must reach the output check through the test hold, never through a delay.
HANDSHAKE_TEST := test_output_inhibited_after_failure
# Prints enumerated=<n>, compared with the DRBG functions oxicrypt.h declares.
CONTRACT_TEST := test_drbg_buffer_contract
DRBG_SYMBOL_PATTERN := '^int oxi_[a-z0-9_]*drbg[a-z0-9_]*\('
# Prints one row=<name> line per typed instantiate, reseed and generate
# function it drives; the sorted row names are compared, as a list, with
# those functions oxicrypt.h declares. A missing, extra or duplicated row,
# or a header with no such function, fails the run.
TYPED_CONTRACT_TEST := test_typed_handle_contract
TYPED_SYMBOL_NAME_PATTERN := '^int oxi_(hmac|hash|ctr)_drbg_[a-z0-9]+_(instantiate_from_module|reseed_from_module|generate|generate_df)\('
# Run inside the test-fault loop after $$t passed, with its output in $$out.
TYPED_CONTRACT_CHECK = if [ $$t = $(TYPED_CONTRACT_TEST) ]; then \
	    cmp_dir=$$(mktemp -d); \
	    echo "$$out" | sed -n 's/^row=\(oxi_[a-z0-9_]*\)$$/\1/p' | sort > "$$cmp_dir/got"; \
	    grep -oE $(TYPED_SYMBOL_NAME_PATTERN) $(INCLUDE_DIR)/oxicrypt.h | sed 's/^int //; s/($$//' | sort > "$$cmp_dir/want"; \
	    if [ ! -s "$$cmp_dir/want" ]; then \
	      echo "FAILED: $$t: oxicrypt.h declares no typed DRBG instantiate, reseed or generate function"; \
	      failed=$$((failed + 1)); \
	    elif ! cmp -s "$$cmp_dir/got" "$$cmp_dir/want"; then \
	      echo "FAILED: $$t: its rows differ from the typed DRBG functions in oxicrypt.h (< rows, > header):"; \
	      diff "$$cmp_dir/got" "$$cmp_dir/want" | grep '^[<>]'; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: $$(wc -l < "$$cmp_dir/want") rows match the typed DRBG functions oxicrypt.h declares"; \
	    fi; \
	    rm -f "$$cmp_dir/got" "$$cmp_dir/want"; \
	    rmdir "$$cmp_dir"; \
	  fi
FAULT_LIB_DIR := $(CARGO_TARGET_DIR)/fault/release
FAULT_SO := $(OUT_DIR)/fault/signed/liboxicrypt_ffi.so
# Loaded by test_init_accel in the process that needs a failing self-test.
FAULT_UNSIGNED_SO := $(OUT_DIR)/fault/unsigned/liboxicrypt_ffi.so
FAULT_BINS := $(addprefix $(OUT_DIR)/fault/bin/,$(FAULT_TESTS))

# The dynamically linked tests ask the loader for the library's SONAME,
# liboxicrypt_ffi.so.<ABI>. Each copy is made under that name, read from the
# built library when the copy is made, with the plain name a link to it; a
# library whose name cannot be read stops the build.
LIB_FILE_NAME := ../../../../scripts/library-file-name.sh
SIGNED_SO := $(OUT_DIR)/signed/liboxicrypt_ffi.so
UNSIGNED_SO := $(OUT_DIR)/unsigned/liboxicrypt_ffi.so

CDYLIB_BINS := $(addprefix $(OUT_DIR)/cdylib/,$(TESTS) $(REFUSAL_TEST))
STATICLIB_BINS := $(addprefix $(OUT_DIR)/staticlib/,$(TESTS))
UNSIGNED_STATIC_BIN := $(OUT_DIR)/staticlib-unsigned/$(REFUSAL_TEST)

.PHONY: all test-cdylib test-staticlib test-unsigned test-fault fault-lib clean help

help:
	@echo "C integration tests for oxicrypt-ffi"
	@echo ""
	@echo "  make test-cdylib    — $(words $(TESTS)) tests against a signed liboxicrypt_ffi.so"
	@echo "  make test-staticlib — $(words $(TESTS)) signed executables linked against liboxicrypt_ffi.a"
	@echo "  make test-unsigned  — $(REFUSAL_TEST) against an unsigned .so and an unsigned"
	@echo "                        static executable, and its control against the signed .so"
	@echo "  make test-fault     — $(words $(FAULT_TESTS)) tests against a signed fault-injection liboxicrypt_ffi.so"
	@echo "  make all            — all four ($(words $(TESTS)) tests × 2 link modes, 3 refusal runs,"
	@echo "                        $(words $(FAULT_TESTS)) fault-injection tests)"
	@echo "  make clean          — remove $(OUT_DIR)"
	@echo ""
	@echo "  CARGO_TARGET_DIR ?= $(CARGO_TARGET_DIR)"

all: test-cdylib test-staticlib test-unsigned test-fault

# Runs every test even after a failure, so one run reports all of them.
# Both link modes also fail when the row names of AES_CONTRACT_TESTS,
# HASH_CONTRACT_TESTS, KIND_TEST, PQ_CONTRACT_TEST, SLH_CONTRACT_TEST,
# RSA_CONTRACT_TEST, TLS12_CONTRACT_TEST or TLS13_CONTRACT_TEST differ from
# the oxicrypt.h functions each covers, and when a TLS12_CONTRACT_TEST vector
# differs from its slot. test-cdylib also fails when a TLS test did not
# report the library it loaded.
test-cdylib: $(addprefix $(OUT_DIR)/cdylib/,$(TESTS) $(OLD_HEADER_TEST)) $(SIGNED_SO)
	@failed=0; \
	for t in $(TESTS) $(OLD_HEADER_TEST); do \
	  echo "Running $$t (cdylib, signed)..."; \
	  out=$$(LD_LIBRARY_PATH=$(dir $(SIGNED_SO)) $(OUT_DIR)/cdylib/$$t); rc=$$?; \
	  [ -n "$$out" ] && echo "$$out"; \
	  if [ $$rc -ne 0 ]; then echo "FAILED: $$t (exit $$rc)"; failed=$$((failed + 1)); continue; fi; \
	  $(AES_CONTRACT_CHECK); \
	  $(HASH_CONTRACT_CHECK); \
	  $(KIND_CHECK); \
	  $(PQ_CONTRACT_CHECK); \
	  $(SLH_CONTRACT_CHECK); \
	  $(RSA_CONTRACT_CHECK); \
	  $(call TLS_CONTRACT_CHECK,$(TLS12_CONTRACT_TEST),oxi_tls12_); \
	  $(call TLS_CONTRACT_CHECK,$(TLS13_CONTRACT_TEST),oxi_tls13_); \
	  $(TLS12_VECTOR_CHECK); \
	  if { [ $$t = $(TLS12_CONTRACT_TEST) ] || [ $$t = $(TLS13_CONTRACT_TEST) ]; } && ! echo "$$out" | grep -qx 'library=liboxicrypt_ffi\.so\.[0-9][0-9]*'; then \
	    echo "FAILED: $$t: no library=<name> line, so the loaded library's name was not checked"; \
	    failed=$$((failed + 1)); \
	  fi; \
	done; \
	echo "cdylib: $$(( $(words $(TESTS) $(OLD_HEADER_TEST)) - failed )) passed, $$failed failed"; \
	[ $$failed -eq 0 ]

test-staticlib: $(STATICLIB_BINS)
	@failed=0; \
	for t in $(TESTS); do \
	  echo "Running $$t (staticlib, signed)..."; \
	  out=$$($(OUT_DIR)/staticlib/$$t); rc=$$?; \
	  [ -n "$$out" ] && echo "$$out"; \
	  if [ $$rc -ne 0 ]; then echo "FAILED: $$t (exit $$rc)"; failed=$$((failed + 1)); continue; fi; \
	  $(AES_CONTRACT_CHECK); \
	  $(HASH_CONTRACT_CHECK); \
	  $(KIND_CHECK); \
	  $(PQ_CONTRACT_CHECK); \
	  $(SLH_CONTRACT_CHECK); \
	  $(RSA_CONTRACT_CHECK); \
	  $(call TLS_CONTRACT_CHECK,$(TLS12_CONTRACT_TEST),oxi_tls12_); \
	  $(call TLS_CONTRACT_CHECK,$(TLS13_CONTRACT_TEST),oxi_tls13_); \
	  $(TLS12_VECTOR_CHECK); \
	done; \
	echo "staticlib: $$(( $(words $(TESTS)) - failed )) passed, $$failed failed"; \
	[ $$failed -eq 0 ]

# The control runs first: the refusal test must FAIL against the signed
# library, or a pass on the unsigned copies proves nothing.
test-unsigned: $(OUT_DIR)/cdylib/$(REFUSAL_TEST) $(SIGNED_SO) $(UNSIGNED_SO) $(UNSIGNED_STATIC_BIN)
	@echo "Running $(REFUSAL_TEST) against the signed cdylib (control, must exit 2)..."
	@LD_LIBRARY_PATH=$(dir $(SIGNED_SO)) $(OUT_DIR)/cdylib/$(REFUSAL_TEST); rc=$$?; \
	if [ $$rc -ne 2 ]; then \
	  echo "FAILED: $(REFUSAL_TEST) exited $$rc against a signed library; 2 means oxi_init succeeded"; \
	  exit 1; \
	fi
	@echo "control ok: oxi_init succeeds against the signed library ($(REFUSAL_TEST) exit 2)"
	@echo "Running $(REFUSAL_TEST) (cdylib, unsigned)..."
	@INTEGRITY_FINGERPRINT=$(FINGERPRINT) LD_LIBRARY_PATH=$(dir $(UNSIGNED_SO)) $(OUT_DIR)/cdylib/$(REFUSAL_TEST)
	@echo "Running $(REFUSAL_TEST) (staticlib, unsigned)..."
	@INTEGRITY_FINGERPRINT=$(FINGERPRINT) $(UNSIGNED_STATIC_BIN)

# Runs every fault-injection test even after a failure. The contract test
# also fails when the number of DRBG functions it enumerates differs from
# the number oxicrypt.h declares, the typed contract test when its rows
# differ from the typed DRBG functions oxicrypt.h declares, and
# test_aes_order_of_checks and test_hash_order_of_checks when their rows
# differ from the functions of their family that return int.
test-fault: $(FAULT_BINS) $(FAULT_SO) $(FAULT_UNSIGNED_SO)
	@# A sleep or a slow-write delay can end before the call reaches the output check, so the handshake test must not use one.
	@if grep -nE 'sleep\(|nanosleep|usleep|slow-write' $(HANDSHAKE_TEST).c; then \
	  echo "FAILED: $(HANDSHAKE_TEST).c waits on a delay; use oxi_test_park_before_output and oxi_test_is_parked"; \
	  exit 1; \
	fi
	@if ! grep -qE '^[[:space:]]*while \(!oxi_test_is_parked\(\)' $(HANDSHAKE_TEST).c; then \
	  echo "FAILED: $(HANDSHAKE_TEST).c does not wait on oxi_test_is_parked"; \
	  exit 1; \
	fi
	@failed=0; \
	for t in $(FAULT_TESTS); do \
	  echo "Running $$t (cdylib, signed, fault injection)..."; \
	  out=$$(OXI_FAULT= UNSIGNED_LIB_DIR=$(dir $(FAULT_UNSIGNED_SO)) LD_LIBRARY_PATH=$(dir $(FAULT_SO)) $(OUT_DIR)/fault/bin/$$t); rc=$$?; \
	  [ -n "$$out" ] && echo "$$out"; \
	  if [ $$rc -ne 0 ]; then echo "FAILED: $$t (exit $$rc)"; failed=$$((failed + 1)); continue; fi; \
	  if [ $$t = $(CONTRACT_TEST) ]; then \
	    got=$$(echo "$$out" | sed -n 's/.*enumerated=\([0-9][0-9]*\).*/\1/p'); \
	    want=$$(grep -cE $(DRBG_SYMBOL_PATTERN) $(INCLUDE_DIR)/oxicrypt.h); \
	    if [ "$$got" != "$$want" ]; then \
	      echo "FAILED: $$t enumerated $${got:-none} of the $$want DRBG functions in oxicrypt.h"; \
	      failed=$$((failed + 1)); \
	    else \
	      echo "$$t: enumerated $$got, oxicrypt.h declares $$want"; \
	    fi; \
	  fi; \
	  $(TYPED_CONTRACT_CHECK); \
	  $(AES_CONTRACT_CHECK); \
	  $(HASH_CONTRACT_CHECK); \
	done; \
	echo "fault: $$(( $(words $(FAULT_TESTS)) - failed )) passed, $$failed failed"; \
	[ $$failed -eq 0 ]

# Cargo decides whether the library is current, so this always runs it.
fault-lib:
	OXICRYPT_INTEGRITY_VERIFY_KEY=$(abspath $(VERIFY_KEY)) \
	  cargo build --release -p oxicrypt-ffi --features fault-injection \
	  --target-dir $(CARGO_TARGET_DIR)/fault

$(FAULT_SO): fault-lib $(SIGN)
	@mkdir -p $(dir $@)
	name=$$($(LIB_FILE_NAME) $(FAULT_LIB_DIR)/liboxicrypt_ffi.so) || exit 1; \
	cp $(FAULT_LIB_DIR)/liboxicrypt_ffi.so $(dir $@)$$name.tmp && \
	$(SIGN_CMD) $(dir $@)$$name.tmp && \
	mv $(dir $@)$$name.tmp $(dir $@)$$name && \
	ln -sfn $$name $@

$(FAULT_UNSIGNED_SO): fault-lib
	@mkdir -p $(dir $@)
	name=$$($(LIB_FILE_NAME) $(FAULT_LIB_DIR)/liboxicrypt_ffi.so) || exit 1; \
	cp $(FAULT_LIB_DIR)/liboxicrypt_ffi.so $(dir $@)$$name && \
	ln -sfn $$name $@

$(OUT_DIR)/fault/bin/%: %.c fault-lib
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -DOXICRYPT_FAULT_INJECTION -o $@ $< -L$(FAULT_LIB_DIR) -loxicrypt_ffi $(LDLIBS)

$(addprefix $(OUT_DIR)/fault/bin/,$(SLH_PCT_TESTS)): slh_dsa_pct_fault.h

$(addprefix $(OUT_DIR)/fault/bin/,$(DRBG_HANDLE_TESTS)): drbg_handles.h

$(OUT_DIR)/cdylib/test_kdf_codes $(OUT_DIR)/staticlib/test_kdf_codes: kdf_boundary_vectors.h

$(foreach t,test_ecdh_handles_p256 test_ecdh_handles_p384, \
            $(OUT_DIR)/cdylib/$(t) $(OUT_DIR)/staticlib/$(t)): ecdh_handles.h

$(addprefix $(OUT_DIR)/fault/bin/,$(HASH_FAULT_TESTS)): hash_family.h
$(foreach t,test_buffer_contract $(KIND_TEST) test_hash_known_answers test_hash_handle_states \
            test_shake_handle_squeeze test_hmac_verify_codes test_hmac_verify_handle, \
            $(OUT_DIR)/cdylib/$(t) $(OUT_DIR)/staticlib/$(t)): hash_family.h

# The vectors of test_hash_known_answers, as C arrays. hash-vectors.py names
# the files it reads.
VENDOR_DIR := ../../../../vendor/nist
HASH_VECTORS := $(OUT_DIR)/include/hash_vectors.h
$(HASH_VECTORS): hash-vectors.py
	@mkdir -p $(dir $@)
	python3 hash-vectors.py $(VENDOR_DIR) > $@.tmp
	mv $@.tmp $@
$(OUT_DIR)/cdylib/test_hash_known_answers $(OUT_DIR)/staticlib/test_hash_known_answers: $(HASH_VECTORS)
$(OUT_DIR)/cdylib/test_hash_known_answers $(OUT_DIR)/staticlib/test_hash_known_answers: CFLAGS += -I$(OUT_DIR)/include

# The vectors of test_rsa_verify, the same way.
RSA_VECTORS := $(OUT_DIR)/include/rsa_vectors.h
$(RSA_VECTORS): rsa-vectors.py
	@mkdir -p $(dir $@)
	python3 rsa-vectors.py $(VENDOR_DIR) > $@.tmp
	mv $@.tmp $@
$(OUT_DIR)/cdylib/$(RSA_CONTRACT_TEST) $(OUT_DIR)/staticlib/$(RSA_CONTRACT_TEST): $(RSA_VECTORS)
$(OUT_DIR)/cdylib/$(RSA_CONTRACT_TEST) $(OUT_DIR)/staticlib/$(RSA_CONTRACT_TEST): CFLAGS += -I$(OUT_DIR)/include

$(PREVIOUS_HEADER):
	@mkdir -p $(dir $@)
	@if ! git show $(PREVIOUS_RELEASE):crates/oxicrypt-ffi/include/oxicrypt.h > $@.tmp; then \
	  rm -f $@.tmp; \
	  echo "FAILED: cannot read oxicrypt.h at tag $(PREVIOUS_RELEASE); fetch it with git fetch origin tag $(PREVIOUS_RELEASE)"; \
	  exit 1; \
	fi
	@if grep -q 'oxi_slh_dsa_[a-z0-9_]*_keygen_rbg' $@.tmp; then \
	  echo "FAILED: the $(PREVIOUS_RELEASE) header declares an SLH-DSA _keygen_rbg function"; \
	  exit 1; \
	fi
	@if ! grep -q '^int oxi_slh_dsa_sha2_128f_keygen(' $@.tmp; then \
	  echo "FAILED: the $(PREVIOUS_RELEASE) header does not declare oxi_slh_dsa_sha2_128f_keygen"; \
	  exit 1; \
	fi
	mv $@.tmp $@

# Only the previous header is on the include path.
$(OUT_DIR)/cdylib/$(OLD_HEADER_TEST): $(OLD_HEADER_TEST).c $(PREVIOUS_HEADER) $(LIB_DIR)/liboxicrypt_ffi.so
	@mkdir -p $(dir $@)
	$(CC) -I$(PREVIOUS_INCLUDE_DIR) -Wall -Wextra -O2 -o $@ $< -L$(LIB_DIR) -loxicrypt_ffi $(LDLIBS)

$(SIGNED_SO): $(LIB_DIR)/liboxicrypt_ffi.so $(SIGN)
	@mkdir -p $(dir $@)
	name=$$($(LIB_FILE_NAME) $<) || exit 1; \
	cp $< $(dir $@)$$name.tmp && \
	$(SIGN_CMD) $(dir $@)$$name.tmp && \
	mv $(dir $@)$$name.tmp $(dir $@)$$name && \
	ln -sfn $$name $@

$(UNSIGNED_SO): $(LIB_DIR)/liboxicrypt_ffi.so
	@mkdir -p $(dir $@)
	name=$$($(LIB_FILE_NAME) $<) || exit 1; \
	cp $< $(dir $@)$$name && \
	ln -sfn $$name $@

# cdylib link: dynamic. The library is chosen at run time by
# LD_LIBRARY_PATH, so one executable runs against the signed or the
# unsigned copy.
$(OUT_DIR)/cdylib/%: %.c $(LIB_DIR)/liboxicrypt_ffi.so
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $< -L$(LIB_DIR) -loxicrypt_ffi $(LDLIBS)

# staticlib link: the archive is linked into the executable, so the
# executable is what gets signed. It is signed under a temporary name, so a
# failed signing leaves no target that make would treat as up to date. The
# signer refuses an image linked without `-z now`, and not every compiler
# passes it by default.
$(OUT_DIR)/staticlib/%: %.c $(LIB_DIR)/liboxicrypt_ffi.a $(SIGN)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wl,-z,now -o $@.tmp $< $(LIB_DIR)/liboxicrypt_ffi.a $(LDLIBS)
	$(SIGN_CMD) $@.tmp
	mv $@.tmp $@

$(OUT_DIR)/staticlib-unsigned/%: %.c $(LIB_DIR)/liboxicrypt_ffi.a
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_DIR)/liboxicrypt_ffi.a $(LDLIBS)

clean:
	rm -rf $(OUT_DIR)
