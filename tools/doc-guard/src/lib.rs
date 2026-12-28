//! Drift guard: the repository's documents against the workspace as built.
//!
//! The FIPS 140-3 Security Policy, `AGENTS.md`, `README.md`, `ISA.md`, the
//! API manifest, the C header and other documents restate facts about the
//! workspace: counts, crate sets, versions, service tables, contracts. The
//! tests here recompute each fact from the workspace on disk and assert the
//! documents state it, so a document that drifts fails the ordinary test
//! gate.
//!
//! Frozen history — `CHANGELOG.md` sections older than the newest release,
//! dated Appendix B rows, dated `ISA.md` decision entries — records what was
//! true at its date and is deliberately not checked. Only current-state
//! statements are asserted.
//!
//! # The Security Policy is not in this repository
//!
//! The Security Policy is withheld from the public tree and lives in a separate
//! private repository; `docs/security-policy/README.md` explains why and how to
//! request access. The guards that assert its content therefore resolve it
//! at runtime and **skip** when it is unreachable, so an ordinary clone runs
//! green with no configuration at all.
//!
//! A skip prints to stderr, which a passing test discards, so the skip alone
//! cannot be the safety net. `security_policy_is_provisioned` is, and it keys
//! on *claimed* provisioning rather than on absence: an outside contributor
//! cannot obtain this document, and failing on its absence would fail every
//! public clone. That test holds the full state table.

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // A guard that could not run says so on stderr, and the provisioning gate
    // states that a run under the opt-out is not evidence.
    clippy::print_stderr
)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};

    mod acceleration_sites;
    mod acceleration_surface;
    mod acvp_evidence;
    mod byte_comparisons;
    mod comparison_sources;
    mod ecdsa_sources;
    mod ecdsa_surface;
    mod error_texts;
    mod gate_scope;
    mod hash_casts;
    mod hash_docs;
    mod hash_sources;
    mod hmac_sources;
    mod package_scope;
    mod profile_tables;
    mod record_keys;
    mod rsa_sources;
    mod rsa_vectors;
    mod security_policy;
    mod validated_configuration;

    /// The out-of-boundary crate set. The canonical statement of the module
    /// boundary is security-policy.md §1; `policy_states_the_as_built_accounting`
    /// asserts the policy still names exactly these crates and no more,
    /// anywhere in the document, so this constant and the policy cannot drift
    /// apart silently.
    const OUT_OF_BOUNDARY: [&str; 2] = ["oxicrypt-ffi", "oxicrypt-maxwell"];

    /// The in-boundary `unsafe` exception crates. The canonical
    /// statement is security-policy.md §9.2. `accounting()` asserts this set
    /// equals the disk-derived set of in-boundary crates lacking the forbid
    /// attribute, so a `forbid(unsafe_code)` swap — attribute removed from one
    /// crate while another gains it — fails by name, not just by count.
    /// `deny(unsafe_code)` deliberately does not qualify: the policy's claim
    /// is the compiler-hard forbid level.
    const UNSAFE_EXCEPTIONS: [&str; 7] = [
        "oxicrypt-aes-accel",
        "oxicrypt-imageread",
        "oxicrypt-keccak-accel",
        "oxicrypt-platform",
        "oxicrypt-sha-accel",
        "oxicrypt-timer",
        "oxicrypt-zeroize",
    ];

    struct Accounting {
        total: usize,
        in_boundary: usize,
        forbid_in_boundary: usize,
        exceptions: BTreeSet<String>,
        ffi_fns: usize,
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("repo root resolves")
    }

    /// Directory names no tree walk in this suite descends into: version
    /// control metadata, build output, and git worktrees. A worktree under
    /// `.worktrees/` is a separate checkout of another branch, gated by its
    /// own run of this suite; walking it here would hold that branch's files
    /// to this branch's expectations.
    fn is_outside_the_tree(name: &str) -> bool {
        matches!(name, ".git" | "target" | ".worktrees")
    }

    #[test]
    fn tree_walks_skip_only_metadata_build_output_and_worktrees() {
        for skipped in [".git", "target", ".worktrees"] {
            assert!(
                is_outside_the_tree(skipped),
                "`{skipped}` must not be walked"
            );
        }
        for walked in [
            "vendor",
            "docs",
            "crates",
            "scripts",
            "worktrees",
            ".worktrees-old",
        ] {
            assert!(
                !is_outside_the_tree(walked),
                "`{walked}` is part of the tree and must be walked"
            );
        }
    }

    fn read_doc(rel: &str) -> String {
        let path = repo_root().join(rel);
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    // ----- the withheld Security Policy -----
    //
    // The policy is not tracked here. It is resolved at runtime from a private
    // sibling clone, and every guard that asserts its content skips when it is
    // unreachable so a public clone runs green.

    /// The policy's file name inside its repository.
    const POLICY_FILE: &str = "security-policy.md";

    /// Every file withheld from this repository, by name. The Security Policy,
    /// and the jitter-entropy concept mapping — an annex whose columns cite the
    /// policy's own rule numbering and is withheld with it. The containment
    /// sweep denies all of them; only `POLICY_FILE` is resolved at runtime,
    /// because only the policy has assertions that depend on its content.
    const WITHHELD_FILES: [&str; 2] = ["security-policy.md", "jent-concept-mapping.md"];

    /// The default sibling-clone location, relative to `$HOME`. Cloning
    /// `oxiforge/oxicrypt-policy` there needs no further configuration.
    const POLICY_REPO_REL: &str = "repos/oxicrypt-policy";

    /// The in-tree path for the policy, named so
    /// `policy_resolution_precedence_holds` can assert it is never a
    /// resolution target — deliberately **not** a fallback, since a fallback
    /// would make that failure mode reachable and silent at the same time.
    const POLICY_IN_TREE: &str = "docs/security-policy/security-policy.md";

    /// Resolve the Security Policy from an environment value and a home
    /// directory. Split out from [`security_policy_path`] so the precedence can
    /// be exercised against synthetic inputs rather than only against whatever
    /// this machine happens to have provisioned.
    ///
    /// `$OXICRYPT_SECURITY_POLICY` may name the file itself or a directory
    /// containing it: pointing it at the clone directory is the mistake a reader
    /// of the variable's name will make, and accepting both costs one branch.
    fn resolve_policy(env: Option<&str>, home: &str) -> PathBuf {
        if let Some(value) = env.filter(|v| !v.is_empty()) {
            let path = PathBuf::from(value);
            return if path.is_dir() {
                path.join(POLICY_FILE)
            } else {
                path
            };
        }
        Path::new(home).join(POLICY_REPO_REL).join(POLICY_FILE)
    }

    /// Where the Security Policy is expected on this machine.
    fn security_policy_path() -> PathBuf {
        let env = std::env::var("OXICRYPT_SECURITY_POLICY").ok();
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        resolve_policy(env.as_deref(), &home)
    }

    /// The Security Policy's text, or `None` when it is not provisioned.
    ///
    /// `read_to_string`, not `File::open`: opening a *directory* succeeds on
    /// Linux and fails only on read, so an `is_ok()` probe would report a
    /// mis-resolved directory path as provisioned and every guard would then
    /// fail on empty content instead of skipping.
    fn read_policy() -> Option<String> {
        fs::read_to_string(security_policy_path()).ok()
    }

    /// Whether the caller has accepted losing the policy assertions by setting
    /// `OXICRYPT_SECURITY_POLICY_OPTIONAL=1`.
    ///
    /// An opt-out rather than an opt-in: the default must be that an
    /// unprovisioned checkout says so, or an environment without the document
    /// masquerades as a passing gate.
    fn policy_optional() -> bool {
        std::env::var("OXICRYPT_SECURITY_POLICY_OPTIONAL").is_ok_and(|v| v == "1")
    }

    /// Announce a guard that could not run. Stderr is discarded on a passing
    /// test, which is precisely why `security_policy_is_provisioned` exists —
    /// this line is for someone reading a `--nocapture` run, not the safety net.
    fn skip_without_policy(guard: &str) {
        eprintln!(
            "SKIP {guard}: the Security Policy is not provisioned at {}. It is withheld from \
             this repository — see docs/security-policy/README.md.",
            security_policy_path().display()
        );
    }

    /// The resolution precedence holds, checked against inputs whose shape is
    /// known rather than against this machine's provisioning.
    ///
    /// Without this, `resolve_policy` could quietly lose its directory branch or
    /// its environment branch and every other test here would be unaffected:
    /// they all pass when the policy is unreachable, so a resolver that resolved
    /// nothing would read exactly like a clean skip.
    #[test]
    fn policy_resolution_precedence_holds() {
        // A real directory and a real file, so the `is_dir` branch is exercised
        // rather than assumed.
        let dir = repo_root();
        let file = dir.join("README.md");
        assert!(dir.is_dir() && file.is_file(), "fixture paths must exist");

        assert_eq!(
            resolve_policy(Some(&dir.display().to_string()), "/nonexistent-home"),
            dir.join(POLICY_FILE),
            "a directory in $OXICRYPT_SECURITY_POLICY must gain the file name"
        );
        assert_eq!(
            resolve_policy(Some(&file.display().to_string()), "/nonexistent-home"),
            file,
            "a file in $OXICRYPT_SECURITY_POLICY must be used as given"
        );
        assert_eq!(
            resolve_policy(Some(""), "/home/example"),
            Path::new("/home/example")
                .join(POLICY_REPO_REL)
                .join(POLICY_FILE),
            "an empty $OXICRYPT_SECURITY_POLICY must fall through, not resolve to \"\""
        );
        assert_eq!(
            resolve_policy(None, "/home/example"),
            Path::new("/home/example")
                .join(POLICY_REPO_REL)
                .join(POLICY_FILE),
            "the default is the private sibling clone"
        );
        assert_ne!(
            resolve_policy(None, "/home/example"),
            repo_root().join(POLICY_IN_TREE),
            "the in-tree path must never be a resolution target"
        );
    }

    /// Each offset in `code` after which the item `item` stands with exactly
    /// the attributes `attributes`.
    fn items_under(code: &str, item: &str, attributes: &str) -> Vec<usize> {
        let above = |at: usize| code[..at].rsplit(['{', '}', ';']).next();
        code.match_indices(item)
            .filter(|(at, _)| above(*at).is_some_and(|a| a.trim() == attributes))
            .map(|(at, _)| at.saturating_add(item.len()))
            .collect()
    }

    /// Whether `source` declares the function `name` with the one attribute
    /// `#[test]`, and that function's own code makes the skip call for `name`.
    fn is_guard_in(source: &str, name: &str) -> bool {
        const SKIP: &str = "skip_without_policy(";
        let code = slh_dsa_buffers::blank_comments_and_literals(source);
        let declaration = format!("fn {name}() {{");
        items_under(&code, &declaration, "#[test]")
            .iter()
            .any(|open| {
                let brace = open.saturating_sub(1);
                let end = slh_dsa_buffers::matching_close(&code, brace).unwrap_or(*open);
                // Blanking keeps every offset, so both texts split alike.
                let (body, raw) = (&code[*open..end], &source[*open..end]);
                body.match_indices(SKIP)
                    .any(|(at, _)| raw[at..].starts_with(&format!("{SKIP}\"{name}\");")))
            })
    }

    /// Whether the crate whose `lib.rs` is `lib` compiles the guard `name`,
    /// from that file or from the file of a module it declares. `modules` are
    /// the other files, by module name. A file under a `cfg` of its own does
    /// not count.
    fn is_compiled_guard(lib: &str, modules: &[(String, String)], name: &str) -> bool {
        let code = slh_dsa_buffers::blank_comments_and_literals(lib);
        let declared = |module: &str| !items_under(&code, &format!("mod {module};"), "").is_empty();
        let conditional = |source: &str| {
            let code = slh_dsa_buffers::blank_comments_and_literals(source);
            let dense: String = code.split_whitespace().collect();
            dense.contains("#![cfg")
        };
        is_guard_in(lib, name)
            || modules.iter().any(|(module, source)| {
                declared(module) && !conditional(source) && is_guard_in(source, name)
            })
    }

    #[test]
    fn a_guard_is_a_test_that_is_compiled_and_skips_in_its_own_body() {
        let lib = "mod tests {\n    mod other;\n    mod file;\n}\n";
        let guard = "#[test]\nfn guard() {\n    skip_without_policy(\"guard\");\n}\n";
        let compiled = |lib: &str, file: &str| {
            is_compiled_guard(lib, &[("file".to_owned(), file.to_owned())], "guard")
        };
        assert!(compiled(lib, guard));
        assert!(compiled(guard, ""));
        for (from, to) in [
            ("#[test]\n", ""),
            ("#[test]", "// #[test]"),
            ("#[test]", "#[ignore]\n#[test]"),
            ("#[test]", "#[test]\n#[ignore = \"slow\"]"),
            ("#[test]", "#[test]\n#[cfg(any())]"),
            ("guard()", "guards()"),
            ("(\"guard\")", "(\"another\")"),
            ("skip", "// skip"),
            ("skip", "}\nfn helper() {\n    skip"),
        ] {
            assert!(!compiled(lib, &guard.replace(from, to)), "{to:?}");
        }
        for to in [
            "",
            "// mod file;",
            "mod files;",
            "#[cfg(any())]\n    mod file;",
        ] {
            assert!(!compiled(&lib.replace("mod file;", to), guard), "{to:?}");
        }
        let text = format!("const TEXT: &str = r#\"\n{guard}\"#;");
        assert!(!compiled(lib, &text));
        assert!(!compiled(lib, &format!("#![cfg(any())]\n{guard}")));
        assert!(compiled(
            lib,
            &format!("#![allow(x)] // #![cfg(any())]\nuse a;\n{guard}")
        ));
    }

    /// A checkout that *claims* the Security Policy must actually have it.
    ///
    /// The Security Policy is withheld: an outside contributor cannot obtain
    /// it, and failing on its absence would fail `cargo test --workspace` on
    /// every public clone. So the gate fires on *claimed* provisioning rather
    /// than on absence. A checkout claims the policy in exactly two ways:
    /// setting `$OXICRYPT_SECURITY_POLICY`, or having the sibling clone
    /// directory on disk. Either one, with the document unreadable, fails.
    /// Neither one is an ordinary public clone, which passes and says so.
    ///
    /// | State | Outcome |
    /// |---|---|
    /// | policy readable | pass, every guard asserts |
    /// | `$OXICRYPT_SECURITY_POLICY` set, unreadable | **fail** — a named path that is wrong |
    /// | env unset, clone directory present, file unreadable | **fail** — the clone is there, the document is not |
    /// | env unset, no clone directory | pass with a warning — no claim was made |
    /// | `OXICRYPT_SECURITY_POLICY_OPTIONAL=1` | pass with a warning — claim withdrawn explicitly |
    ///
    /// Deleting the clone directory outright silences the gate: that is the
    /// cost of not failing every public clone.
    #[test]
    fn security_policy_is_provisioned() {
        // Each name must be a test this crate compiles and runs, whose own
        // body holds the skip call that makes it a policy guard: an ignored
        // test, or one in a file no module line names, never runs, and a
        // guard that does not skip on absence is not one this gate speaks for.
        const GUARDED: [&str; 27] = [
            "policy_states_the_alpha_values_the_code_implements",
            "policy_seed_path_labels_match_the_code",
            "alpha_means_the_same_thing_in_the_policy_and_the_crate_doc",
            "every_cited_resolution_is_named_somewhere_a_reviewer_can_reach",
            "policy_carries_no_new_unresolved_drafting_markers",
            "policy_states_the_as_built_accounting",
            "policy_defers_the_toolchain_versions_to_the_tree",
            "policy_service_table_matches_the_profile_definitions",
            "policy_tls_service_rows",
            "policy_tls12_version_statement",
            "policy_tls_protocol_restriction",
            "policy_tls_ssp_rows",
            "policy_tls_self_test_row",
            "policy_tls_crate_inventory",
            "policy_no_kdf_components_tls",
            "policy_kdf_service_rows",
            "policy_pbkdf2_dn_statements",
            "policy_kdf_caller_rules",
            "policy_kdf_indicator",
            "policy_hkdf_tls13_restriction",
            "policy_kdf_ssp_rows",
            "policy_kdf_self_test_row",
            "policy_acceleration_statements",
            "policy_hash_statements",
            "policy_hash_usage_rules",
            "policy_aes_acceleration_statement",
            "policy_rsa_verification_statements",
        ];
        let lib = read_doc("tools/doc-guard/src/lib.rs");
        let modules: Vec<(String, String)> =
            fs::read_dir(repo_root().join("tools/doc-guard/src/tests"))
                .expect("the test modules are readable")
                .map(|entry| entry.expect("a directory entry").path())
                .filter_map(|path| Some((path.file_stem()?.to_str()?.to_owned(), path)))
                .map(|(module, path)| (module, fs::read_to_string(path).expect("a source file")))
                .collect();
        for guard in GUARDED {
            assert!(
                is_compiled_guard(&lib, &modules, guard),
                "the guarded-test list names `{guard}`, which is no `#[test]` that this crate \
                 compiles, runs, and skips in its own body when the policy is absent"
            );
        }

        let path = security_policy_path();
        match fs::read_to_string(&path) {
            Ok(_) => return,
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                // Present but unreadable — permissions, a symlink loop, invalid
                // UTF-8. Reporting this as "not provisioned" would tell the
                // operator to clone a repository they already have.
                panic!(
                    "the Security Policy at {} exists but could not be read: {e}. The {} \
                     guards asserting its content did not run.",
                    path.display(),
                    GUARDED.len()
                );
            }
            Err(_) => {}
        }

        let env_set = std::env::var("OXICRYPT_SECURITY_POLICY").is_ok_and(|v| !v.is_empty());
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let clone_dir_present = Path::new(&home).join(POLICY_REPO_REL).is_dir();
        let claimed = env_set || clone_dir_present;

        assert!(
            !claimed || policy_optional(),
            "the Security Policy is missing from {}, but this checkout claims to have it ({}). \
             The {} guards that assert its content ({}) all skip silently without it, so this \
             run says nothing about the document a CST lab reads. Fix the path, or set \
             OXICRYPT_SECURITY_POLICY_OPTIONAL=1 to accept the loss. See \
             docs/security-policy/README.md.",
            path.display(),
            if env_set {
                "$OXICRYPT_SECURITY_POLICY is set"
            } else {
                "the sibling clone directory exists"
            },
            GUARDED.len(),
            GUARDED.join(", ")
        );
        eprintln!(
            "NOTE: the Security Policy was not found at {}. It is withheld from this repository \
             (docs/security-policy/README.md), so this is expected in an ordinary clone. The {} \
             guards asserting its content did not run; this run is not evidence about that \
             document.",
            path.display(),
            GUARDED.len()
        );
    }

    /// The Security Policy must not reappear in the public tree.
    ///
    /// The inverse of every other check here: those assert a document says what
    /// the code does, this asserts a document is absent. An accidental `cp` back
    /// into the tree is otherwise invisible until it is published, and
    /// publication is the one direction that cannot be undone.
    ///
    /// Two detectors: the file-name sweep catches a copy restored at any path,
    /// the phrase sweep one restored under a different name. A copy reflowed as
    /// it was moved evades both, and neither reads git history.
    #[test]
    fn the_security_policy_is_not_in_the_public_tree() {
        /// A phrase the policy states on one line and nothing else in this tree
        /// does. It is the clause
        /// `alpha_means_the_same_thing_in_the_policy_and_the_crate_doc` pins,
        /// so naming it here publishes nothing that test does not.
        const POLICY_PHRASE: &str =
            "the probability that a healthy source producing exactly its claimed min-entropy H";
        /// The files legitimately carrying the phrase literally: this guard, and
        /// the `pre-push` hook that duplicates it for pushes this test does not
        /// run on. Both are detectors, not policy prose. Kept as an exact
        /// expected set rather than a skip list — see the assertion below.
        const PHRASE_EXEMPT: [&str; 2] =
            ["scripts/git-hooks/pre-push", "tools/doc-guard/src/lib.rs"];

        // `vendor/` is NOT skipped. It is tracked, committed content that is
        // published with the tree, unlike `target/`, which is build output. A
        // copy landing there would be published like any other.
        fn walk(
            dir: &Path,
            root: &Path,
            named: &mut Vec<String>,
            phrased: &mut Vec<String>,
            unreadable: &mut Vec<String>,
        ) {
            let rel_of = |p: &Path| p.strip_prefix(root).unwrap_or(p).display().to_string();
            let entries = match fs::read_dir(dir) {
                Ok(e) => e,
                Err(e) => {
                    // Never silent. An unreadable directory contributes nothing
                    // to either detector, which is the same clean-looking result
                    // as containment holding.
                    unreadable.push(format!("{} ({e})", rel_of(dir)));
                    return;
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if is_outside_the_tree(&name) {
                    continue;
                }
                if path.is_dir() {
                    walk(&path, root, named, phrased, unreadable);
                    continue;
                }
                let rel = rel_of(&path);
                if WITHHELD_FILES.iter().any(|w| *w == name) {
                    named.push(rel.clone());
                }
                // Read every file, exempting nothing here: the exemption is an
                // expected-set assertion on the result, so that a walk which
                // reaches no files cannot look like a clean one.
                match fs::read(&path) {
                    Ok(bytes) => {
                        if String::from_utf8_lossy(&bytes).contains(POLICY_PHRASE) {
                            phrased.push(rel);
                        }
                    }
                    Err(e) => unreadable.push(format!("{rel} ({e})")),
                }
            }
        }

        let root = repo_root();
        let mut named = Vec::new();
        let mut phrased = Vec::new();
        let mut unreadable = Vec::new();
        walk(&root, &root, &mut named, &mut phrased, &mut unreadable);
        phrased.sort(); // readdir order is not stable across filesystems

        // Positive control — and it must be a property of THE WALK, not a
        // parallel read. A control that reads the exempt file independently
        // still passes when the walk itself reads nothing, so the expected set
        // is asserted against the walk's OWN output. A walk that read nothing
        // fails; so does a reworded phrase; so does one file too many.
        let expected: Vec<String> = PHRASE_EXEMPT.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            phrased, expected,
            "the phrase sweep must find exactly the files that legitimately carry the detector \
             phrase — the guards themselves — and nothing else. Anything EXTRA is Security \
             Policy prose in the public tree; move it back to the private policy repository. \
             Anything MISSING means the sweep is broken (a reworded phrase, a renamed guard, or \
             a walk reaching no files), and a broken sweep reports containment holding."
        );
        assert!(
            named.is_empty(),
            "these files are withheld from this repository ({WITHHELD_FILES:?}), but one is \
             present: {named:?}. If this is the real document, remove it — it belongs in the \
             private policy repository. See docs/security-policy/README.md."
        );
        assert!(
            unreadable.is_empty(),
            "these paths could not be read, so neither detector examined them and the sweep's \
             clean result does not cover them: {unreadable:?}"
        );
    }

    /// Every library crate under `crates/` (a directory holding a `Cargo.toml`).
    fn workspace_crates() -> BTreeSet<String> {
        let dir = repo_root().join("crates");
        fs::read_dir(&dir)
            .expect("crates/ directory exists")
            .filter_map(Result::ok)
            .filter(|entry| entry.path().join("Cargo.toml").is_file())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    }

    /// A crate "carries the attribute" when its crate root (`src/lib.rs`,
    /// falling back to `src/main.rs`) has a `#![forbid(unsafe_code)]` line.
    fn has_forbid(name: &str) -> bool {
        ["src/lib.rs", "src/main.rs"].iter().any(|root| {
            let path = repo_root().join("crates").join(name).join(root);
            fs::read_to_string(path)
                .is_ok_and(|src| src.lines().any(|l| l.trim() == "#![forbid(unsafe_code)]"))
        })
    }

    /// The ABI number `crates/oxicrypt-ffi/src/abi_version.rs` declares.
    fn abi_version() -> u32 {
        abi_version_in(
            &fs::read_to_string(repo_root().join("crates/oxicrypt-ffi/src/abi_version.rs"))
                .expect("abi_version.rs readable"),
        )
    }

    /// The ABI number the text of `abi_version.rs` declares.
    fn abi_version_in(src: &str) -> u32 {
        src.lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("const OXI_ABI_VERSION: i32 = ")
                    .and_then(|rest| rest.trim_end_matches(';').parse().ok())
            })
            .expect("OXI_ABI_VERSION declared as `const OXI_ABI_VERSION: i32 = <n>;`")
    }

    /// The highest-numbered inventory under `crates/oxicrypt-ffi/abi/`, as an
    /// independent reading of which ABI is current.
    fn newest_inventory_version() -> u32 {
        fs::read_dir(repo_root().join("crates/oxicrypt-ffi/abi"))
            .expect("abi dir")
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.strip_prefix('v')?
                    .strip_suffix(".txt")?
                    .parse::<u32>()
                    .ok()
            })
            .max()
            .expect("at least one abi/v<n>.txt")
    }

    /// Count the functions the shipped C library exports: the function lines
    /// of the current ABI inventory, `crates/oxicrypt-ffi/abi/v<n>.txt`, which
    /// `crates/oxicrypt-ffi/src/abi_tests.rs` pins against the header in both
    /// directions. A function line is `name(params) -> type`; a status-code
    /// line is `NAME = n`; comment lines start with `#`.
    ///
    /// The inventory, not the source, is the oracle because `oxicrypt-ffi/src/`
    /// also declares `pub extern "C" fn` items that compile only under the
    /// `fault-injection` feature (`crates/oxicrypt-ffi/src/test_api.rs`). A
    /// library built without that feature, which is every shipped library,
    /// does not contain them, and the Security Policy does not count them.
    fn ffi_fn_count() -> usize {
        inventory_fn_count(&repo_root().join(abi_inventory()))
    }

    /// The inventory file of the current C interface.
    fn abi_inventory() -> String {
        format!("crates/oxicrypt-ffi/abi/v{}.txt", abi_version())
    }

    fn inventory_fn_count(inventory: &Path) -> usize {
        fs::read_to_string(inventory)
            .expect("ABI inventory readable")
            .lines()
            .filter(|l| is_inventory_fn_line(l))
            .count()
    }

    /// `name(params) -> type`: an identifier, an opening parenthesis, and the
    /// ` -> ` of a return type. Status lines have no parenthesis, comment lines
    /// start with `#`, and a size or constant line would lack the arrow.
    fn is_inventory_fn_line(line: &str) -> bool {
        let l = line.trim();
        !l.starts_with('#')
            && l.contains(") -> ")
            && l.split('(').next().is_some_and(|name| {
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
    }

    /// Whether a source line declares an exported C function. Counting
    /// assumptions, pinned: the `pub … extern "C" fn` prefix stays on one line
    /// (rustfmt wraps after the parameter paren and keeps `pub unsafe extern
    /// "C" fn` together), and every exported function is declared literally,
    /// none macro-generated. If either changes, the source count falls below
    /// the inventory's and the pin test fails, which is the safe direction.
    fn is_extern_c_decl(line: &str) -> bool {
        let l = line.trim_start();
        l.starts_with("pub ") && l.contains("extern \"C\" fn")
    }

    /// Count `pub … extern "C" fn` declarations across `oxicrypt-ffi/src/`,
    /// every feature included. Used only to show the inventory count excludes
    /// the feature-gated test symbols.
    fn ffi_source_extern_fn_count() -> usize {
        fn count_in(dir: &Path) -> usize {
            fs::read_dir(dir)
                .expect("ffi src dir")
                .filter_map(Result::ok)
                .map(|entry| {
                    let path = entry.path();
                    if path.is_dir() {
                        count_in(&path)
                    } else if path.extension().is_some_and(|ext| ext == "rs") {
                        fs::read_to_string(&path)
                            .expect("ffi source readable")
                            .lines()
                            .filter(|l| is_extern_c_decl(l))
                            .count()
                    } else {
                        0
                    }
                })
                .sum()
        }
        count_in(&repo_root().join("crates/oxicrypt-ffi/src"))
    }

    #[test]
    fn ffi_fn_count_is_the_shipped_inventory() {
        assert!(is_inventory_fn_line("oxi_abi_version() -> int"));
        assert!(is_inventory_fn_line("lama_manifest() -> const char *"));
        assert!(is_inventory_fn_line(
            "oxi_sha256(const uint8_t *, uintptr_t, uint8_t *) -> int"
        ));
        assert!(!is_inventory_fn_line("OXI_RESULT_OK = 0"));
        assert!(!is_inventory_fn_line("OXI_RESULT_X = 4 (unused)"));
        assert!(!is_inventory_fn_line(
            "# change that would alter one (a function removed, a parameter or return type"
        ));
        assert!(!is_inventory_fn_line("oxi_abi_version"));
        assert!(!is_inventory_fn_line("sizeof(OxiDrbg) = 32"));
        assert!(!is_inventory_fn_line(""));

        let version = abi_version();
        assert_eq!(
            version,
            newest_inventory_version(),
            "OXI_ABI_VERSION names the newest inventory file"
        );
        let inventory = repo_root().join(format!("crates/oxicrypt-ffi/abi/v{version}.txt"));
        let inventory_text = fs::read_to_string(&inventory).expect("ABI inventory readable");
        let counted = ffi_fn_count();
        assert_eq!(
            counted,
            inventory_text
                .lines()
                .filter(|l| is_inventory_fn_line(l))
                .count()
        );
        assert!(counted > 0);

        let ffi_lib = fs::read_to_string(repo_root().join("crates/oxicrypt-ffi/src/lib.rs"))
            .expect("ffi lib.rs readable");
        let lib_lines: Vec<&str> = ffi_lib.lines().map(str::trim).collect();
        let mod_line = lib_lines
            .iter()
            .position(|l| *l == "mod test_api;")
            .expect("ffi lib.rs declares `mod test_api;`");
        assert_eq!(
            lib_lines.get(mod_line.wrapping_sub(1)).copied(),
            Some("#[cfg(feature = \"fault-injection\")]"),
            "`mod test_api;` is gated behind the fault-injection feature"
        );

        let test_api = fs::read_to_string(repo_root().join("crates/oxicrypt-ffi/src/test_api.rs"))
            .expect("test_api.rs readable");
        let gated: Vec<&str> = test_api
            .lines()
            .filter(|l| is_extern_c_decl(l))
            .filter_map(|l| l.split("fn ").nth(1)?.split('(').next())
            .collect();
        assert!(
            !gated.is_empty(),
            "test_api.rs declares the fault-injection symbols"
        );
        for name in &gated {
            assert!(
                !inventory_text
                    .lines()
                    .any(|l| l.starts_with(&format!("{name}("))),
                "gated symbol `{name}` must not be in the inventory"
            );
        }
        assert_eq!(
            ffi_source_extern_fn_count(),
            counted + gated.len(),
            "every `pub extern \"C\" fn` in oxicrypt-ffi/src is an inventory function or a \
             test_api.rs symbol; a new gated or cfg(test) export elsewhere breaks this sum"
        );
    }

    /// English word for the small counts the docs spell out in prose.
    fn word(n: usize) -> &'static str {
        [
            "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
        ][n]
    }

    fn accounting() -> Accounting {
        let crates = workspace_crates();
        for out in OUT_OF_BOUNDARY {
            assert!(
                crates.contains(out),
                "OUT_OF_BOUNDARY names `{out}`, which is not a crate on disk"
            );
        }
        let in_boundary: BTreeSet<String> = crates
            .iter()
            .filter(|name| !OUT_OF_BOUNDARY.contains(&name.as_str()))
            .cloned()
            .collect();
        let forbid_in_boundary = in_boundary.iter().filter(|name| has_forbid(name)).count();
        let exceptions: BTreeSet<String> = in_boundary
            .iter()
            .filter(|name| !has_forbid(name))
            .cloned()
            .collect();
        let declared: BTreeSet<String> =
            UNSAFE_EXCEPTIONS.iter().map(ToString::to_string).collect();
        assert_eq!(
            exceptions, declared,
            "in-boundary crates without #![forbid(unsafe_code)] no longer match the declared \
             unsafe-exception set — update security-policy.md §9.2, AGENTS.md, and this guard \
             together"
        );
        Accounting {
            total: crates.len(),
            in_boundary: in_boundary.len(),
            forbid_in_boundary,
            exceptions,
            ffi_fns: ffi_fn_count(),
        }
    }

    // ----- claim-versus-code: ISC-125, the α parameter -----
    //
    // A group of criteria are satisfied by a sentence in the policy and by
    // nothing else. A probe can confirm the sentence is present, but nothing
    // detects when the code drifts away from what the sentence asserts — the
    // claim and its enforcement are separate, and only the claim is checked.
    //
    // The guards below compare the two statements directly, so a policy
    // sentence and a crate doc that describe α differently cannot both pass.

    /// The integer ASSIGNED on the line containing `needle`.
    ///
    /// Deliberately not "the last digit run on the line": a trailing comment
    /// (`exp: 40 }; // was 30`) would then parse 30, and the guard would assert
    /// against a value nobody wrote — silently, because the mis-parsed value is
    /// the plausible old one. The comment is stripped first, only the text AFTER
    /// the needle is considered, and finding anything other than exactly one
    /// integer there is a failure rather than a guess.
    fn assigned_u32(src: &str, needle: &str) -> u32 {
        let line = src
            .lines()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no line containing {needle:?}"));
        let code = line.split("//").next().unwrap_or(line);
        let rhs = code
            .split_once(needle)
            .unwrap_or_else(|| panic!("needle vanished from {line:?}"))
            .1;
        let runs: Vec<String> = rhs
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            runs.len(),
            1,
            "expected exactly one integer after {needle:?} on {line:?}, found {runs:?} — \
             refusing to guess which one the code uses"
        );
        runs[0].parse().expect("integer")
    }

    /// Doc-comment markers stripped and whitespace collapsed.
    ///
    /// A claim wrapped across `///` lines is invisible to a literal `contains`,
    /// and rustfmt rewrapping a line would silently exempt it from the check.
    /// Comparing normalised text makes the assertion about the sentence, not
    /// its line breaks.
    fn normalized(text: &str) -> String {
        let stripped: String = text
            .lines()
            .map(|l| {
                let t = l.trim_start();
                t.strip_prefix("//!")
                    .or_else(|| t.strip_prefix("///"))
                    .or_else(|| t.strip_prefix("//"))
                    .unwrap_or(l)
            })
            .collect::<Vec<_>>()
            .join(" ");
        stripped.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The paragraph of `doc` containing `marker`.
    ///
    /// Claims are asserted against current-state prose: a bare
    /// `policy.contains("2⁻²⁰")` is satisfied by any occurrence, including
    /// one inside a dated decision row, so deleting the live sentence would
    /// still pass.
    fn paragraph_containing<'a>(doc: &'a str, marker: &str) -> &'a str {
        doc.split("\n\n")
            .find(|p| p.contains(marker))
            .unwrap_or_else(|| panic!("no paragraph containing {marker:?}"))
    }

    /// ISC-125, the claim-versus-CODE half: α's default and permitted range are
    /// recomputed from the source and asserted against the policy's current-state
    /// paragraph. Changing `Alpha::DEFAULT` without touching the policy fails
    /// here rather than silently making the document wrong.
    #[test]
    fn policy_states_the_alpha_values_the_code_implements() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_states_the_alpha_values_the_code_implements");
            return;
        };
        let health = read_doc("crates/oxicrypt-entropy/src/health.rs");
        let spec = read_doc("crates/oxicrypt-entropy/src/sp800_90b.rs");
        let claim_para = paragraph_containing(&policy, "cutoff-generating parameter");

        let default_exp = assigned_u32(&health, "pub const DEFAULT: Self = Self { exp:");
        let min_exp = assigned_u32(
            &spec,
            "pub const CONTINUOUS_ALPHA_EXP_RECOMMENDED_MIN: u32 =",
        );
        let max_exp = assigned_u32(
            &spec,
            "pub const CONTINUOUS_ALPHA_EXP_RECOMMENDED_MAX: u32 =",
        );

        // Plausibility, without restating the range this test exists to read from
        // disk: a hardcoded `20..=40` here would fail on a legitimate spec change
        // at the guard rather than at the claim.
        // Bound all three, not just their ordering. A mis-parsed `min_exp` of 3
        // ordered below max would otherwise sail through, and 2⁻³ is a security
        // parameter nobody intends. 64 is a generous ceiling on any α exponent a
        // spec revision could plausibly recommend — wide enough not to fight a
        // legitimate change, narrow enough to catch a parse that lost a digit.
        assert!(
            (20..=64).contains(&min_exp)
                && (min_exp..=64).contains(&max_exp)
                && (min_exp..=max_exp).contains(&default_exp),
            "parsed implausible α constants: default={default_exp}, range={min_exp}..={max_exp}"
        );

        let superscript = |n: u32| -> String {
            n.to_string()
                .chars()
                .map(|c| match c {
                    '0' => '⁰',
                    '1' => '¹',
                    '2' => '²',
                    '3' => '³',
                    '4' => '⁴',
                    '5' => '⁵',
                    '6' => '⁶',
                    '7' => '⁷',
                    '8' => '⁸',
                    '9' => '⁹',
                    other => other,
                })
                .collect()
        };

        // A bare `contains` is prefix-matchable: "2⁻³" is a substring of "2⁻³⁰",
        // so a code change to exp 3 would be "found" in a policy that says 30.
        // Require the match to end at a non-superscript-digit boundary.
        let states = |hay: &str, needle: &str| -> bool {
            hay.match_indices(needle).any(|(i, _)| {
                let rest = &hay[i.saturating_add(needle.len())..];
                rest.chars()
                    .next()
                    .is_none_or(|c| !"⁰¹²³⁴⁵⁶⁷⁸⁹".contains(c))
            })
        };

        let default_claim = format!("α = 2⁻{}", superscript(default_exp));
        assert!(
            states(claim_para, &default_claim),
            "the policy's α paragraph does not state the default the code implements \
             ({default_claim:?}); Alpha::DEFAULT is exp={default_exp}"
        );
        let min_claim = format!("2⁻{}", superscript(min_exp));
        assert!(
            states(claim_para, &min_claim),
            "the policy's α paragraph does not state the recommended minimum the code \
             enforces ({min_claim:?}); CONTINUOUS_ALPHA_EXP_RECOMMENDED_MIN is {min_exp}"
        );

        // The range's upper bound is asserted against the CRATE DOC only: the
        // policy does not state it anywhere, and inventing a policy sentence to
        // assert against would be the guard writing its own answer.
        let range_claim = format!("{min_exp}..={max_exp}");
        assert!(
            health.contains(&range_claim),
            "the crate doc no longer states the permitted α range {range_claim:?} that \
             CONTINUOUS_ALPHA_EXP_RECOMMENDED_MIN/MAX define"
        );
    }

    /// Whether `sentence` says that the timer check tells the tested machine
    /// from another machine of its environment row.
    fn claims_timer_check_identifies_machine(sentence: &str) -> bool {
        let lower = sentence.to_lowercase();
        let names_check = ["adequacy check", "timer check"]
            .iter()
            .any(|check| lower.contains(check));
        let identifies = [
            "tells the",
            "tell the",
            "distinguish",
            "look-alike",
            "from a similar",
        ]
        .iter()
        .any(|claim| lower.contains(claim));
        names_check && identifies
    }

    /// The sentences of `text` that [`claims_timer_check_identifies_machine`]
    /// matches. A paragraph is the text between blank lines, and the lines
    /// within it are joined before it is split into sentences, so a claim
    /// wrapped across lines is still one sentence.
    fn timer_check_claims(text: &str) -> Vec<String> {
        let mut claims = Vec::new();
        let mut paragraph = String::new();
        for line in text.lines().chain(core::iter::once("")) {
            let line = line.trim();
            if line.is_empty() {
                claims.extend(
                    paragraph
                        .split('.')
                        .filter(|sentence| claims_timer_check_identifies_machine(sentence))
                        .map(str::to_owned),
                );
                paragraph.clear();
            } else {
                if !paragraph.is_empty() {
                    paragraph.push(' ');
                }
                paragraph.push_str(line);
            }
        }
        claims
    }

    #[test]
    fn timer_check_claims_are_found_across_wrapped_lines() {
        let wrapped =
            "Seeding.\nThe timer check\ndistinguishes the tested machine from a similar one.\n";
        assert_eq!(timer_check_claims(wrapped).len(), 1);
        let separate = "The timer check runs once\n\nand distinguishes the tested machine.\n";
        assert!(timer_check_claims(separate).is_empty());
    }

    #[test]
    fn timer_check_claim_predicate_matches_its_shapes() {
        assert!(claims_timer_check_identifies_machine(
            "The adequacy check is what tells the assessed machine from a look-alike of the \
             same architecture and operating system"
        ));
        assert!(claims_timer_check_identifies_machine(
            "The timer check distinguishes the tested machine from a similar one"
        ));
        assert!(!claims_timer_check_identifies_machine(
            "A row names a class of machines, and the module cannot tell the tested machine \
             from another of the same class"
        ));
        assert!(!claims_timer_check_identifies_machine(
            "A timer that fails its adequacy check on an environment with a row is an entropy \
             failure"
        ));
    }

    /// The seed path labels in `seed_table.rs` are the labels the policy
    /// states, and the policy does not say that the running machine was
    /// assessed: no old label, and no sentence saying that the timer check
    /// tells the tested machine from another.
    #[test]
    fn policy_seed_path_labels_match_the_code() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_seed_path_labels_match_the_code");
            return;
        };
        let table = read_doc("crates/oxicrypt-drbg/src/seed_table.rs");
        let labels: Vec<&str> = ["LABEL_OPERATING_SYSTEM: &str =", "LABEL_ROW_OE_1: &str ="]
            .iter()
            .map(|decl| {
                let start = table
                    .find(decl)
                    .unwrap_or_else(|| panic!("seed_table.rs declares no {decl:?}"));
                let rest = &table[start..];
                let open = rest
                    .find('"')
                    .unwrap_or_else(|| panic!("{decl:?} has no string"));
                let value = &rest[open.saturating_add(1)..];
                let close = value
                    .find('"')
                    .unwrap_or_else(|| panic!("{decl:?} is not terminated"));
                &value[..close]
            })
            .collect();
        assert_eq!(labels.len(), 2);
        for label in &labels {
            assert!(
                policy.contains(&format!("`{label}`")),
                "the policy does not state the seed path label {label:?}"
            );
        }
        assert!(
            policy.contains("`environment-row`"),
            "the policy does not state the path value `environment-row`"
        );
        for old in ["assessed row OE-1", "timer adequacy not met"] {
            assert!(!policy.contains(old), "the policy still states {old:?}");
        }
        let claims = timer_check_claims(&policy);
        assert!(
            claims.is_empty(),
            "the policy says the timer check tells the tested machine from another: {claims:?}"
        );
    }

    /// The rustdoc above the one line of `src` that starts, after
    /// indentation, with `anchor`: the `///` lines directly above it, with
    /// attribute lines between them skipped, prefixes removed.
    fn doc_above(src: &str, anchor: &str) -> String {
        let lines: Vec<&str> = src.lines().collect();
        let found: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.trim_start().starts_with(anchor))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(found.len(), 1, "{anchor:?} must match exactly one line");
        doc_above_line(&lines, found[0])
    }

    /// The rustdoc above line `at` of `lines`, as [`doc_above`] reads it.
    fn doc_above_line(lines: &[&str], at: usize) -> String {
        let mut doc = Vec::new();
        for line in lines[..at].iter().rev() {
            let line = line.trim_start();
            if let Some(text) = line.strip_prefix("///") {
                doc.push(text.trim());
            } else if !line.starts_with("#[") {
                break;
            }
        }
        doc.reverse();
        doc.join("\n")
    }

    /// The body of the one function in `src` whose line starts, after
    /// indentation, with `anchor`: the text between the first `{` after the
    /// anchor and the brace that closes it.
    fn method_body<'a>(src: &'a str, anchor: &str) -> &'a str {
        let starts: Vec<usize> = src
            .match_indices(anchor)
            .map(|(at, _)| at)
            .filter(|&at| {
                let line_start = src[..at].rfind('\n').map_or(0, |n| n.saturating_add(1));
                src[line_start..at].trim().is_empty()
            })
            .collect();
        assert_eq!(starts.len(), 1, "{anchor:?} must start exactly one line");
        let open = starts[0].saturating_add(
            src[starts[0]..]
                .find('{')
                .unwrap_or_else(|| panic!("{anchor:?} has no body")),
        );
        let mut depth = 0usize;
        for (offset, c) in src[open..].char_indices() {
            match c {
                '{' => depth = depth.saturating_add(1),
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return &src[open.saturating_add(1)..open.saturating_add(offset)];
                    }
                }
                _ => {}
            }
        }
        panic!("{anchor:?}: unbalanced braces");
    }

    /// The variants of the error type `ty` that `text` names as
    /// `ty::Variant`, each once, in the order of their first appearance.
    /// `Error::` does not match inside `DrbgError::`.
    fn variants_named(text: &str, ty: &str) -> Vec<String> {
        let needle = format!("{ty}::");
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let mut found: Vec<String> = Vec::new();
        for (at, _) in text.match_indices(&needle) {
            if text[..at].ends_with(ident) {
                continue;
            }
            let rest = &text[at.saturating_add(needle.len())..];
            let name = &rest[..rest.find(|c: char| !ident(c)).unwrap_or(rest.len())];
            let variant = format!("{ty}::{name}");
            if !name.is_empty() && !found.contains(&variant) {
                found.push(variant);
            }
        }
        found
    }

    /// The fallible helpers a DRBG generate calls before its reseed-interval
    /// check, other than the entry gate: the call as the code writes it, the
    /// words its `# Errors` section uses for the errors that call returns,
    /// and the name both are reduced to.
    const DRBG_FALLIBLE_HELPERS: [(&str, &str, &str); 1] = [(
        "self.auto_reseed(",
        "the automatic reseed's errors",
        "<automatic reseed>",
    )];

    /// The errors `text` returns or states, in the order of their first
    /// appearance: each `ty::Variant` it names, and each helper of
    /// [`DRBG_FALLIBLE_HELPERS`] at the position of `needle(helper)`, as the
    /// helper's name.
    fn error_sequence(
        text: &str,
        ty: &str,
        needle: fn(&(&'static str, &'static str, &'static str)) -> &'static str,
    ) -> Vec<String> {
        let prefix = format!("{ty}::");
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let mut at_offsets: Vec<(usize, String)> = Vec::new();
        for (at, _) in text.match_indices(&prefix) {
            if text[..at].ends_with(ident) {
                continue;
            }
            let rest = &text[at.saturating_add(prefix.len())..];
            let name = &rest[..rest.find(|c: char| !ident(c)).unwrap_or(rest.len())];
            if !name.is_empty() {
                at_offsets.push((at, format!("{ty}::{name}")));
            }
        }
        for helper in &DRBG_FALLIBLE_HELPERS {
            for (at, _) in text.match_indices(needle(helper)) {
                at_offsets.push((at, helper.2.to_owned()));
            }
        }
        at_offsets.sort();
        let mut found: Vec<String> = Vec::new();
        for (_, name) in at_offsets {
            if !found.contains(&name) {
                found.push(name);
            }
        }
        found
    }

    /// Fails unless every way `code` can leave is one [`error_sequence`]
    /// sees: a `?` only on a statement that calls a helper of
    /// [`DRBG_FALLIBLE_HELPERS`], every `return` exactly
    /// `return Err(DrbgError::Variant);`, and a `.map_err(` only with a
    /// `DrbgError` variant written out.
    fn assert_fallible_calls_mapped(code: &str, what: &str) {
        for (at, _) in code.match_indices('?') {
            let start = code[..at]
                .rfind([';', '{', '}'])
                .map_or(0, |n| n.saturating_add(1));
            let statement = &code[start..at];
            assert!(
                DRBG_FALLIBLE_HELPERS
                    .iter()
                    .any(|(call, _, _)| statement.contains(call)),
                "{what}: `{}?` returns errors no entry of DRBG_FALLIBLE_HELPERS states",
                statement.trim()
            );
        }
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        for (at, _) in code.match_indices("return") {
            let rest = &code[at.saturating_add("return".len())..];
            if code[..at].ends_with(ident) || rest.starts_with(ident) {
                continue;
            }
            let after_variant = rest
                .trim_start()
                .strip_prefix("Err(")
                .and_then(|err| err.trim_start().strip_prefix("DrbgError::"))
                .map(|variant| variant.trim_start_matches(ident));
            assert!(
                after_variant.is_some_and(|tail| {
                    tail.trim_start()
                        .strip_prefix(')')
                        .is_some_and(|tail| tail.trim_start().starts_with(';'))
                }),
                "{what}: a `return` other than `return Err(DrbgError::Variant);`"
            );
        }
        for (at, _) in code.match_indices(".map_err(") {
            let rest = code[at.saturating_add(".map_err(".len())..].trim_start();
            assert!(
                rest.starts_with("DrbgError::"),
                "{what}: `.map_err(` without a `DrbgError` variant written out"
            );
        }
    }

    /// The code shapes [`assert_fallible_calls_mapped`] accepts: errors
    /// written out, and a `?` on a call of [`DRBG_FALLIBLE_HELPERS`].
    #[test]
    fn fallible_calls_mapped_accepts_written_out_errors() {
        assert_fallible_calls_mapped(
            "if !self.instantiated { return Err(DrbgError::Uninstantiated); }\n\
             self.auto_reseed(ai)?;\n\
             f().map_err(DrbgError::from_rbg);\n\
             let returned = 1;",
            "accepted",
        );
    }

    /// A `?` on a call outside [`DRBG_FALLIBLE_HELPERS`] fails.
    #[test]
    #[should_panic(expected = "returns errors no entry of DRBG_FALLIBLE_HELPERS states")]
    fn fallible_calls_mapped_rejects_an_unlisted_question_mark() {
        assert_fallible_calls_mapped("self.reseed_with_draw(ai)?;", "unlisted ?");
    }

    /// A `return Err(` without a `DrbgError` variant written out fails.
    #[test]
    #[should_panic(expected = "a `return` other than")]
    fn fallible_calls_mapped_rejects_an_unnamed_return_err() {
        assert_fallible_calls_mapped("return Err(e);", "unnamed Err");
    }

    /// An early `return` of another function's result fails.
    #[test]
    #[should_panic(expected = "a `return` other than")]
    fn fallible_calls_mapped_rejects_an_early_return_of_a_call() {
        assert_fallible_calls_mapped("return self.reseed_with_draw(ai);", "early call");
    }

    /// A `return Err(DrbgError::..)` with anything chained after it fails.
    #[test]
    #[should_panic(expected = "a `return` other than")]
    fn fallible_calls_mapped_rejects_a_chained_return_err() {
        assert_fallible_calls_mapped(
            "return Err(DrbgError::Uninstantiated).or(Ok(()));",
            "chained Err",
        );
    }

    /// An early `return Ok(` fails.
    #[test]
    #[should_panic(expected = "a `return` other than")]
    fn fallible_calls_mapped_rejects_an_early_return_ok() {
        assert_fallible_calls_mapped("return Ok(());", "early Ok");
    }

    /// A `.map_err(` without a `DrbgError` variant written out fails.
    #[test]
    #[should_panic(expected = "`.map_err(` without a `DrbgError` variant")]
    fn fallible_calls_mapped_rejects_an_unnamed_map_err() {
        assert_fallible_calls_mapped("f().map_err(into_error);", "unnamed map_err");
    }

    /// The `# Errors` section of a rustdoc: from that heading to the next
    /// heading, or to the end.
    fn errors_section<'a>(doc: &'a str, what: &str) -> &'a str {
        let after = doc
            .split_once("# Errors\n")
            .unwrap_or_else(|| panic!("{what} has no `# Errors` section"))
            .1;
        let end = after
            .match_indices('#')
            .map(|(at, _)| at)
            .find(|&at| at == 0 || after[..at].ends_with('\n'))
            .unwrap_or(after.len());
        &after[..end]
    }

    /// Fails unless `named` reads exactly `order` from the `# Errors`
    /// section of the rustdoc `doc`, with its line breaks as spaces, and the
    /// section says its errors are in order when there is more than one.
    fn assert_errors_in_order<S>(
        doc: &str,
        what: &str,
        order: &[S],
        named: impl Fn(&str) -> Vec<String>,
    ) where
        S: std::fmt::Debug,
        String: PartialEq<S>,
    {
        let errors = errors_section(doc, what).replace('\n', " ");
        let lower = errors.to_lowercase();
        assert!(
            order.len() < 2
                || ["in this order", "in its order", "in the order"]
                    .iter()
                    .any(|phrase| lower.contains(phrase)),
            "{what}: the `# Errors` section does not say its errors are in order"
        );
        assert_eq!(
            named(&errors),
            order,
            "{what}: the `# Errors` section is not in the order the code checks"
        );
    }

    /// A DRBG generate function, followed from its public entry to the
    /// function that holds its checks. Each link is a function and the call
    /// in its body that leads to the next; the errors a link names before
    /// that call come first. `unreachable` lists the checks of the shared
    /// checks function that this entry cannot reach, each with the text of
    /// the call that rules it out.
    struct GenerateChain {
        file: &'static str,
        links: &'static [(&'static str, &'static str)],
        checks: &'static str,
        unreachable: &'static [(&'static str, &'static str)],
    }

    /// The four DRBG generate services whose error order is read from the
    /// code.
    const DRBG_GENERATE_CHAINS: [GenerateChain; 4] = [
        GenerateChain {
            file: "crates/oxicrypt-drbg/src/hmac.rs",
            links: &[
                ("pub fn generate(", "self.generate_gated("),
                ("pub(crate) fn generate_gated(", "self.generate_unwiped("),
            ],
            checks: "fn generate_unwiped(",
            unreachable: &[],
        },
        GenerateChain {
            file: "crates/oxicrypt-drbg/src/hash.rs",
            links: &[
                ("pub fn generate(", "self.generate_gated("),
                ("pub(crate) fn generate_gated(", "self.generate_unwiped("),
            ],
            checks: "fn generate_unwiped(",
            unreachable: &[],
        },
        GenerateChain {
            file: "crates/oxicrypt-drbg/src/ctr.rs",
            links: &[
                ("pub fn generate_df(", "Self::generate_df_unwiped,"),
                ("pub(crate) fn generate_gated(", "body(self,"),
                (
                    "pub(crate) fn generate_df_unwiped(",
                    "self.generate_prologue(additional_input, None,",
                ),
            ],
            checks: "fn generate_prologue<",
            unreachable: &[(
                "DrbgError::InvalidSeedLength",
                "self.generate_prologue(additional_input, None,",
            )],
        },
        GenerateChain {
            file: "crates/oxicrypt-drbg/src/ctr.rs",
            links: &[
                ("pub fn generate_no_df(", "Self::generate_no_df_unwiped,"),
                ("pub(crate) fn generate_gated(", "body(self,"),
                (
                    "fn generate_no_df_unwiped(",
                    "self.generate_prologue(additional_input, Some(F::SEED_LEN),",
                ),
            ],
            checks: "fn generate_prologue<",
            unreachable: &[],
        },
    ];

    /// The order in which `chain`'s code returns its errors: the errors each
    /// link names before its call to the next, then the checks function's
    /// errors in source order up to its reseed-interval check, less the
    /// checks this entry cannot reach.
    fn code_error_order(chain: &GenerateChain) -> Vec<String> {
        let src = read_doc(chain.file);
        let mut text = String::new();
        for (anchor, call) in chain.links {
            let body = method_body(&src, anchor);
            let before = body
                .split_once(call)
                .unwrap_or_else(|| panic!("{} {anchor:?} no longer calls {call:?}", chain.file))
                .0;
            text.push_str(before);
            text.push('\n');
        }
        let checks = method_body(&src, chain.checks);
        let last = "DrbgError::ReseedRequired";
        let at = checks
            .find(last)
            .unwrap_or_else(|| panic!("{} {:?} has no {last}", chain.file, chain.checks));
        let end = checks[at..]
            .find(';')
            .unwrap_or_else(|| panic!("{} {last} ends no statement", chain.file));
        let end = at.saturating_add(end).saturating_add(1);
        text.push_str(&checks[..end]);
        let code: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_fallible_calls_mapped(&code, chain.file);
        let mut order = error_sequence(&code, "DrbgError", |helper| helper.0);
        for (variant, why) in chain.unreachable {
            assert!(
                chain.links.iter().any(|(_, call)| call == why),
                "{} {variant}: the call that rules it out is not a link",
                chain.file
            );
            assert!(
                order.iter().any(|v| v == variant),
                "{} names no {variant}",
                chain.file
            );
            order.retain(|v| v != variant);
        }
        order
    }

    /// Each function [`drbg_error_order_documented`] checks against a fixed
    /// order, because its checks are in another crate, behind the C
    /// interface (the `oxicrypt` functions call the signed library), or are another
    /// function's (`Rbg::fill` reports the generate errors): its file, the
    /// start of its signature line, and its errors in the order the code
    /// checks them.
    const DRBG_ERROR_ORDER: [(&str, &str, &[&str]); 7] = [
        (
            "crates/oxicrypt-module/src/lib.rs",
            "fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError>;",
            &[
                "RbgError::NotOperational",
                "RbgError::Uninstantiated",
                "RbgError::RequestTooLong",
                "RbgError::Busy",
                "RbgError::EntropyUnavailable",
                "RbgError::ReseedRequired",
            ],
        ),
        (
            "oxicrypt/src/ops.rs",
            "pub fn drbg(",
            &["Error::Internal", "Error::NullPointer"],
        ),
        (
            "oxicrypt/src/ops.rs",
            "pub fn entropy_on_demand_test(",
            &[
                "Error::NotOperational",
                "Error::Busy",
                "Error::EntropyUnavailable",
                "Error::NullPointer",
                "Error::Internal",
            ],
        ),
        (
            "oxicrypt/src/ops.rs",
            "pub fn instantiate(",
            &[
                "Error::NotOperational",
                "Error::AlgorithmRestricted",
                "Error::InvalidInput",
                "Error::Busy",
                "Error::EntropyUnavailable",
            ],
        ),
        (
            "oxicrypt/src/ops.rs",
            "pub fn reseed(",
            &[
                "Error::NotOperational",
                "Error::AlgorithmRestricted",
                "Error::InvalidInput",
                "Error::Uninstantiated",
                "Error::Busy",
                "Error::EntropyUnavailable",
            ],
        ),
        (
            "oxicrypt/src/ops.rs",
            "pub fn generate(",
            &[
                "Error::NotOperational",
                "Error::AlgorithmRestricted",
                "Error::InvalidInput",
                "Error::Uninstantiated",
                "Error::OutputTooLong",
                "Error::Busy",
                "Error::EntropyUnavailable",
            ],
        ),
        (
            "oxicrypt/src/ops.rs",
            "pub fn strength_bits(",
            &[
                "Error::NotOperational",
                "Error::AlgorithmRestricted",
                "Error::InvalidInput",
                "Error::Uninstantiated",
            ],
        ),
    ];

    /// Every DRBG generate function, `Rbg::fill` and the six DRBG functions
    /// of the `oxicrypt` crate state their errors in a `# Errors` section, in
    /// the order the code checks them (`prd/drbg.md`, Generate in order, and
    /// Order of checks).
    ///
    /// For the four generate services the order is read from the code, so
    /// reordering either the checks or the `# Errors` section fails. Each
    /// error's place is its first mention inside the function's own
    /// `# Errors` section.
    #[test]
    fn drbg_error_order_documented() {
        let mut checked = 0;
        for chain in &DRBG_GENERATE_CHAINS {
            let code = code_error_order(chain);
            assert!(
                code.len() >= 5,
                "{}: only {code:?} read from the code",
                chain.file
            );
            let anchor = chain.links[0].0;
            let what = format!("{} {anchor:?}", chain.file);
            let doc = doc_above(&read_doc(chain.file), anchor);
            assert_errors_in_order(&doc, &what, &code, |errors| {
                error_sequence(errors, "DrbgError", |helper| helper.1)
            });
            checked += 1;
        }
        for (rel, anchor, order) in DRBG_ERROR_ORDER {
            let what = format!("{rel} {anchor:?}");
            let doc = doc_above(&read_doc(rel), anchor);
            let ty = order[0].split_once("::").map_or("", |(ty, _)| ty);
            assert_errors_in_order(&doc, &what, order, |errors| variants_named(errors, ty));
            checked += 1;
        }
        assert_eq!(checked, 11);
    }

    const MANIFEST: &str = "docs/llm-api-manifest/llm-api.yaml";

    /// The packages that hold the AES and CMAC functions: the C interface,
    /// the two algorithm crates and the `Module` methods of `oxicrypt`.
    const AES_C: &str = "oxicrypt-ffi";
    const AES_CRATE: &str = "oxicrypt-aes";
    const CMAC_CRATE: &str = "oxicrypt-cmac";
    const AES_MODULE: &str = "oxicrypt";

    /// The errors every function in a group of AES and CMAC functions
    /// returns, in the order its code checks them: the package, the
    /// functions as the manifest names them, and the errors by variant, one
    /// for each step. An error returned at several steps stands at each of
    /// them, the state check after the work (`NotOperational`) included. An
    /// error a crate function returns inside `ModeError::Module` is written
    /// as the `oxicrypt_module::Error` variant it carries.
    ///
    /// The table holds names and their order. Whether the condition written
    /// beside a name is the one the code checks needs a reader.
    const AES_ERROR_ORDER: &[(&str, &[&str], &str)] = &[
        (
            AES_C,
            &[
                "oxi_aes_gcm_key_new",
                "oxi_aes_cbc_key_new",
                "oxi_aes_ctr_key_new",
                "oxi_aes_kw_key_new",
            ],
            "NullPointer InvalidInput NotOperational Internal InvalidInput \
             AlgorithmRestricted NotOperational",
        ),
        (
            AES_C,
            &[
                "oxi_aes_gcm_key_new_with_count",
                "oxi_aes_gcm_key_new_with_limit",
                "oxi_aes_ccm_key_new",
                "oxi_aes_cmac_key_new",
                "oxi_aes_xts_key_new",
            ],
            "NullPointer InvalidInput NotOperational Internal InvalidInput \
             AlgorithmRestricted InvalidInput NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_ccm_key_new_with_count"],
            "NullPointer InvalidInput NotOperational Internal InvalidInput \
             AlgorithmRestricted InvalidInput InvalidInput NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_gcm_key_invocations", "oxi_aes_ccm_key_invocations"],
            "NullPointer InvalidInput NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_gcm_seal"],
            "NullPointer InvalidInput NotOperational AlgorithmRestricted InvalidInput Busy \
             InvalidPayloadLength InvalidAadLength Internal KeyExhausted Uninstantiated Busy \
             EntropyUnavailable NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_gcm_open"],
            "NullPointer InvalidInput NotOperational InvalidPayloadLength InvalidAadLength \
             Internal TagMismatch NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_ccm_seal"],
            "NullPointer InvalidInput NotOperational InvalidNonceLength InvalidPayloadLength \
             Internal KeyExhausted NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_ccm_open"],
            "NullPointer InvalidInput NotOperational Internal KeyExhausted TagMismatch \
             NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_cbc_encrypt", "oxi_aes_cbc_decrypt"],
            "NullPointer InvalidInput NotOperational InvalidPayloadLength NotBlockAligned \
             Internal NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_ctr", "oxi_aes_cmac"],
            "NullPointer InvalidInput NotOperational Internal NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_xts_encrypt", "oxi_aes_xts_decrypt"],
            "NullPointer InvalidInput NotOperational LengthMismatch Internal NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_kw_wrap", "oxi_aes_kw_wrap_inverse"],
            "NullPointer InvalidInput NotOperational LengthMismatch InvalidPayloadLength \
             Internal NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_kw_unwrap", "oxi_aes_kw_unwrap_inverse"],
            "NullPointer InvalidInput NotOperational LengthMismatch InvalidPayloadLength \
             Internal TagMismatch NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_kwp_wrap", "oxi_aes_kwp_wrap_inverse"],
            "NullPointer InvalidInput NotOperational LengthMismatch InvalidPayloadLength \
             BufferTooSmall Internal NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_kwp_unwrap", "oxi_aes_kwp_unwrap_inverse"],
            "NullPointer InvalidInput NotOperational LengthMismatch InvalidPayloadLength \
             Internal TagMismatch BufferTooSmall NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_cmac_verify"],
            "NullPointer InvalidInput NotOperational TagMismatch NotOperational",
        ),
        (
            AES_C,
            &[
                "oxi_aes_tls13_seal_key_new",
                "oxi_aes_tls13_open_key_new",
                "oxi_aes_tls12_seal_key_new",
                "oxi_aes_tls12_open_key_new",
            ],
            "NullPointer InvalidInput NotOperational Internal InvalidInput \
             AlgorithmRestricted NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_tls13_seal"],
            "NullPointer InvalidInput NotOperational InvalidInput Busy InvalidInput \
             KeyExhausted InvalidInput InvalidPayloadLength BufferTooSmall Internal \
             NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_tls12_seal"],
            "NullPointer InvalidInput NotOperational InvalidInput Busy InvalidInput \
             KeyExhausted InvalidPayloadLength BufferTooSmall Internal NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_tls13_open"],
            "NullPointer InvalidInput NotOperational InvalidInput Busy InvalidInput \
             KeyExhausted InvalidPayloadLength LengthMismatch BufferTooSmall Internal \
             TagMismatch InvalidInput NotOperational",
        ),
        (
            AES_C,
            &["oxi_aes_tls12_open"],
            "NullPointer InvalidInput NotOperational InvalidInput Busy InvalidInput \
             KeyExhausted InvalidPayloadLength LengthMismatch BufferTooSmall Internal \
             TagMismatch NotOperational",
        ),
        (
            AES_C,
            &[
                "oxi_aes_tls13_key_records_left",
                "oxi_aes_tls12_key_records_left",
            ],
            "NullPointer InvalidInput NotOperational InvalidInput Busy NotOperational",
        ),
        (
            AES_CRATE,
            &[
                "CbcKey::set_key",
                "CtrKey::set_key",
                "GcmKey::set_key",
                "KwKey::set_key",
                "Tls13RecordKey::set_seal_key",
                "Tls13RecordKey::set_open_key",
                "Tls13RecordKey::set_open_key_skipping",
                "Tls12RecordKey::set_seal_key",
                "Tls12RecordKey::set_open_key",
            ],
            "NotOperational InvalidInput AlgorithmRestricted NotOperational",
        ),
        (
            AES_CRATE,
            &["Tls13RecordKey::seal"],
            "NotOperational InvalidInput KeyExhausted InvalidInput InvalidPayloadLength \
             LengthMismatch NotOperational",
        ),
        (
            AES_CRATE,
            &["Tls13RecordKey::open"],
            "NotOperational InvalidInput KeyExhausted InvalidPayloadLength LengthMismatch \
             TagMismatch InvalidInput NotOperational",
        ),
        (
            AES_CRATE,
            &["Tls12RecordKey::seal"],
            "NotOperational InvalidInput KeyExhausted InvalidPayloadLength LengthMismatch \
             NotOperational",
        ),
        (
            AES_CRATE,
            &["Tls12RecordKey::open"],
            "NotOperational InvalidInput KeyExhausted InvalidPayloadLength LengthMismatch \
             TagMismatch NotOperational",
        ),
        (
            AES_CRATE,
            &[
                "GcmKey::set_key_with_count",
                "GcmKey::set_key_with_limit",
                "CcmKey::set_key",
                "XtsKey::set_key",
            ],
            "NotOperational InvalidInput AlgorithmRestricted InvalidInput NotOperational",
        ),
        (
            AES_CRATE,
            &["CcmKey::set_key_with_count"],
            "NotOperational InvalidInput AlgorithmRestricted InvalidInput InvalidInput \
             NotOperational",
        ),
        (
            CMAC_CRATE,
            &["CmacKey::set_key"],
            "NotOperational InvalidInput AlgorithmRestricted InvalidInput NotOperational",
        ),
        (
            AES_CRATE,
            &["EcbKey::set_key"],
            "NotOperational InvalidInput NotOperational",
        ),
        (
            AES_CRATE,
            &["check_cbc_len"],
            "InvalidPayloadLength NotBlockAligned",
        ),
        (AES_CRATE, &["check_xts_len"], "LengthMismatch"),
        (
            AES_CRATE,
            &["check_gcm_lengths"],
            "InvalidPayloadLength InvalidAadLength",
        ),
        (
            AES_CRATE,
            &["check_ccm_lengths"],
            "InvalidNonceLength InvalidPayloadLength",
        ),
        (
            AES_CRATE,
            &[
                "check_kw_plaintext_len",
                "check_kw_ciphertext_len",
                "kwp_wrapped_len",
                "check_kwp_ciphertext_len",
            ],
            "LengthMismatch InvalidPayloadLength",
        ),
        (
            AES_CRATE,
            &["ecb_encrypt", "ecb_decrypt"],
            "NotOperational InvalidInput AlgorithmRestricted InvalidPayloadLength \
             NotBlockAligned NotOperational",
        ),
        (
            AES_CRATE,
            &["cbc_encrypt", "cbc_decrypt"],
            "NotOperational InvalidInput InvalidPayloadLength NotBlockAligned NotOperational",
        ),
        (
            AES_CRATE,
            &["ctr", "xts_encrypt", "xts_decrypt"],
            "NotOperational InvalidInput LengthMismatch NotOperational",
        ),
        (
            AES_CRATE,
            &["gcm_encrypt"],
            "NotOperational InvalidInput InvalidPayloadLength InvalidAadLength LengthMismatch \
             RbgTooWeak KeyExhausted Rbg NotOperational",
        ),
        (
            AES_CRATE,
            &["gcm_decrypt"],
            "NotOperational InvalidInput InvalidPayloadLength InvalidAadLength InvalidIvLength \
             LengthMismatch TagMismatch NotOperational",
        ),
        (
            AES_CRATE,
            &["ccm_encrypt"],
            "NotOperational InvalidInput InvalidTagLength LengthMismatch InvalidNonceLength \
             InvalidPayloadLength KeyExhausted NotOperational",
        ),
        (
            AES_CRATE,
            &["ccm_decrypt"],
            "NotOperational InvalidInput InvalidTagLength LengthMismatch KeyExhausted \
             TagMismatch NotOperational",
        ),
        (
            AES_CRATE,
            &["kw_wrap", "kw_wrap_inverse", "kwp_wrap", "kwp_wrap_inverse"],
            "NotOperational InvalidInput LengthMismatch InvalidPayloadLength LengthMismatch \
             NotOperational",
        ),
        (
            AES_CRATE,
            &[
                "kw_unwrap",
                "kw_unwrap_inverse",
                "kwp_unwrap",
                "kwp_unwrap_inverse",
            ],
            "NotOperational InvalidInput LengthMismatch InvalidPayloadLength LengthMismatch \
             TagMismatch NotOperational",
        ),
        (
            CMAC_CRATE,
            &["cmac"],
            "NotOperational InvalidInput LengthMismatch NotOperational",
        ),
        (
            CMAC_CRATE,
            &["cmac_verify"],
            "NotOperational InvalidInput InvalidTagLength TagMismatch NotOperational",
        ),
        (
            AES_MODULE,
            &[
                "Module::aes_gcm_key",
                "Module::aes_cbc_key",
                "Module::aes_ctr_key",
                "Module::aes_kw_key",
                "Module::aes_tls13_seal_key",
                "Module::aes_tls13_open_key",
                "Module::aes_tls12_seal_key",
                "Module::aes_tls12_open_key",
            ],
            "NotOperational Internal InvalidInput AlgorithmRestricted NotOperational \
             NullPointer",
        ),
        (
            AES_MODULE,
            &[
                "Module::aes_gcm_key_with_count",
                "Module::aes_gcm_key_with_limit",
                "Module::aes_ccm_key",
                "Module::aes_cmac_key",
                "Module::aes_xts_key",
            ],
            "NotOperational Internal InvalidInput AlgorithmRestricted InvalidInput \
             NotOperational NullPointer",
        ),
        (
            AES_MODULE,
            &["Module::aes_ccm_key_with_count"],
            "NotOperational Internal InvalidInput AlgorithmRestricted InvalidInput \
             InvalidInput NotOperational NullPointer",
        ),
        (
            AES_MODULE,
            &["Module::aes_gcm_invocations", "Module::aes_ccm_invocations"],
            "NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_gcm_seal"],
            "NotOperational LengthMismatch AlgorithmRestricted InvalidInput \
             InvalidPayloadLength InvalidAadLength Internal KeyExhausted Uninstantiated Busy \
             EntropyUnavailable NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_gcm_seal_vec"],
            "NotOperational InvalidPayloadLength AlgorithmRestricted InvalidInput \
             InvalidAadLength Internal KeyExhausted Uninstantiated Busy EntropyUnavailable \
             NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_gcm_open"],
            "NotOperational LengthMismatch InvalidPayloadLength InvalidAadLength Internal \
             TagMismatch NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_gcm_open_vec"],
            "NotOperational InvalidPayloadLength InvalidAadLength Internal TagMismatch \
             NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_ccm_seal"],
            "NotOperational LengthMismatch InvalidNonceLength InvalidPayloadLength Internal \
             KeyExhausted NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_ccm_open"],
            "NotOperational LengthMismatch InvalidTagLength Internal KeyExhausted TagMismatch \
             NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_cbc_encrypt", "Module::aes_cbc_decrypt"],
            "NotOperational LengthMismatch InvalidPayloadLength NotBlockAligned Internal \
             NotOperational",
        ),
        (
            AES_MODULE,
            &[
                "Module::aes_ctr",
                "Module::aes_cmac",
                "Module::aes_xts_encrypt",
                "Module::aes_xts_decrypt",
            ],
            "NotOperational LengthMismatch Internal NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_kw_wrap", "Module::aes_kw_wrap_inverse"],
            "NotOperational LengthMismatch InvalidPayloadLength Internal NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_kw_unwrap", "Module::aes_kw_unwrap_inverse"],
            "NotOperational LengthMismatch InvalidPayloadLength Internal TagMismatch \
             NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_kwp_wrap", "Module::aes_kwp_wrap_inverse"],
            "NotOperational LengthMismatch InvalidPayloadLength BufferTooSmall Internal \
             NotOperational Internal",
        ),
        (
            AES_MODULE,
            &["Module::aes_kwp_unwrap", "Module::aes_kwp_unwrap_inverse"],
            "NotOperational LengthMismatch InvalidPayloadLength Internal TagMismatch \
             BufferTooSmall NotOperational Internal",
        ),
        (
            AES_MODULE,
            &["Module::aes_cmac_verify"],
            "NotOperational InvalidTagLength TagMismatch NotOperational",
        ),
        (
            AES_MODULE,
            &["Module::aes_tls13_seal"],
            "InvalidInput NotOperational InvalidInput KeyExhausted InvalidInput \
             InvalidPayloadLength BufferTooSmall Internal NotOperational Internal",
        ),
        (
            AES_MODULE,
            &["Module::aes_tls12_seal"],
            "NotOperational InvalidInput KeyExhausted InvalidPayloadLength BufferTooSmall \
             Internal NotOperational Internal",
        ),
        (
            AES_MODULE,
            &["Module::aes_tls13_open"],
            "NotOperational InvalidInput KeyExhausted InvalidPayloadLength LengthMismatch \
             BufferTooSmall Internal TagMismatch InvalidInput NotOperational Internal",
        ),
        (
            AES_MODULE,
            &["Module::aes_tls12_open"],
            "NotOperational InvalidInput KeyExhausted InvalidPayloadLength LengthMismatch \
             BufferTooSmall Internal TagMismatch NotOperational Internal",
        ),
        (
            AES_MODULE,
            &[
                "Module::aes_tls13_records_left",
                "Module::aes_tls12_records_left",
            ],
            "NotOperational InvalidInput NotOperational",
        ),
    ];

    /// Whether `word` is an error of [`AES_ERROR_ORDER`].
    fn is_aes_error(word: &str) -> bool {
        AES_ERROR_ORDER
            .iter()
            .any(|(_, _, order)| order.split_whitespace().any(|error| error == word))
    }

    /// The variants `text` names as `Error::Variant` or `ModeError::Variant`,
    /// without the type, in order and with every repeat. `ModeError::Module`
    /// is left out: the error it carries is named beside it.
    fn mode_errors_named(text: &str) -> Vec<String> {
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        text.match_indices("Error::")
            .filter_map(|(at, matched)| {
                let before = &text[..at];
                let prefix = &before[before.trim_end_matches(ident).len()..];
                let rest = &text[at.saturating_add(matched.len())..];
                let name = &rest[..rest.find(|c: char| !ident(c)).unwrap_or(rest.len())];
                let wrapper = prefix == "Mode" && name == "Module";
                (matches!(prefix, "" | "Mode") && !wrapper && !name.is_empty())
                    .then(|| name.to_owned())
            })
            .collect()
    }

    /// The first sentence of `text` that names an error of
    /// [`AES_ERROR_ORDER`] and says that it is not returned.
    fn denied_error(text: &str) -> Option<String> {
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        flat.split(". ")
            .find(|sentence| {
                ["never return", "not return", "no longer return"]
                    .iter()
                    .any(|denial| sentence.contains(denial))
                    && sentence
                        .split(|c: char| !c.is_ascii_alphabetic())
                        .any(is_aes_error)
            })
            .map(str::to_owned)
    }

    /// Every function the C header `header` declares whose name starts with
    /// `oxi_aes_`: its return type, empty when that is on another line, and
    /// its name.
    fn header_aes_fns(header: &str) -> Vec<(&str, &str)> {
        header
            .lines()
            .filter(|line| line.starts_with(|c: char| c.is_ascii_alphabetic()))
            .filter_map(|line| {
                let (returns, name) = line.split_at(line.find("oxi_aes_")?);
                Some((returns.trim_end(), &name[..name.find('(')?]))
            })
            .collect()
    }

    /// A `pub fn` as [`pub_fns`] reads it.
    struct PubFn {
        /// `Type::name` for one in an `impl Type` block.
        name: String,
        doc: String,
        fallible: bool,
        /// Marked `#[doc(hidden)]` itself.
        hidden: bool,
        body: String,
    }

    /// What the `impl` header `line` names. For `impl<…>` it is the type
    /// without its parameters, or none when the block is of a trait. For a
    /// plain `impl` it is all the text up to the brace.
    fn impl_owner(line: &str) -> Option<&str> {
        let header = line.strip_suffix(" {")?;
        if let Some(header) = header.strip_prefix("impl ") {
            return Some(header);
        }
        let generics = header.strip_prefix("impl")?;
        let mut depth = 0usize;
        let end = generics.find(|c: char| {
            match c {
                '<' => depth = depth.saturating_add(1),
                '>' => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth == 0
        })?;
        let ty = generics.get(end.saturating_add(1)..)?.trim_start();
        (!ty.contains(" for ")).then(|| ty.split('<').next().unwrap_or(ty))
    }

    /// Every `pub` function of `src` outside its `mod tests` block, whatever
    /// qualifiers stand before its `fn`. It is fallible when `Result` is in
    /// the text after its first `->`. A type alias whose name lacks that
    /// word, a function a macro writes and a trait's methods are not seen.
    fn pub_fns(src: &str) -> Vec<PubFn> {
        let lines: Vec<&str> = src.lines().collect();
        let mut owner = None;
        let mut in_tests = false;
        let mut found = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if line.starts_with("impl ") || line.starts_with("impl<") {
                owner = impl_owner(line);
            } else if *line == "mod tests {" {
                in_tests = true;
            } else if *line == "}" {
                owner = None;
                in_tests = false;
            }
            let item = line.trim_start();
            let Some((qualifiers, rest)) = item
                .strip_prefix("pub ")
                .and_then(|item| item.split_once("fn "))
                .filter(|_| !in_tests)
            else {
                continue;
            };
            let qualifier = |word: &str| {
                matches!(word, "const" | "async" | "unsafe" | "extern") || word.starts_with('"')
            };
            if !qualifiers.split_whitespace().all(qualifier) {
                continue;
            }
            let name = rest.split(['(', '<']).next().unwrap_or(rest);
            let closes = format!("{}}}", &line[..line.len().saturating_sub(item.len())]);
            let body = lines[i..]
                .iter()
                .take_while(|l| **l != closes)
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            let signature = body.split('{').next().unwrap_or(&body);
            found.push(PubFn {
                name: owner.map_or_else(|| name.to_owned(), |ty| format!("{ty}::{name}")),
                doc: doc_above_line(&lines, i),
                fallible: signature
                    .split_once("->")
                    .is_some_and(|(_, returns)| returns.contains("Result")),
                hidden: lines[..i]
                    .iter()
                    .rev()
                    .map(|l| l.trim_start())
                    .take_while(|l| l.starts_with("///") || l.starts_with("#["))
                    .any(|l| l == "#[doc(hidden)]"),
                body,
            });
        }
        found
    }

    /// A function entry of the manifest.
    struct ManifestFn<'a> {
        module: &'a str,
        name: &'a str,
        /// Its `error_variants` rows, each its name and its condition.
        rows: Vec<(&'a str, String)>,
    }

    /// Every function entry of `manifest`.
    fn manifest_fns(manifest: &str) -> Vec<ManifestFn<'_>> {
        let (_, functions) = manifest
            .split_once("\nfunctions:")
            .expect("the manifest has a `functions` list");
        let (functions, _) = functions
            .split_once("\nerror_types:\n")
            .expect("`error_types` follows `functions`");
        functions
            .split("\n  - name: ")
            .skip(1)
            .map(|entry| {
                let mut lines = entry.lines();
                let name = lines.next().unwrap_or("").trim_matches('"');
                let module = lines
                    .next()
                    .and_then(|line| line.strip_prefix("    module: "))
                    .unwrap_or_else(|| panic!("{name}: `module` does not follow `name`"));
                let listed = entry
                    .split_once("\n      error_variants:\n")
                    .map_or("", |(_, listed)| listed);
                let mut rows: Vec<(&str, String)> = Vec::new();
                for line in listed.lines().take_while(|l| l.starts_with("        ")) {
                    if let Some(row) = line.strip_prefix("        - name: ") {
                        rows.push((row, String::new()));
                    } else if let Some((_, condition)) = rows.last_mut() {
                        condition.push_str(line.trim());
                        condition.push(' ');
                    }
                }
                ManifestFn { module, name, rows }
            })
            .collect()
    }

    /// The errors that manifest rows list, in order and with every repeat. A
    /// `Module` row stands for the `oxicrypt_module::Error` variants its
    /// condition names: its words that are errors of [`AES_ERROR_ORDER`] or
    /// have a second capital.
    fn listed_errors(rows: &[(&str, String)]) -> Vec<String> {
        let variant = |word: &&str| {
            is_aes_error(word)
                || (word.starts_with(|c: char| c.is_ascii_uppercase())
                    && word.contains(|c: char| c.is_ascii_lowercase())
                    && word.chars().skip(1).any(|c| c.is_ascii_uppercase()))
        };
        rows.iter()
            .flat_map(|(name, condition)| {
                if *name != "Module" {
                    return vec![(*name).to_owned()];
                }
                condition
                    .split(|c: char| !c.is_ascii_alphabetic())
                    .filter(variant)
                    .map(str::to_owned)
                    .collect()
            })
            .collect()
    }

    /// Whether a manifest entry is of an AES or CMAC function. The entries of
    /// constants and types, whose last name does not start in lower case, and
    /// of the test seams are not.
    fn is_aes_fn(entry: &ManifestFn) -> bool {
        match entry.module {
            AES_C => entry.name.starts_with("oxi_aes_"),
            AES_MODULE => entry.name.starts_with("Module::aes_"),
            AES_CRATE | CMAC_CRATE => {
                let last = entry.name.rsplit("::").next().unwrap_or(entry.name);
                last.starts_with(|c: char| c.is_ascii_lowercase())
                    && !entry.name.starts_with("seam::")
            }
            _ => false,
        }
    }

    /// What is wrong in the manifest with the function `name` of the package
    /// `module`, which returns the errors `order`.
    fn manifest_faults(
        manifest: &[ManifestFn],
        module: &str,
        name: &str,
        order: &[&str],
    ) -> Vec<String> {
        let mut entries = manifest
            .iter()
            .filter(|entry| entry.module == module && entry.name == name);
        let (Some(entry), None) = (entries.next(), entries.next()) else {
            return vec!["not exactly one manifest entry".to_owned()];
        };
        let mut faults = Vec::new();
        let mut due = order.to_vec();
        due.dedup();
        let listed = listed_errors(&entry.rows);
        if listed != due {
            faults.push(format!(
                "the manifest lists {listed:?}, the code returns {order:?}"
            ));
        }
        for (_, condition) in &entry.rows {
            if let Some(denial) = denied_error(condition) {
                faults.push(format!("the manifest denies an error: {denial}"));
            }
        }
        faults
    }

    /// Every public function of the two algorithm crates, and every one of
    /// `oxicrypt` that is a `Module::aes_*` method or calls an `oxi_aes_*`
    /// function, each with its package. The hidden `_internal` ones are left
    /// out.
    fn aes_pub_fns() -> Vec<(&'static str, PubFn)> {
        let root = repo_root();
        let mut found = Vec::new();
        for path in workspace_rs_files() {
            let rel = path.strip_prefix(&root).expect("under the root");
            let module = if rel.starts_with("crates/oxicrypt-aes/src") {
                AES_CRATE
            } else if rel.starts_with("crates/oxicrypt-cmac/src") {
                CMAC_CRATE
            } else if rel.starts_with("oxicrypt/src") {
                AES_MODULE
            } else {
                continue;
            };
            let src = fs::read_to_string(&path).expect("source is readable");
            found.extend(
                pub_fns(&src)
                    .into_iter()
                    .filter(|f| !f.name.ends_with("_internal"))
                    .filter(|f| {
                        module != AES_MODULE
                            || f.name.starts_with("Module::aes_")
                            || f.body.contains("oxi_aes_")
                    })
                    .map(|f| (module, f)),
            );
        }
        found
    }

    /// The header comment of every `oxi_aes_*` function that returns a code,
    /// and the `# Errors` section of every AES and CMAC function that
    /// returns a `Result`, in `oxicrypt-aes`, `oxicrypt-cmac` and
    /// `oxicrypt`'s `Module`, name exactly the errors of
    /// [`AES_ERROR_ORDER`], step by step, and the function's manifest entry
    /// lists the same, with one row for steps that follow each other and
    /// return the same error (`prd/aes.md`, The C interface). None of the
    /// three says of an error that it is not returned, and no other part of
    /// a rustdoc names an error that its `# Errors` section lacks.
    ///
    /// The functions are read from the header and the sources, so one that
    /// [`AES_ERROR_ORDER`] lacks fails, and so does a manifest entry of an
    /// AES or CMAC function that neither declares. The hidden `_internal`
    /// functions, which the manifest does not carry, are left out; [`pub_fns`]
    /// states what it does not see.
    ///
    /// The order itself is read from the code by hand. Of the C functions,
    /// the codes up to the length checks are held to it by the
    /// `c-integration` case `test_aes_order_of_checks.c`; no test holds the
    /// whole order of a Rust function's errors. The conditions, in the
    /// documentation and in the manifest, need a reader.
    #[test]
    fn aes_error_order_documented() {
        let header = read_doc(FFI_HEADER);
        let codes = read_doc("crates/oxicrypt-ffi/src/error.rs");
        let manifest = read_doc(MANIFEST);
        let manifest = manifest_fns(&manifest);

        let c_fns = header_aes_fns(&header);
        let returning = |ty: &str| c_fns.iter().filter(|(ret, _)| *ret == ty).count();
        assert_eq!(
            (c_fns.len(), returning("int"), returning("void")),
            (50, 41, 9),
            "the AES functions the header declares: {c_fns:?}"
        );

        let (documented, infallible): (Vec<_>, Vec<_>) =
            aes_pub_fns().into_iter().partition(|(_, f)| f.fallible);
        let in_module = |module: &str| documented.iter().filter(|(m, _)| *m == module).count();
        assert_eq!(
            (
                in_module(AES_CRATE),
                in_module(CMAC_CRATE),
                in_module(AES_MODULE)
            ),
            (46, 3, 43),
            "the fallible AES and CMAC functions of the crates"
        );

        let mut faults = Vec::new();
        let mut checked = BTreeSet::new();
        for (module, names, order) in AES_ERROR_ORDER {
            let order: Vec<&str> = order.split_whitespace().collect();
            for name in *names {
                let what = format!("{module} `{name}`");
                assert!(checked.insert(what.clone()), "{what} is listed twice");
                if *module == AES_C {
                    let Some((comment, _)) = header_contract(&header, name) else {
                        faults.push(format!("{what}: no declaration under a comment"));
                        continue;
                    };
                    let named = named_codes(comment);
                    for (error, value) in &named {
                        if !codes.contains(&format!("\n    {error} = {value},\n")) {
                            faults.push(format!("{what}: {error} is not {value}"));
                        }
                    }
                    let named: Vec<String> = named.into_iter().map(|(error, _)| error).collect();
                    if named != order {
                        faults.push(format!(
                            "{what}: the header states {named:?}, the code returns {order:?}"
                        ));
                    }
                    if let Some(denial) = denied_error(comment) {
                        faults.push(format!("{what}: the header denies an error: {denial}"));
                    }
                } else if let Some((_, PubFn { doc, .. })) = documented
                    .iter()
                    .find(|(m, f)| m == module && f.name == *name)
                {
                    assert_errors_in_order(doc, &what, &order, mode_errors_named);
                    if let Some(denial) = denied_error(errors_section(doc, &what)) {
                        faults.push(format!("{what}: `# Errors` denies an error: {denial}"));
                    }
                    for error in mode_errors_named(doc) {
                        if !order.contains(&error.as_str()) {
                            faults.push(format!("{what}: {error} is not in `# Errors`"));
                        }
                    }
                } else {
                    faults.push(format!("{what}: no such public function"));
                }
                faults.extend(
                    manifest_faults(&manifest, module, name, &order)
                        .into_iter()
                        .map(|fault| format!("{what}: {fault}")),
                );
            }
        }
        for what in c_fns
            .iter()
            .filter(|(ret, _)| *ret == "int")
            .map(|(_, name)| format!("{AES_C} `{name}`"))
            .chain(documented.iter().map(|(m, f)| format!("{m} `{}`", f.name)))
        {
            if !checked.contains(&what) {
                faults.push(format!("{what}: not in AES_ERROR_ORDER"));
            }
        }
        for ManifestFn { module, name, .. } in manifest.iter().filter(|f| is_aes_fn(f)) {
            let what = format!("{module} `{name}`");
            let declared = checked.contains(&what)
                || (*module == AES_C && c_fns.contains(&("void", *name)))
                || infallible
                    .iter()
                    .any(|(m, f)| m == module && f.name == *name);
            if !declared {
                faults.push(format!("{what}: a manifest entry of no public function"));
            }
        }
        assert!(faults.is_empty(), "{}", faults.join("\n"));
        assert_eq!(checked.len(), 133);
    }

    /// The three warnings a caller acts on are in the documentation. The
    /// rustdoc of every AES and CMAC key type says that moving a set key may
    /// leave a copy of it at the old address, which nothing zeroizes. The
    /// header says that a `Busy` from the DRBG reseeding itself costs an
    /// invocation of the key, and that when a later copy is refused the
    /// outputs already copied are zeroed.
    #[test]
    fn aes_documented_statements() {
        let mut missing = Vec::new();
        let mut key_types = BTreeSet::new();
        for dir in ["crates/oxicrypt-aes/src", "crates/oxicrypt-cmac/src"] {
            let src = read_source_dir(dir);
            let lines: Vec<&str> = src.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let Some(name) = line
                    .strip_prefix("pub struct ")
                    .and_then(|rest| rest.strip_suffix(" {"))
                    .filter(|name| name.ends_with("Key"))
                else {
                    continue;
                };
                key_types.insert(name.to_owned());
                let doc = normalized(&doc_above_line(&lines, i));
                for statement in [
                    "Moving a key after ",
                    " at the old address, which nothing zeroizes. Set the key where it will stay.",
                ] {
                    if !doc.contains(statement) {
                        missing.push(format!("{name}: {statement:?}"));
                    }
                }
            }
        }
        assert_eq!(
            key_types.iter().map(String::as_str).collect::<Vec<_>>(),
            [
                "CbcKey",
                "CcmKey",
                "CmacKey",
                "CtrKey",
                "EcbKey",
                "GcmKey",
                "KwKey",
                "Tls12RecordKey",
                "Tls13RecordKey",
                "XtsKey"
            ]
        );

        let header = read_doc(FFI_HEADER);
        let flat = |comment: &str| {
            comment
                .split_whitespace()
                .filter(|word| *word != "*")
                .collect::<Vec<_>>()
                .join(" ")
        };
        let (seal, _) = header_contract(&header, "oxi_aes_gcm_seal").expect("declared once");
        let reseed = "one whose reseed finds the entropy source busy returns `Busy = 32`, which \
                      costs the invocation that a handle in use does not";
        if !flat(seal).contains(reseed) {
            missing.push(format!("oxi_aes_gcm_seal: {reseed:?}"));
        }
        let (_, contract) = header
            .split_once("Buffer contract of every oxi_aes_* function.")
            .expect("the header states the buffer contract");
        let contract = contract.split("*/").next().unwrap_or(contract);
        let later_copy = "On any refusal every output buffer is left unwritten, except that when \
                          a function has several outputs and a later copy is refused, the outputs \
                          already copied are zeroed.";
        if !flat(contract).contains(later_copy) {
            missing.push(format!("the buffer contract: {later_copy:?}"));
        }
        assert!(missing.is_empty(), "missing: {}", missing.join("\n"));
    }

    /// ISC-125, the meaning half. The policy draws a distinction — α is the
    /// cutoff-generating parameter, NOT the observed false-positive rate — and
    /// the crate doc must carry it rather than the reading the policy rules out.
    ///
    /// Asserted on BOTH surfaces, so drift in either direction fails; one surface
    /// alone would be a sentence matching itself. The whole clause is pinned
    /// rather than two fragments, and the ruled-out reading is asserted ABSENT as
    /// a standalone claim — a doc can contain both fragments while asserting the
    /// opposite, so fragment-presence alone would accept a contradiction.
    #[test]
    fn alpha_means_the_same_thing_in_the_policy_and_the_crate_doc() {
        /// The distinction itself, as the policy states it.
        const CLAUSE: &str = "the probability that a healthy source producing exactly its claimed min-entropy H \
             trips the test";
        /// The reading the policy explicitly rules out. Present as a bare
        /// description of α, it asserts what the policy denies.
        const RULED_OUT: &str = "False-positive probability for the continuous health tests";

        let Some(policy) = read_policy() else {
            skip_without_policy("alpha_means_the_same_thing_in_the_policy_and_the_crate_doc");
            return;
        };
        let health = read_doc("crates/oxicrypt-entropy/src/health.rs");
        let claim_para = paragraph_containing(&policy, "cutoff-generating parameter");

        assert!(
            normalized(claim_para).contains("not the observed false-positive rate"),
            "the policy's α paragraph no longer rules out the false-positive reading"
        );
        let claim_norm = normalized(claim_para);
        let health_norm = normalized(&health);
        assert!(
            claim_norm.contains(CLAUSE),
            "the policy no longer defines α as {CLAUSE:?}"
        );
        assert!(
            health_norm.contains("cutoff-generating") && health_norm.contains(CLAUSE),
            "crates/oxicrypt-entropy/src/health.rs no longer carries the ISC-125 α \
             distinction. The policy says α is the cutoff-generating parameter — {CLAUSE} — \
             and NOT the observed false-positive rate. Update both surfaces together."
        );
        assert!(
            !health_norm.contains(RULED_OUT),
            "crates/oxicrypt-entropy/src/health.rs describes α as {RULED_OUT:?}, the reading \
             the policy explicitly rules out"
        );
    }

    /// No `.rs` file directly under a crate's `src/` calls α a
    /// false-positive probability (ISC-125).
    #[test]
    fn no_source_surface_calls_alpha_a_false_positive_probability() {
        /// The ruled-out reading. The Security Policy says α is the
        /// cutoff-generating parameter and NOT the observed false-positive rate;
        /// any doc describing it as a false-positive probability asserts what the
        /// policy denies.
        const RULED_OUT: &str = "false-positive probability";

        let mut offenders: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        for krate in workspace_crates() {
            let src = repo_root().join("crates").join(&krate).join("src");
            let Ok(entries) = fs::read_dir(&src) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                scanned = scanned.saturating_add(1);
                for (i, line) in text.lines().enumerate() {
                    // The one legitimate use is the sentence that names the
                    // reading in order to rule it out.
                    if line.to_lowercase().contains(RULED_OUT)
                        && !line.contains("would assert the reading")
                    {
                        offenders.push(format!(
                            "{krate}/src/{}:{}",
                            path.file_name().unwrap_or_default().to_string_lossy(),
                            i.saturating_add(1)
                        ));
                    }
                }
            }
        }

        // Positive control: a scan that read nothing would report clean.
        assert!(
            scanned > 20,
            "scanned only {scanned} source files — the sweep is not reaching the workspace"
        );
        assert!(
            offenders.is_empty(),
            "these surfaces describe α as a {RULED_OUT:?}, the reading the Security Policy \
             explicitly rules out (ISC-125). α is the cutoff-generating parameter — the \
             probability that a healthy source at exactly its claimed H trips the test — not \
             the observed false-positive rate:\n    {}",
            offenders.join("\n    ")
        );
    }

    // ----- citation-presence -----
    //
    // Several criteria assert conformance to a specific normative resolution.
    // The claim's entire content is "we satisfy resolution X" — so if X is never
    // named in any document here, a reviewer cannot check the claim against the
    // resolution and the criterion cannot be falsified.

    /// Resolutions cited by a criterion that neither the Security Policy nor
    /// a crate's source names. Listed rather than silently tolerated: the assertion below
    /// requires this set to be EXACT, so citing one of these fails the test until
    /// it is removed here — the list cannot quietly become permanent.
    ///
    /// `D.K R15` is cited by ISC-125, the criterion whose α claim the guards
    /// above assert. `D.K R1` is cited by ISC-123 in longhand
    /// ("IG D.K Resolution-1"): the parser normalises that form, which is one
    /// reflow away from a silent false negative.
    const KNOWN_UNCITED: &[&str] = &["D.J AC6", "D.K R1", "D.K R15", "D.K R5"];

    /// How many distinct resolutions the criteria cite. Pinned rather than
    /// bounded: a threshold is cleared by a deletion, and a citation silently
    /// disappearing is one of the two failures this guard exists to catch.
    const EXPECTED_CITATIONS: usize = 7;

    /// Every `<letter>.<letter> R<n>` / `AC<n>` resolution cited in the ISA.
    ///
    /// The input is normalised first, because the shorthand is not the only
    /// form in use: ISC-123 cites "IG D.K Resolution-1" in longhand, whose
    /// token carries no digit. A comma or extra spacing between the section and
    /// the resolution is tolerated for the same reason: each is one reflow away
    /// from becoming a silent false negative.
    fn cited_resolutions(isa: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let normalised = isa
            .replace("Resolution-", "R")
            .replace("Resolution ", "R")
            .replace("Resolution", "R");
        let isa = normalised.replace(", R", " R").replace(",  R", " R");
        let isa = isa.as_str();
        for line in isa.lines() {
            let bytes: Vec<char> = line.chars().collect();
            for (i, w) in bytes.windows(3).enumerate() {
                if w[0].is_ascii_uppercase() && w[1] == '.' && w[2].is_ascii_uppercase() {
                    let rest: String = bytes.iter().skip(i.saturating_add(3)).collect();
                    let tail = rest.trim_start_matches(' ');
                    if tail.len() == rest.len() {
                        continue;
                    }
                    let token: String = tail
                        .chars()
                        .take_while(char::is_ascii_alphanumeric)
                        .collect();
                    let is_res = (token.starts_with('R') || token.starts_with("AC"))
                        && token.len() > 1
                        && token
                            .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                            .chars()
                            .all(|c| c.is_ascii_digit())
                        && token.chars().any(|c| c.is_ascii_digit());
                    if is_res {
                        out.insert(format!("{}.{} {token}", w[0], w[2]));
                    }
                }
            }
        }
        out
    }

    /// Every `.rs` file under `dir`, recursively.
    fn collect_rs(dir: &Path, out: &mut String) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs")
                && let Ok(t) = fs::read_to_string(&path)
            {
                out.push_str(&t);
            }
        }
    }

    /// A criterion citing a normative resolution must name it somewhere a
    /// reviewer can reach: the Security Policy, or a source file.
    #[test]
    fn every_cited_resolution_is_named_somewhere_a_reviewer_can_reach() {
        // Skipped wholesale rather than split. The parser fixture below is the
        // positive control FOR the unresolved-set assertion, and a control that
        // ran while the thing it controls did not would report a health this
        // guard had not established.
        let Some(policy) = read_policy() else {
            skip_without_policy("every_cited_resolution_is_named_somewhere_a_reviewer_can_reach");
            return;
        };
        let isa = read_doc("ISA.md");
        let cited = cited_resolutions(&isa);

        // Positive control on the extractor's SHAPE, against a synthetic fixture
        // rather than the live ISA. Asserting only "it matched something real"
        // cannot detect narrowing: a parser restricted to one section letter
        // could keep the live count while every other resolution family went
        // unseen.
        let probe = cited_resolutions(
            "- [ ] X: per IG A.B R1 and Z.Y AC12 and D.K Resolution-7, but not D.KR5 or D.K Rx",
        );
        for expect in ["A.B R1", "Z.Y AC12", "D.K R7"] {
            assert!(
                probe.contains(expect),
                "citation parser missed {expect:?} in the shape fixture: {probe:?}"
            );
        }
        for reject in ["D.K R5", "D.K Rx"] {
            assert!(
                !probe.contains(reject),
                "citation parser accepted the near-miss {reject:?}: {probe:?}"
            );
        }

        // And the live extraction is pinned exactly, not by a threshold that one
        // deletion clears. A moving number is the whole point of this guard.
        assert_eq!(
            cited.len(),
            EXPECTED_CITATIONS,
            "the set of resolutions cited by criteria changed: {cited:?}. If a criterion \
             gained or lost a citation, update EXPECTED_CITATIONS and KNOWN_UNCITED together."
        );

        // Source text, so a resolution argued in a crate doc counts as named.
        // Recursive: a non-recursive read misses `src/bin/*.rs`.
        //
        // `tools/` is deliberately NOT in this corpus: this guard's own source
        // names most of the resolutions it checks, so including it would let every citation
        // resolve against the guard's own comments — a check certifying itself.
        let mut sources = String::new();
        for krate in workspace_crates() {
            collect_rs(
                &repo_root().join("crates").join(&krate).join("src"),
                &mut sources,
            );
        }

        // Boundary-checked, not a bare `contains`: "D.K R1" is a substring of
        // "D.K R14", so a single-digit resolution would false-PASS off an
        // unrelated one — turning a silently-missed citation into a silently
        // resolved one, which is worse. Same hazard as `2⁻³` inside `2⁻³⁰`.
        let names = |hay: &str, needle: &str| -> bool {
            hay.match_indices(needle).any(|(i, _)| {
                let rest = &hay[i.saturating_add(needle.len())..];
                rest.chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric())
            })
        };
        // Without this the source half of the corpus could be empty (a renamed
        // `src`, a swallowed read error) and no assertion would notice.
        assert!(
            sources.contains("SP 800-90B"),
            "the crate-source corpus is empty or unreadable ({} bytes) — half the \
             \"policy or a source file\" claim would be silently inert",
            sources.len()
        );

        let unresolved: BTreeSet<String> = cited
            .iter()
            .filter(|r| !names(&policy, r) && !names(&sources, r))
            .cloned()
            .collect();
        let known: BTreeSet<String> = KNOWN_UNCITED.iter().map(|r| (*r).to_owned()).collect();

        let newly_unresolved: Vec<&String> = unresolved.difference(&known).collect();
        assert!(
            newly_unresolved.is_empty(),
            "criteria cite normative resolutions that are named nowhere in this repository, \
             so the claims cannot be checked against the resolutions: {newly_unresolved:?}. \
             Either cite them in the Security Policy or amend the criteria (see #158)."
        );

        // The allow-list must be exact, and the two ways an entry can go stale are
        // reported separately — they call for opposite actions, and a single
        // message would state something false for one of them. Telling a
        // contributor a resolution is "now cited" when they in fact DELETED the
        // citation is the reverse of what happened, on exactly the remedy the
        // forward message recommends.
        let no_longer_cited: Vec<&String> = known.iter().filter(|r| !cited.contains(*r)).collect();
        assert!(
            no_longer_cited.is_empty(),
            "no criterion cites these any more, so the claim lost its normative content: \
             {no_longer_cited:?}. Confirm that was intended, then remove them from \
             KNOWN_UNCITED."
        );
        let now_resolved: Vec<&String> = known
            .iter()
            .filter(|r| cited.contains(*r) && !unresolved.contains(*r))
            .collect();
        assert!(
            now_resolved.is_empty(),
            "these resolutions are now named in the policy or a source, and must be \
             removed from KNOWN_UNCITED: {now_resolved:?}"
        );
    }

    // ----- banned-phrase -----
    //
    // The Security Policy is the document a CST lab and a CMVP reviewer read.
    // The census below pins its drafting markers PER MARKER, so the set cannot
    // change shape quietly.

    /// Drafting markers that must not accumulate in current-state policy prose,
    /// with the number of occurrences open for each.
    ///
    /// Pinned per marker, not as a total. A bare total is satisfied by
    /// substitution — delete a `TODO`, add a `[design pending]`, and the sum is
    /// unchanged.
    ///
    /// `[MARK` is in the list because the policy uses a second convention for the
    /// same thing (`**[MARK: …confirm placement with the CST lab…]**`), which a
    /// `TODO`/`pending]` sweep does not see.
    const OPEN_MARKERS: &[(&str, usize)] = &[
        ("TODO", 1),
        ("TBD", 0),
        ("FIXME", 0),
        ("XXX", 0),
        ("pending]", 0),
        ("[MARK", 0),
    ];

    /// A frozen-history line: a row whose first cell is an ISO date.
    ///
    /// This crate deliberately asserts current-state statements only, so a
    /// historical row quoting a past TODO must not trip the check. The shape is
    /// a real date, not "starts with 20" — the looser form also freezes
    /// `| 2048 | RSA legacy | TODO: … |`, and over-exemption is the exploitable
    /// direction: a marker hidden in a skipped row is invisible, while a row
    /// wrongly counted merely fails loudly.
    fn is_frozen_history(line: &str) -> bool {
        let t = line.trim_start();
        let Some(rest) = t.strip_prefix('|') else {
            return false;
        };
        let cell = rest.trim_start();
        let bytes: Vec<char> = cell.chars().take(10).collect();
        bytes.len() == 10
            && bytes[4] == '-'
            && bytes[7] == '-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    }

    /// The line with inline code spans removed.
    ///
    /// The policy's front matter documents what a `TODO` marker means, and that
    /// sentence must not count as an unresolved item — but skipping the whole
    /// LINE is far too broad. It exempts any line that merely cites the
    /// convention, anywhere in the document, including the other markers
    /// on it. Stripping the backticked span keeps the documentation exempt while
    /// leaving every bare marker on the same line visible.
    fn without_code_spans(line: &str) -> String {
        let mut out = String::new();
        let mut in_span = false;
        for c in line.chars() {
            if c == '`' {
                in_span = !in_span;
            } else if !in_span {
                out.push(c);
            }
        }
        out
    }

    /// The policy must not accumulate unresolved drafting text.
    #[test]
    fn policy_carries_no_new_unresolved_drafting_markers() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_carries_no_new_unresolved_drafting_markers");
            return;
        };

        // Positive control on BOTH carve-outs, against a synthetic fixture rather
        // than the live document. Asserting only that the frozen predicate
        // "matched a lot of rows" cannot detect mis-scoping, so the predicate is
        // exercised on inputs that must and must not match.
        assert!(
            is_frozen_history("| 2026-07-03 | draft-N | resolved an earlier TODO |"),
            "frozen-history predicate no longer recognises a dated change-log row"
        );
        assert!(
            !is_frozen_history("| 2048 | RSA legacy | TODO: decide whether to claim this |"),
            "frozen-history predicate freezes a non-date table row — a marker hidden \
             there would be invisible"
        );
        assert!(
            !is_frozen_history("Ordinary prose mentioning 2026-07-03 and a TODO."),
            "frozen-history predicate matches prose"
        );
        assert_eq!(
            without_code_spans("the `TODO` convention; TODO: name the libc"),
            "the  convention; TODO: name the libc",
            "code-span stripping must exempt the documented convention while leaving \
             a bare marker on the same line visible"
        );

        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut sites: Vec<String> = Vec::new();
        for (i, line) in policy.lines().enumerate() {
            if is_frozen_history(line) {
                continue;
            }
            let scanned = without_code_spans(line);
            for (marker, _) in OPEN_MARKERS {
                // Every occurrence, not one per line: a line already carrying one
                // marker would otherwise make a second marker on it free.
                let n = scanned.matches(marker).count();
                if n > 0 {
                    *counts.entry(marker).or_insert(0) += n;
                    sites.push(format!("line {} [{marker}] x{n}", i.saturating_add(1)));
                }
            }
        }

        for (marker, expected) in OPEN_MARKERS {
            let found = counts.get(marker).copied().unwrap_or(0);
            assert_eq!(
                found,
                *expected,
                "the policy's `{marker}` census changed: found {found}, pinned {expected}.\n  \
                 An INCREASE is a regression — this document is read by a CST lab.\n  \
                 A DECREASE is only progress if the item was resolved: name the issue or \
                 decision that closed it when you lower the pin. Rewording a marker into \
                 unmarked prose, or moving it into a dated table row, lowers this number \
                 without resolving anything — and the item then becomes invisible to this \
                 check permanently. See #159.\n  Sites:\n    {}",
                sites.join("\n    ")
            );
        }
    }

    #[test]
    fn policy_states_the_as_built_accounting() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_states_the_as_built_accounting");
            return;
        };
        let a = accounting();

        let boundary_sentence = format!("Of the {} library crates", a.total);
        assert!(
            policy.contains(&boundary_sentence),
            "policy §1: {boundary_sentence:?} missing"
        );
        let remaining = format!("the remaining {} are inside it", a.in_boundary);
        assert!(
            policy.contains(&remaining),
            "policy §1: {remaining:?} missing"
        );
        let out_word = format!("exactly {}", word(OUT_OF_BOUNDARY.len()));
        assert!(
            policy.contains(&out_word),
            "policy §1: {out_word:?} missing"
        );
        for out in OUT_OF_BOUNDARY {
            assert!(
                policy.contains(&format!("`{out}`")),
                "policy §1: `{out}` not named"
            );
        }

        let ratio = format!("({} of {})", a.forbid_in_boundary, a.in_boundary);
        assert!(policy.contains(&ratio), "policy §9.2: {ratio:?} missing");
        let unsafe_summary = format!(
            "{} carry `#![forbid(unsafe_code)]`, {} are the readily auditable exception crates",
            a.forbid_in_boundary,
            word(a.exceptions.len())
        );
        assert!(
            policy.contains(&unsafe_summary),
            "policy §1: {unsafe_summary:?} missing"
        );
        for exception in &a.exceptions {
            assert!(
                policy.contains(&format!("`{exception}`")),
                "policy: unsafe exception `{exception}` not named"
            );
        }

        let ffi = format!("({} exported functions", a.ffi_fns);
        assert!(policy.contains(&ffi), "policy §3.1: {ffi:?} missing");
    }

    #[test]
    fn agents_md_states_the_as_built_accounting() {
        let a = accounting();
        let agents = read_doc("AGENTS.md");

        let workspace = format!("a {}-crate workspace", a.total);
        assert!(
            agents.contains(&workspace),
            "AGENTS.md: {workspace:?} missing"
        );
        let ratio = format!(
            "{} of the {} crates inside the cryptographic boundary",
            a.forbid_in_boundary, a.in_boundary
        );
        assert!(agents.contains(&ratio), "AGENTS.md: {ratio:?} missing");
        let exceptions = format!(
            "The {} readily auditable in-boundary exceptions",
            word(a.exceptions.len())
        );
        assert!(
            agents.contains(&exceptions),
            "AGENTS.md: {exceptions:?} missing"
        );
        for exception in &a.exceptions {
            assert!(
                agents.contains(&format!("`{exception}`")),
                "AGENTS.md: unsafe exception `{exception}` not named"
            );
        }
    }

    #[test]
    fn readme_states_the_count_and_lists_every_crate() {
        let a = accounting();
        let readme = read_doc("README.md");

        let header = format!("with {} crates", a.total);
        assert!(
            readme.contains(&header),
            "README architecture header: {header:?} missing"
        );
        for name in workspace_crates() {
            let listed = readme.lines().any(|line| {
                line.starts_with("  ") && line.split_whitespace().next() == Some(name.as_str())
            });
            assert!(listed, "README crate tree: `{name}` row missing");
        }
    }

    // ----- which side of the boundary prose places a crate on -----
    //
    // The accounting tests above check numerals and crate-set membership. A
    // sentence placing a crate on the wrong side of the boundary carries no
    // numeral, so it passes them while contradicting `OUT_OF_BOUNDARY`. The
    // sweep below reads the side each sentence assigns to a named crate.

    /// The side of the module boundary a phrase places its subject on.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Side {
        Inside,
        Outside,
    }

    /// Word sequences that name `oxicrypt-ffi` without spelling the crate
    /// name, as the C API documents and the generated header do.
    const FFI_ALIASES: [[&str; 2]; 4] = [
        ["ffi", "shim"],
        ["abi", "shim"],
        ["ffi", "crate"],
        ["c", "abi"],
    ];

    /// Verbs after `boundary` that open a list of what is inside it.
    const BOUNDARY_ENUMERATORS: [&str; 6] = [
        "covers",
        "contains",
        "includes",
        "comprises",
        "holds",
        "encompasses",
    ];

    /// Verbs that make a later boundary phrase a report of what something
    /// else said ("corrected the table, which listed `x` as outside the
    /// boundary") rather than a statement of this document's own.
    const REPORTING_VERBS: [&str; 7] = [
        "listed",
        "placed",
        "described",
        "marked",
        "stated",
        "called",
        "claimed",
    ];

    /// Abbreviations whose trailing period does not end a sentence.
    const ABBREVIATIONS: [&str; 5] = ["e.g.", "i.e.", "vs.", "etc.", "cf."];

    /// Words that end the reach of a boundary phrase: a subject on the far
    /// side of one belongs to a different clause.
    const CLAUSE_STOPS: [&str; 8] = [
        "which", "whose", "where", "while", "whereas", "but", "unlike", "except",
    ];

    /// Verbs that make a following `in-boundary` / `out-of-boundary`
    /// adjective a statement about the subject ("`x` is an in-boundary crate")
    /// rather than a description of the noun after it.
    const COPULAS: [&str; 6] = ["is", "are", "was", "be", "remains", "stays"];

    /// One word of prose.
    #[derive(Debug)]
    struct Word {
        /// Lower-cased, with emphasis and code markers and surrounding
        /// punctuation removed, and a possessive `'s` dropped.
        text: String,
        /// The crates the raw token names: a crate name, a `crates/<name>`
        /// path, an `<name>::item` path, the snake-case spelling, or the
        /// text or target of a markdown link.
        crates: Vec<String>,
        /// A comma directly follows the word.
        comma: bool,
        /// A semicolon directly follows the word, ending a clause.
        semicolon: bool,
        /// A colon directly follows the word.
        colon: bool,
    }

    /// A sentence, or a whole table row.
    #[derive(Debug)]
    struct Sentence {
        words: Vec<Word>,
        table_row: bool,
    }

    /// The crates of `sides` that `raw` names.
    fn crates_in(raw: &str, sides: &BTreeMap<String, Side>) -> Vec<String> {
        if raw.contains("oxicrypt-*") {
            return sides.keys().cloned().collect();
        }
        let mut found: Vec<String> = Vec::new();
        for piece in raw.split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_')) {
            let name = piece.to_lowercase().replace('_', "-");
            if sides.contains_key(&name) && !found.contains(&name) {
                found.push(name);
            }
        }
        found
    }

    fn prose_word(raw: &str, sides: &BTreeMap<String, Side>) -> Word {
        let bare: String = raw.chars().filter(|c| !matches!(c, '`' | '*')).collect();
        let trimmed = bare
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '-')
            .to_lowercase();
        // A dash standing alone is kept as a word: it can open a list.
        let text = if matches!(bare.as_str(), "—" | "–" | "--") {
            "—".to_string()
        } else {
            trimmed
                .strip_suffix("'s")
                .or_else(|| trimmed.strip_suffix("’s"))
                .unwrap_or(&trimmed)
                .to_string()
        };
        Word {
            text,
            crates: crates_in(raw, sides),
            comma: bare.trim_end_matches([')', '"', '\'']).ends_with(','),
            semicolon: bare.trim_end_matches([')', '"', '\'']).ends_with(';'),
            colon: bare.trim_end_matches([')', '"', '\'']).ends_with(':'),
        }
    }

    /// Whether `raw` ends a sentence: it ends in `.`, `!` or `?` and is not
    /// one of `ABBREVIATIONS`.
    fn ends_sentence(raw: &str) -> bool {
        let bare: String = raw.chars().filter(|c| !matches!(c, '`' | '*')).collect();
        let bare = bare.trim_end_matches([')', '"', '\'']);
        let lead = bare
            .trim_start_matches(|c: char| !c.is_alphanumeric())
            .to_lowercase();
        bare.ends_with(['.', '!', '?']) && !ABBREVIATIONS.contains(&lead.as_str())
    }

    /// The sentences of `text`.
    ///
    /// A sentence ends at a sentence-ending word, at a blank line, and at the
    /// start of a table row, list item, block quote or heading; a table row is
    /// kept whole as one unit. A numbered item needs no rule of its own: its
    /// `1.` already ends the sentence before it. A fenced code block in
    /// markdown is not prose and is skipped: a crate tree drawn in one has no
    /// sentence boundaries. With `toml` no line starts a unit, so a sentence
    /// wrapped across ` * ` or `#` comment lines reads as one sentence rather
    /// than as a list item or heading per line.
    fn prose_sentences(text: &str, toml: bool, sides: &BTreeMap<String, Side>) -> Vec<Sentence> {
        let mut units: Vec<(String, bool)> = Vec::new();
        let mut current = (String::new(), false);
        let mut in_fence = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if !toml && (trimmed.starts_with("```") || trimmed.starts_with("~~~")) {
                in_fence = !in_fence;
                units.push(std::mem::take(&mut current));
                continue;
            }
            if in_fence {
                continue;
            }
            let table_row = !toml && trimmed.starts_with('|');
            let starts_unit = !toml
                && (table_row
                    || trimmed.starts_with("- ")
                    || trimmed.starts_with("* ")
                    || trimmed.starts_with('#')
                    || trimmed.starts_with('>'));
            if trimmed.is_empty() || starts_unit || current.1 {
                units.push(std::mem::take(&mut current));
            }
            current.1 = table_row;
            current.0.push(' ');
            current.0.push_str(trimmed);
        }
        units.push(current);

        let mut sentences = Vec::new();
        for (unit, table_row) in units {
            let mut words = Vec::new();
            for raw in unit.split_whitespace() {
                let w = prose_word(raw, sides);
                if !w.text.is_empty() || !w.crates.is_empty() {
                    words.push(w);
                }
                if !table_row && ends_sentence(raw) && !words.is_empty() {
                    sentences.push(Sentence {
                        words: std::mem::take(&mut words),
                        table_row,
                    });
                }
            }
            if !words.is_empty() {
                sentences.push(Sentence { words, table_row });
            }
        }
        for sentence in &mut sentences {
            let words = &mut sentence.words;
            for i in 1..words.len() {
                let prev = i.saturating_sub(1);
                let pair = [words[prev].text.as_str(), words[i].text.as_str()];
                if words[prev].crates.is_empty()
                    && sides.contains_key("oxicrypt-ffi")
                    && FFI_ALIASES.contains(&pair)
                {
                    words[prev].crates.push("oxicrypt-ffi".to_string());
                }
            }
        }
        sentences
    }

    /// A boundary phrase found in a sentence.
    struct Phrase {
        side: Side,
        start: usize,
        end: usize,
        /// Whether the phrase is `in-boundary`, `out-of-boundary`, `out of
        /// boundary`, `boundary crate(s)`, or `boundary` before a verb of
        /// [`BOUNDARY_ENUMERATORS`].
        adjective: bool,
    }

    /// The boundary phrase starting at `w[i]`, if any.
    ///
    /// `inside`, `within` and `outside`, and `in` followed by a determiner,
    /// state a side when `boundary` follows within six words. `outside world`
    /// states nothing.
    fn phrase_at(w: &[Word], i: usize) -> Option<Phrase> {
        let text = |k: usize| w.get(k).map_or("", |x| x.text.as_str());
        let adjective = |side, end| {
            Some(Phrase {
                side,
                start: i,
                end,
                adjective: true,
            })
        };
        let next = i.saturating_add(1);
        match text(i) {
            "in-boundary" => return adjective(Side::Inside, next),
            "out-of-boundary" => return adjective(Side::Outside, next),
            "out" if text(next) == "of" && text(next.saturating_add(1)) == "boundary" => {
                return adjective(Side::Outside, next.saturating_add(2));
            }
            "boundary" if matches!(text(next), "crate" | "crates") => {
                return adjective(Side::Inside, next);
            }
            "boundary" if BOUNDARY_ENUMERATORS.contains(&text(next)) => {
                return adjective(Side::Inside, next.saturating_add(1));
            }
            _ => {}
        }
        let (side, from) = match text(i) {
            "inside" | "within" => (Side::Inside, next),
            "outside" if text(next) != "world" => (Side::Outside, next),
            "in" if matches!(text(next), "the" | "its" | "this" | "that") => {
                (Side::Inside, next.saturating_add(1))
            }
            _ => return None,
        };
        (from..=i.saturating_add(6))
            .find(|&k| text(k) == "boundary")
            .map(|k| Phrase {
                side,
                start: i,
                end: k.saturating_add(1),
                adjective: false,
            })
    }

    /// Whether the phrase is negated: `not`, `never` or `no longer` directly
    /// before it. A negated phrase states no side and binds nothing.
    fn negated(w: &[Word], start: usize) -> bool {
        let before = |back: usize| {
            start
                .checked_sub(back)
                .and_then(|k| w.get(k))
                .map_or("", |x| x.text.as_str())
        };
        matches!(before(1), "not" | "never") || (before(2) == "no" && before(1) == "longer")
    }

    /// Whether an adjective phrase is predicated of the subject before it.
    fn predicated(w: &[Word], start: usize) -> bool {
        let before = |back: usize| {
            start
                .checked_sub(back)
                .and_then(|k| w.get(k))
                .map_or("", |x| x.text.as_str())
        };
        COPULAS.contains(&before(1))
            || (matches!(before(1), "a" | "an") && COPULAS.contains(&before(2)))
    }

    /// The crates a predicate phrase starting at `start` describes, searching
    /// back no further than `floor`, the end of the previous phrase.
    fn subjects_before(w: &[Word], start: usize, floor: usize) -> Vec<String> {
        let mut subjects = Vec::new();
        let mut last: Option<usize> = None;
        let mut joined = false;
        for k in (floor..start).rev() {
            let word = &w[k];
            if CLAUSE_STOPS.contains(&word.text.as_str()) || word.semicolon {
                break;
            }
            if word.crates.is_empty() {
                continue;
            }
            if let Some(after) = last {
                let gap: Vec<&str> = w[k.saturating_add(1)..after]
                    .iter()
                    .map(|x| x.text.as_str())
                    .collect();
                let conj = !gap.is_empty() && gap.iter().all(|g| matches!(*g, "and" | "or"));
                if conj {
                    joined = true;
                } else if !(gap.is_empty() && word.comma && joined) {
                    break;
                }
            }
            subjects.extend(word.crates.iter().cloned());
            last = Some(k);
        }
        subjects
    }

    /// The crates named after an adjective phrase, up to the next phrase,
    /// clause stop or semicolon: "the in-boundary crates are `a`, `b`".
    fn subjects_after(w: &[Word], end: usize) -> Vec<String> {
        let mut subjects = Vec::new();
        for k in end..w.len() {
            if CLAUSE_STOPS.contains(&w[k].text.as_str())
                || phrase_at(w, k).is_some()
                || (k > end && w[k].text == "—")
            {
                break;
            }
            subjects.extend(w[k].crates.iter().cloned());
            if w[k].semicolon {
                break;
            }
        }
        subjects
    }

    /// Whether a predicate phrase ending before `w[end]` opens a list of what
    /// it describes: "everything inside the boundary — `a`, `b`" or "inside
    /// the boundary: `a`, `b`".
    fn opens_list(w: &[Word], end: usize) -> bool {
        end.checked_sub(1)
            .and_then(|k| w.get(k))
            .is_some_and(|x| x.colon)
            || w.get(end).is_some_and(|x| x.text == "—")
    }

    /// Every (crate, stated side, sentence) in `text` that contradicts `sides`.
    fn boundary_side_violations(
        text: &str,
        toml: bool,
        sides: &BTreeMap<String, Side>,
    ) -> Vec<(String, Side, String)> {
        let mut found = Vec::new();
        for sentence in prose_sentences(text, toml, sides) {
            let w = &sentence.words;
            let joined = || {
                w.iter()
                    .map(|x| x.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let mut floor = 0;
            let mut i = 0;
            while i < w.len() {
                let Some(phrase) = phrase_at(w, i) else {
                    i = i.saturating_add(1);
                    continue;
                };
                let reported_speech = w.get(floor..phrase.start).is_some_and(|before| {
                    before
                        .iter()
                        .any(|x| REPORTING_VERBS.contains(&x.text.as_str()))
                });
                if !negated(w, phrase.start) && !reported_speech {
                    let mut subjects: Vec<String> = if sentence.table_row {
                        w.iter().flat_map(|x| x.crates.iter().cloned()).collect()
                    } else if phrase.adjective && !predicated(w, phrase.start) {
                        subjects_after(w, phrase.end)
                    } else {
                        let before = subjects_before(w, phrase.start, floor);
                        if before.is_empty() && opens_list(w, phrase.end) {
                            subjects_after(w, phrase.end)
                        } else {
                            before
                        }
                    };
                    let mut seen = BTreeSet::new();
                    subjects.retain(|name| seen.insert(name.clone()));
                    for name in subjects {
                        if sides[&name] != phrase.side {
                            found.push((name, phrase.side, joined()));
                        }
                    }
                }
                floor = phrase.end;
                i = phrase.end;
            }
        }
        found
    }

    /// The boundary side of every crate under `crates/`, from `OUT_OF_BOUNDARY`.
    fn crate_sides() -> BTreeMap<String, Side> {
        let a = accounting();
        let sides: BTreeMap<String, Side> = workspace_crates()
            .into_iter()
            .map(|name| {
                let side = if OUT_OF_BOUNDARY.contains(&name.as_str()) {
                    Side::Outside
                } else {
                    Side::Inside
                };
                (name, side)
            })
            .collect();
        assert_eq!(
            sides.values().filter(|s| **s == Side::Inside).count(),
            a.in_boundary
        );
        sides
    }

    /// The `## [Unreleased]` section of a changelog, or "" when it has no
    /// such heading; the sweep's liveness check uses it to find the heading.
    fn unreleased(changelog: &str) -> String {
        changelog
            .split("\n## [")
            .find(|section| section.starts_with("Unreleased]"))
            .unwrap_or("")
            .to_string()
    }

    /// The changelog text a reader takes as current: the `## [Unreleased]`
    /// section and the newest released section below it, which a release
    /// leaves holding every note it ships. Older sections are frozen history.
    fn current_changelog(changelog: &str) -> String {
        let sections: Vec<&str> = changelog.split("\n## [").collect();
        match sections.iter().position(|s| s.starts_with("Unreleased]")) {
            Some(i) => sections
                .get(i..sections.len().min(i.saturating_add(2)))
                .unwrap_or_default()
                .join("\n## ["),
            None => String::new(),
        }
    }

    /// The `description` values of a `Cargo.toml`, one paragraph each.
    fn descriptions(manifest: &str) -> String {
        manifest
            .lines()
            .filter_map(|l| {
                let (key, value) = l.split_once('=')?;
                (key.trim() == "description").then(|| value.trim().trim_matches('"').to_string())
            })
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// The `//!` documentation of a Rust source file, as markdown. Every
    /// other line becomes a blank line, so a crate doc never runs on into
    /// code.
    fn crate_doc(src: &str) -> String {
        src.lines()
            .map(|l| {
                let t = l.trim_start();
                t.strip_prefix("//!")
                    .map_or("", |rest| rest.strip_prefix(' ').unwrap_or(rest))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The wrong boundary statements in one swept file, one line each.
    /// `name` is the file's path relative to the repository root; a `.toml`
    /// file is read with its comment decoration stripped, and a `.rs` file
    /// by its `//!` documentation alone.
    fn file_boundary_violations(
        name: &str,
        text: &str,
        sides: &BTreeMap<String, Side>,
    ) -> Vec<String> {
        let ext = Path::new(name).extension().and_then(|e| e.to_str());
        let file = Path::new(name).file_name().and_then(|f| f.to_str());
        let text = if ext == Some("rs") {
            crate_doc(text)
        } else if file == Some("CHANGELOG.md") {
            current_changelog(text)
        } else if file == Some("Cargo.toml") {
            descriptions(text)
        } else {
            text.to_string()
        };
        boundary_side_violations(&text, ext == Some("toml"), sides)
            .into_iter()
            .map(|(krate, side, sentence)| {
                format!("{name}: `{krate}` stated {side:?}: {sentence:?}")
            })
            .collect()
    }

    /// The names of the crates `boundary_side_violations` reports in `text`.
    fn reported(text: &str, toml: bool, sides: &BTreeMap<String, Side>) -> Vec<String> {
        boundary_side_violations(text, toml, sides)
            .into_iter()
            .map(|(name, _, _)| name)
            .collect()
    }

    /// Statements the side reader must report, with the full report: the
    /// text, whether it is read as TOML, and the crates reported in order.
    const MUST_FIRE: &[(&str, bool, &[&str])] = &[
        // Statements that place `oxicrypt-ffi` inside the boundary, in prose
        // and in a numbered list.
        (
            "**Boundary note:** The C FFI shim resides *inside* the FIPS 140-3 module\n\
                 boundary. It is thin glue that calls the same Rust functions.",
            false,
            FFI,
        ),
        (
            "5. The FFI crate is workspace-internal and ships inside the FIPS\n   \
                 boundary alongside the algorithm crates.",
            false,
            FFI,
        ),
        // A sentence wrapped across decorated comment lines reads as one
        // sentence only with the decoration stripped.
        (
            "header = \"\"\"/*\n * The C ABI shim resides INSIDE the FIPS 140-3\n \
                 * module boundary.\n */\"\"\"",
            true,
            FFI,
        ),
        (
            "# The C ABI shim resides inside the\n# module boundary.",
            true,
            FFI,
        ),
        // Phrasings.
        ("`oxicrypt-ffi` is in the boundary.", false, FFI),
        (
            "`oxicrypt-ffi` is in the cryptographic boundary.",
            false,
            FFI,
        ),
        ("`oxicrypt-ffi` is in the module boundary.", false, FFI),
        ("`oxicrypt-ffi` sits within the boundary.", false, FFI),
        ("`oxicrypt-aes` is out of boundary.", false, AES),
        ("`oxicrypt-aes` is out-of-boundary.", false, AES),
        (
            "`oxicrypt-maxwell` is an in-boundary estimator.",
            false,
            &["oxicrypt-maxwell"],
        ),
        (
            "The boundary crates are `oxicrypt-ffi` and `oxicrypt-aes`.",
            false,
            FFI,
        ),
        (
            "`oxicrypt-aes` sits outside the boundary's edge.",
            false,
            AES,
        ),
        // Window edges: `boundary` six words on fires, seven does not.
        (
            "`oxicrypt-aes` sits outside a b c d e boundary.",
            false,
            AES,
        ),
        (
            "`oxicrypt-aes` sits outside a b c d e f boundary.",
            false,
            &[],
        ),
        // A phrase before the names binds forward.
        (
            "The in-boundary crates are `oxicrypt-aes`, `oxicrypt-ffi`.",
            false,
            FFI,
        ),
        (
            "Out-of-boundary crates: `oxicrypt-maxwell`, `oxicrypt-aes`.",
            false,
            AES,
        ),
        ("| in-boundary | `oxicrypt-ffi` |", false, FFI),
        // The `docs/api.md` table shape: the side cell after the name.
        (
            "| `oxicrypt-zeroize` | Out-of-boundary tooling / internal |",
            false,
            &["oxicrypt-zeroize"],
        ),
        // Two wrong crates in one sentence are both reported.
        (
            "`oxicrypt-aes` and `oxicrypt-sha` sit outside the boundary.",
            false,
            &["oxicrypt-sha", "oxicrypt-aes"],
        ),
        (
            "`oxicrypt-aes`, `oxicrypt-ffi` and `oxicrypt-sha` sit outside the boundary.",
            false,
            &["oxicrypt-sha", "oxicrypt-aes"],
        ),
        // Spellings that name the crate.
        ("`crates/oxicrypt-ffi` is inside the boundary.", false, FFI),
        ("`oxicrypt_ffi` is inside the boundary.", false, FFI),
        (
            "[`oxicrypt-ffi`](crates/oxicrypt-ffi) is inside the boundary.",
            false,
            FFI,
        ),
        (
            "[the C library](crates/oxicrypt-ffi) is inside the boundary.",
            false,
            FFI,
        ),
        (
            "`oxicrypt-ffi::oxi_init` is inside the boundary.",
            false,
            FFI,
        ),
        // A list after the boundary, and the C ABI named as such.
        (
            "Everything inside the cryptographic module boundary — the algorithm\n\
                 implementations, the module state machine, the power-up and conditional\n\
                 self-tests, the integrity check, and the C ABI.",
            false,
            FFI,
        ),
        (
            "The boundary covers `oxicrypt-aes`, `oxicrypt-sha` and the C ABI.",
            false,
            FFI,
        ),
        ("The boundary contains `oxicrypt-ffi`.", false, FFI),
        (
            "Inside the boundary: `oxicrypt-aes` and `oxicrypt-ffi`.",
            false,
            FFI,
        ),
        ("The C ABI sits inside the boundary.", false, FFI),
        // `oxicrypt-*` names every crate.
        (
            "The cryptographic boundary encompasses the `oxicrypt-*` crates compiled into a\n\
             single module binary. The ACVP harness and tools are outside the boundary.",
            false,
            &["oxicrypt-ffi", "oxicrypt-maxwell"],
        ),
        // `or` joins a list like `and`.
        (
            "`oxicrypt-aes` or `oxicrypt-sha` sits outside the boundary.",
            false,
            &["oxicrypt-sha", "oxicrypt-aes"],
        ),
        // `in` with any determiner.
        ("`oxicrypt-ffi` is in its boundary.", false, FFI),
        ("`oxicrypt-ffi` is in this boundary.", false, FFI),
        ("`oxicrypt-ffi` is in that boundary.", false, FFI),
        // Every enumerating verb.
        ("The boundary includes the C ABI.", false, FFI),
        ("The boundary comprises the C ABI.", false, FFI),
        ("The boundary holds the C ABI.", false, FFI),
        // A negation two words back does not negate.
        (
            "`oxicrypt-ffi` is not just inside the boundary.",
            false,
            FFI,
        ),
        // An abbreviation does not end the sentence, in any case.
        (
            "`oxicrypt-ffi` (i.e. the C library) sits inside the boundary.",
            false,
            FFI,
        ),
        (
            "`oxicrypt-ffi`, its header etc. sit inside the boundary.",
            false,
            FFI,
        ),
        (
            "`oxicrypt-ffi` (cf. the header) sits inside the boundary.",
            false,
            FFI,
        ),
        (
            "`oxicrypt-ffi`, E.g. its header, sits inside the boundary.",
            false,
            FFI,
        ),
        (
            "`oxicrypt-ffi`, e.g. its header, sits inside the boundary.",
            false,
            FFI,
        ),
        (
            "`oxicrypt-ffi` (vs. the bindings) sits inside the boundary.",
            false,
            FFI,
        ),
    ];

    const FFI: &[&str] = &["oxicrypt-ffi"];
    const AES: &[&str] = &["oxicrypt-aes"];

    /// The side reader reports exactly the crates a wrong statement places on
    /// the wrong side.
    ///
    /// Without this the sweep is unfalsifiable: a reader that returned
    /// nothing would report every file clean. Each must-fire case states the
    /// full report, so a reader that blamed an extra crate fails too.
    #[test]
    fn the_boundary_side_reader_catches_what_it_must() {
        let sides = crate_sides();
        for &(text, toml, expected) in MUST_FIRE {
            assert_eq!(
                reported(text, toml, &sides),
                expected,
                "wrong report for {text:?}"
            );
        }
    }

    #[test]
    fn the_boundary_side_reader_stays_quiet_on_correct_prose() {
        let sides = crate_sides();

        let changelog = "# Changelog\n\n## [Unreleased]\n\n- `oxicrypt-aes` sits outside the boundary.\n\n\
                         ## [0.2.0] - 2026-02-01\n\n- `oxicrypt-sha` sits outside the boundary.\n\n\
                         ## [0.1.0] - 2026-01-01\n\n- `oxicrypt-hmac` sits outside the boundary.\n";
        let found = file_boundary_violations("CHANGELOG.md", changelog, &sides);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found.iter().any(|v| v.contains("`oxicrypt-aes`"))
                && found.iter().any(|v| v.contains("`oxicrypt-sha`"))
                && !found.iter().any(|v| v.contains("`oxicrypt-hmac`")),
            "the unreleased and newest released sections are current text, older ones are not: {found:?}"
        );
        let manifest = "[package]\nname = \"x\"\ndescription = \"Inside the boundary: the C ABI.\"\n\
                        # The C ABI sits inside the boundary.\n";
        assert_eq!(
            file_boundary_violations("crates/x/Cargo.toml", manifest, &sides).len(),
            1,
            "a manifest is read by its description alone"
        );
        // A Rust file is read by its `//!` lines: the crate doc fires, and a
        // code line between doc lines neither joins nor fires.
        let doc = "//! The C ABI shim resides inside the\n//! module boundary.\n\
                   //! `oxicrypt-aes` is a cipher\n\
                   let x = 1; // inside the boundary\n";
        assert_eq!(
            file_boundary_violations("crates/x/src/lib.rs", doc, &sides).len(),
            1,
            "crate doc misread"
        );

        // Must NOT fire — the mirror control. Without it the reader could be
        // widened until it fired on every sentence naming a crate and the
        // checks above would still pass.
        for text in [
            "The FFI crate sits outside the FIPS boundary and translates for the \
             in-boundary algorithm crates.",
            "`oxicrypt-ffi` sits **outside** the boundary to offer a C ABI.",
            "The C FFI shim resides *outside* the FIPS 140-3 module boundary. It is \
             thin glue calling the functions inside the boundary.",
            "`oxicrypt-entropy` is inside the CMVP module boundary.",
            "`oxicrypt-sha` and `oxicrypt-sha-accel` sit inside the boundary.",
            "| `oxicrypt-ffi` | out | — | C ABI |\n| `oxicrypt-aes` | in | inside the boundary |",
            "Unlike `oxicrypt-aes`, `oxicrypt-ffi` is outside the boundary.",
            "`oxicrypt-ffi` wraps the in-boundary crates.",
            "`oxicrypt-ffi` wraps `oxicrypt-aes`, which is inside the boundary.",
            "`oxicrypt-aes` talks to the outside world through the boundary.",
            "Everything inside the cryptographic module boundary: the algorithm\n\
             implementations, the module state machine, the power-up and conditional\n\
             self-tests, and the integrity check. The C ABI (`oxicrypt-ffi`) sits outside\n\
             the boundary and is in scope too.",
            "The module sits inside the boundary and calls `oxicrypt-ffi`.",
            "Everything inside the boundary — the algorithms and the self-tests — and the C ABI.",
            "The C ABI sits outside the boundary.",
            "`AGENTS.md` states which crates are inside the cryptographic boundary, and\n\
             `tools/doc-guard` checks that statement against the workspace: every crate\n\
             under `crates/` except `oxicrypt-ffi`, the C ABI, and `oxicrypt-maxwell`, the\n\
             entropy-assessment tool. The ACVP harness and tools are outside the boundary.",
            "Corrected the table, which listed `oxicrypt-zeroize` and `oxicrypt-aes` as outside \
             the cryptographic boundary.",
            "Corrected `SECURITY.md`, which listed the C ABI among the things inside the \
             cryptographic boundary.",
            "`oxicrypt-aes` is the cipher; the signer is a tool outside the boundary.",
            "Out-of-boundary crates: `oxicrypt-ffi`; `oxicrypt-aes` is the cipher.",
            // Negation states no side.
            "`oxicrypt-ffi` is not inside the boundary.",
            "`oxicrypt-aes` is never outside the boundary.",
            "`oxicrypt-ffi` is no longer inside the boundary.",
            // Prefix and exact: neither `in-boundary-x` nor `boundaryless`
            // is a boundary phrase.
            "`oxicrypt-ffi` is in-boundary-adjacent.",
            "`oxicrypt-ffi` sits inside the boundaryless region.",
            // Each sentence splitter: merged, the crate before it would bind
            // to the phrase after it.
            "`oxicrypt-ffi` is the C library\n\nThe module sits inside the boundary.",
            "`oxicrypt-ffi` is the C library\n# Inside the boundary",
            "`oxicrypt-ffi` is the C library\n> inside the boundary",
            "`oxicrypt-ffi` is the C library\n1. inside the boundary",
            "`oxicrypt-ffi` is the C library\n- inside the boundary",
            "`oxicrypt-ffi` is the C library\n| inside the boundary |",
            "`oxicrypt-ffi` is the C library. Inside the boundary are the rest.",
            "```\noxicrypt-ffi\n```\nThe rest sit inside the boundary.",
        ] {
            let found = boundary_side_violations(text, false, &sides);
            assert!(found.is_empty(), "reader fired on {text:?}: {found:?}");
        }
    }

    #[test]
    fn the_boundary_sweep_fires_on_a_wrong_real_document() {
        const WRONG_API_TABLE: &str = "\
### Out-of-boundary / tooling crates

These crates are not part of the module's public cryptographic
API. They are internal infrastructure or out-of-boundary tooling and are
documented here only for completeness:

| Crate | Purpose |
|-------|---------|
| `oxicrypt-zeroize` | Out-of-boundary tooling / internal — volatile memory zeroization primitive |
| `oxicrypt-sha-accel` | Out-of-boundary tooling / internal — SHA hardware-acceleration backend |
| `oxicrypt-aes-accel` | Out-of-boundary tooling / internal — AES hardware-acceleration backend |
| `oxicrypt-timer` | Out-of-boundary tooling / internal — jitter-source timing primitive |
| `oxicrypt-entropy` | Out-of-boundary tooling / internal — entropy-source assessment support |
| `oxicrypt-maxwell` | Out-of-boundary tooling / internal — SP 800-90B entropy-estimation tooling |
| `oxicrypt-ffi` | Out-of-boundary tooling / internal — C ABI foreign-function interface |
";
        let found = file_boundary_violations("docs/api.md", WRONG_API_TABLE, &crate_sides());
        for name in [
            "oxicrypt-zeroize",
            "oxicrypt-sha-accel",
            "oxicrypt-aes-accel",
            "oxicrypt-timer",
            "oxicrypt-entropy",
        ] {
            assert!(
                found
                    .iter()
                    .any(|l| l.starts_with(&format!("docs/api.md: `{name}` stated Outside"))),
                "the sweep missed `{name}`: {found:?}"
            );
        }
        assert_eq!(found.len(), 5, "the sweep blamed a correct row: {found:?}");
    }

    /// The files the boundary sweep reads: markdown, `cbindgen.toml` and
    /// every `Cargo.toml` anywhere in the tree, every `.rs` file under
    /// `crates/` and `tools/`, and the two binaries' roots.
    fn swept_files(root: &Path) -> Vec<PathBuf> {
        fn walk(dir: &Path, rs_too: bool, out: &mut Vec<PathBuf>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if is_outside_the_tree(&name) || name == "node_modules" {
                    continue;
                }
                let ext = path.extension().and_then(|e| e.to_str());
                if path.is_dir() {
                    walk(&path, rs_too, out);
                } else if (rs_too && ext == Some("rs"))
                    || (!rs_too
                        && (ext == Some("md") || name == "cbindgen.toml" || name == "Cargo.toml"))
                {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(root, false, &mut files);
        for dir in ["crates", "tools"] {
            walk(&root.join(dir), true, &mut files);
        }
        files.push(root.join("oxi/src/main.rs"));
        files.push(root.join("acvp-harness/src/main.rs"));
        files
    }

    /// The wrong boundary statements across `files`, each a
    /// (repository-relative name, contents) pair.
    fn sweep_boundary(files: &[(String, String)], sides: &BTreeMap<String, Side>) -> Vec<String> {
        files
            .iter()
            .flat_map(|(name, text)| file_boundary_violations(name, text, sides))
            .collect()
    }

    #[test]
    fn the_boundary_sweep_reports_every_wrong_file() {
        let files: Vec<(String, String)> = [
            ("docs/a.md", "`oxicrypt-ffi` sits inside the boundary."),
            ("docs/b.md", "`oxicrypt-ffi` sits outside the boundary."),
            (
                "crates/x/cbindgen.toml",
                "header = \"\"\"/*\n * The C ABI shim resides INSIDE the FIPS 140-3\n \
                 * module boundary.\n */\"\"\"",
            ),
            (
                "crates/x/src/lib.rs",
                "//! `oxicrypt-aes` sits outside the boundary.\n",
            ),
        ]
        .into_iter()
        .map(|(name, text)| (name.to_string(), text.to_string()))
        .collect();
        let found = sweep_boundary(&files, &crate_sides());
        assert_eq!(found.len(), 3, "the sweep misreported: {found:?}");
        for (line, file) in
            found
                .iter()
                .zip(["docs/a.md", "crates/x/cbindgen.toml", "crates/x/src/lib.rs"])
        {
            assert!(
                line.starts_with(&format!("{file}: ")),
                "{line:?} is not from {file}"
            );
        }
    }

    /// No current prose places a crate on the side of the boundary opposite
    /// to the one `OUT_OF_BOUNDARY` assigns it: markdown, the `## [Unreleased]`
    /// section of `CHANGELOG.md` and the newest released section below it,
    /// every `Cargo.toml` `description`, the `//!`
    /// documentation of every `.rs` file under `crates/` and `tools/` and of
    /// the two binaries' roots, and `cbindgen.toml`.
    ///
    /// `cbindgen.toml` is swept because its header preamble is copied into the
    /// generated C header, the copy a C API consumer reads; the header itself
    /// is not swept. Changelog sections older than the newest release are
    /// frozen history.
    #[test]
    fn prose_places_each_crate_on_its_side_of_the_boundary() {
        let root = repo_root();
        let paths = swept_files(&root);
        for reached in [
            "docs/c-api-design.md",
            "crates/oxicrypt-ffi/cbindgen.toml",
            "crates/oxicrypt-ffi/src/lib.rs",
            "crates/oxicrypt-ffi/Cargo.toml",
            "CHANGELOG.md",
            "oxi/src/main.rs",
            "acvp-harness/src/main.rs",
        ] {
            assert!(
                paths.iter().any(|f| f.ends_with(reached)),
                "the sweep does not reach `{reached}`"
            );
        }
        // The section is found even when empty, as it is right after a release.
        assert!(
            unreleased(&read_doc("CHANGELOG.md")).starts_with("Unreleased]"),
            "the CHANGELOG has no readable `## [Unreleased]` section"
        );

        let files: Vec<(String, String)> = paths
            .iter()
            .map(|file| {
                let text = fs::read_to_string(file)
                    .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
                let rel = file
                    .strip_prefix(&root)
                    .unwrap_or(file)
                    .display()
                    .to_string();
                (rel, text)
            })
            .collect();
        let wrong = sweep_boundary(&files, &crate_sides());
        assert!(
            wrong.is_empty(),
            "prose places a crate on the wrong side of the boundary (OUT_OF_BOUNDARY is the \
             reference):\n{}",
            wrong.join("\n")
        );
    }

    // ----- the round-trip test counts -----

    /// The names of the test functions in `src`: the function declared after
    /// each line whose trimmed start is `#[test]` (including `#[test] fn` on
    /// one line) or `#[tokio::test`, outside a `/* */` block comment.
    fn test_fn_names(src: &str) -> Vec<String> {
        let mut depth: usize = 0;
        let mut pending = false;
        let mut names = Vec::new();
        for line in src.lines() {
            let trimmed = line.trim_start();
            if depth == 0
                && (trimmed.starts_with("#[test]") || trimmed.starts_with("#[tokio::test"))
            {
                pending = true;
            }
            if pending
                && depth == 0
                && let Some((_, rest)) = line.split_once("fn ")
            {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                names.push(name);
                pending = false;
            }
            let code = line.split("//").next().unwrap_or(line);
            depth = depth.saturating_add(code.matches("/*").count());
            depth = depth.saturating_sub(code.matches("*/").count());
        }
        names
    }

    /// Whether `hay` contains `needle` at a word start: the character before
    /// the match, if any, is not alphanumeric.
    fn contains_at_word_start(hay: &str, needle: &str) -> bool {
        hay.match_indices(needle).any(|(at, _)| {
            !hay[..at]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
        })
    }

    #[test]
    fn the_round_trip_counters_count_what_they_must() {
        for (src, expected) in [
            ("#[test]\nfn a() {}", &["a"][..]),
            (
                "    #[test]\n    fn a_round_trip() {}",
                &["a_round_trip"][..],
            ),
            ("#[test] fn a() {}", &["a"][..]),
            ("#[tokio::test]\nasync fn a() {}", &["a"][..]),
            (
                "#[tokio::test(flavor = \"multi_thread\")]\nasync fn a() {}",
                &["a"][..],
            ),
            ("#[test]\n#[ignore]\nfn a() {}", &["a"][..]),
            ("/*\n#[test]\nfn a() {}\n*/\n#[test]\nfn b() {}", &["b"][..]),
            ("/* one */\n#[test]\nfn a() {}", &["a"][..]),
            ("// #[test]\nfn a() {}", &[][..]),
            ("#[testing]\nfn a() {}", &[][..]),
        ] {
            assert_eq!(test_fn_names(src), expected, "misread {src:?}");
        }
        assert!(contains_at_word_start("has 121 tests", "121 tests"));
        assert!(contains_at_word_start("121 tests", "121 tests"));
        assert!(!contains_at_word_start("has 121 tests", "21 tests"));
    }

    /// Every way the round-trip figures in `readme` and `building` disagree
    /// with the test sources: the `_round_trip` tests of `round_trip.rs` and
    /// `shs_round_trip.rs`, and the further tests of `round_trip.rs`.
    fn round_trip_claim_errors(
        acvp_src: &str,
        shs_src: &str,
        readme: &str,
        building: &str,
    ) -> Vec<String> {
        let split = |src: &str| {
            let names = test_fn_names(src);
            let round_trips = names.iter().filter(|n| n.ends_with("_round_trip")).count();
            (round_trips, names.len().saturating_sub(round_trips))
        };
        let (acvp, further) = split(acvp_src);
        let (shs, shs_other) = split(shs_src);
        let mut errors = Vec::new();
        if acvp == 0 || shs == 0 {
            errors.push(format!("no round trips counted: {acvp} and {shs}"));
        }
        if shs_other != 0 {
            errors.push(format!(
                "shs_round_trip.rs holds {shs_other} test(s) that are not round trips; state them \
                 in the docs"
            ));
        }
        if further != 1 {
            errors.push(format!(
                "docs/building.md names one ACVP envelope test; restate it for {further}"
            ));
        }

        let readme = normalized(readme);
        for claim in [
            format!("{acvp} ACVP round-trip tests plus {shs} CAVP SHS round-trip tests"),
            format!("{further} further test in `acvp-harness/tests/round_trip.rs`"),
        ] {
            if !contains_at_word_start(&readme, &claim) {
                errors.push(format!("README: {claim:?} missing"));
            }
        }
        let total = format!("{} ACVP/CAVP round-trip tests", acvp.saturating_add(shs));
        let stated: Vec<&str> = readme
            .match_indices(" ACVP/CAVP round-trip tests")
            .map(|(at, _)| readme[..at].rsplit(' ').next().unwrap_or(""))
            .collect();
        if stated.is_empty() {
            errors.push(format!("README: {total:?} missing"));
        }
        for n in stated {
            if format!("{n} ACVP/CAVP round-trip tests") != total {
                errors.push(format!("README states {n} where the sum is {total:?}"));
            }
        }

        let building = normalized(building);
        let listed = format!("{acvp} ACVP round-trip tests, {shs} CAVP SHS round-trip tests");
        if !contains_at_word_start(&building, &listed) {
            errors.push(format!("docs/building.md: {listed:?} missing"));
        }
        errors
    }

    #[test]
    fn the_round_trip_claims_fail_when_wrong() {
        let acvp = "#[test]\nfn a_round_trip() {}\n#[test]\nfn b_round_trip() {}\n\
                    #[test]\nfn envelope() {}\n";
        let shs = "#[test]\nfn s_round_trip() {}\n";
        let readme = "2 ACVP round-trip tests plus 1 CAVP SHS round-trip tests check the \
                      handlers, and 1 further test in `acvp-harness/tests/round_trip.rs` \
                      checks fields. Phase 2: 3 ACVP/CAVP round-trip tests, all green.";
        let building = "The suite includes 2 ACVP round-trip tests, 1 CAVP SHS round-trip \
                        tests, an ACVP envelope test, and unit tests.";
        assert_eq!(
            round_trip_claim_errors(acvp, shs, readme, building),
            Vec::<String>::new(),
            "the correct fixture must pass"
        );

        let two_further = "#[test]\nfn a_round_trip() {}\n#[test]\nfn b_round_trip() {}\n\
                           #[test]\nfn e() {}\n#[test]\nfn f() {}\n";
        for (case, acvp_src, shs_src, readme_text, building_text, expected) in [
            (
                "README split prefixed",
                acvp,
                shs,
                readme.replacen("2 ACVP", "12 ACVP", 1),
                building.to_string(),
                "README: \"2 ACVP",
            ),
            (
                "README further figure",
                acvp,
                shs,
                readme.replace("1 further", "3 further"),
                building.to_string(),
                "README: \"1 further",
            ),
            (
                "README total",
                acvp,
                shs,
                readme.replace("3 ACVP/CAVP", "4 ACVP/CAVP"),
                building.to_string(),
                "README states 4",
            ),
            (
                "building.md figure",
                acvp,
                shs,
                readme.to_string(),
                building.replace("2 ACVP", "3 ACVP"),
                "docs/building.md",
            ),
            (
                "building.md prefixed",
                acvp,
                shs,
                readme.to_string(),
                building.replace("2 ACVP", "12 ACVP"),
                "docs/building.md",
            ),
            (
                "SHS file holds another test",
                acvp,
                "#[test]\nfn s_round_trip() {}\n#[test]\nfn other() {}\n",
                readme.to_string(),
                building.to_string(),
                "shs_round_trip.rs holds 1",
            ),
            (
                "two further tests",
                two_further,
                shs,
                readme.replace("1 further", "2 further"),
                building.to_string(),
                "restate it for 2",
            ),
        ] {
            let errors = round_trip_claim_errors(acvp_src, shs_src, &readme_text, &building_text);
            assert!(
                errors.iter().any(|e| e.contains(expected)),
                "{case}: expected an error containing {expected:?}, got {errors:?}"
            );
        }
    }

    #[test]
    fn docs_state_the_round_trip_test_counts() {
        let errors = round_trip_claim_errors(
            &read_doc("acvp-harness/tests/round_trip.rs"),
            &read_doc("acvp-harness/tests/shs_round_trip.rs"),
            &read_doc("README.md"),
            &read_doc("docs/building.md"),
        );
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    /// The rows of the `ISA.md` Features table that are missing or state the
    /// wrong boundary side.
    fn isa_features_errors(isa: &str, sides: &BTreeMap<String, Side>) -> Vec<String> {
        sides
            .iter()
            .filter_map(|(name, side)| {
                let expected = if *side == Side::Inside { "in" } else { "out" };
                let row = format!("| `{name}` | {expected} |");
                (!isa.lines().any(|l| l.starts_with(&row))).then_some(row)
            })
            .collect()
    }

    #[test]
    fn isa_features_table_lists_every_crate_on_its_side() {
        let sides: BTreeMap<String, Side> = [
            ("oxicrypt-aes".to_string(), Side::Inside),
            ("oxicrypt-ffi".to_string(), Side::Outside),
        ]
        .into_iter()
        .collect();
        let good = "| `oxicrypt-aes` | in | — | x |\n| `oxicrypt-ffi` | out | — | x |\n";
        assert!(isa_features_errors(good, &sides).is_empty());
        let wrong_side = "| `oxicrypt-aes` | out | — | x |\n| `oxicrypt-ffi` | out | — | x |\n";
        assert_eq!(
            isa_features_errors(wrong_side, &sides),
            ["| `oxicrypt-aes` | in |"]
        );
        let missing = "| `oxicrypt-aes` | in | — | x |\nSee `oxicrypt-ffi` | out |.\n";
        assert_eq!(
            isa_features_errors(missing, &sides),
            ["| `oxicrypt-ffi` | out |"]
        );

        let errors = isa_features_errors(&read_doc("ISA.md"), &crate_sides());
        assert!(
            errors.is_empty(),
            "ISA.md Features table lacks these rows: {errors:?}"
        );
    }

    /// The crates of `crates` with no `| `name` |` row in `api`.
    fn api_md_missing_rows(api: &str, crates: &BTreeSet<String>) -> Vec<String> {
        crates
            .iter()
            .filter(|name| !api.lines().any(|l| l.starts_with(&format!("| `{name}` |"))))
            .cloned()
            .collect()
    }

    #[test]
    fn api_md_lists_every_crate() {
        let crates: BTreeSet<String> = ["oxicrypt-aes", "oxicrypt-sha"]
            .into_iter()
            .map(ToString::to_string)
            .collect();
        let api = "| `oxicrypt-aes` | AES |\nSee `oxicrypt-sha` for hashing.\n\
                   | `oxicrypt-sha-accel` | SHA-NI |\n";
        assert_eq!(api_md_missing_rows(api, &crates), ["oxicrypt-sha"]);

        let missing = api_md_missing_rows(&read_doc("docs/api.md"), &workspace_crates());
        assert!(missing.is_empty(), "docs/api.md has no row for {missing:?}");
    }

    /// Every `ISC-N` cited in the tree outside `vendor` and the `ISA.md` files
    /// resolves to a criterion defined in the root `ISA.md`.
    ///
    /// A citation that resolves against the wrong file reaches an unrelated
    /// criterion with nothing to signal the mismatch, so resolution is pinned
    /// to `ISA.md` alone.
    ///
    /// Files are read as bytes and scanned lossily rather than as UTF-8 text:
    /// binary content can carry citations, and a scan that skips it reports
    /// clean.
    #[test]
    fn every_cited_isc_resolves_in_the_isa() {
        fn collect(dir: &Path, out: &mut Vec<(String, u32)>) {
            for entry in fs::read_dir(dir)
                .expect("readable dir")
                .filter_map(Result::ok)
            {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if is_outside_the_tree(&name) || name == "vendor" {
                    continue;
                }
                if path.is_dir() {
                    collect(&path, out);
                } else if name != "ISA.md" {
                    let bytes = fs::read(&path).unwrap_or_default();
                    let text = String::from_utf8_lossy(&bytes);
                    let mut rest: &str = &text;
                    while let Some(i) = rest.find("ISC-") {
                        rest = &rest[i + 4..];
                        let digits: String =
                            rest.chars().take_while(char::is_ascii_digit).collect();
                        if let Ok(n) = digits.parse::<u32>() {
                            out.push((path.display().to_string(), n));
                        }
                    }
                }
            }
        }

        let isa = read_doc("ISA.md");
        let defined: BTreeSet<u32> = isa
            .lines()
            .filter_map(|l| {
                l.strip_prefix("- [x] ISC-")
                    .or_else(|| l.strip_prefix("- [ ] ISC-"))
            })
            .filter_map(|r| {
                let d: String = r.chars().take_while(char::is_ascii_digit).collect();
                d.parse().ok()
            })
            .collect();

        let mut cited = Vec::new();
        collect(&repo_root(), &mut cited);

        // Criterion IDs must be bare `- [ ] ISC-N:`; a bolded ID makes
        // downstream criterion parsers return nothing for the whole file,
        // silently. A count threshold does not catch a single bolded line,
        // so assert the shape directly.
        let bolded: Vec<&str> = isa
            .lines()
            .filter(|l| l.starts_with("- [") && l.contains("] **ISC-"))
            .collect();
        assert!(
            bolded.is_empty(),
            "criterion IDs must be bare `- [ ] ISC-N:` — a bolded ID parses to \
             zero criteria for the whole file:\n  {}",
            bolded.join("\n  ")
        );

        // Anti-vacuity: a walk that found nothing would make the assertion below
        // trivially true. These bounds are deliberately loose — they exist to
        // catch a broken walk, not to pin a count that legitimately moves.
        assert!(
            defined.len() > 100,
            "ISA.md defines only {} criteria — the parser found almost nothing, \
             which usually means an ID was bolded",
            defined.len()
        );
        assert!(
            cited.len() > 50,
            "found only {} ISC citations in the tree — the walk is broken, so \
             `all cited resolve` would pass having checked nothing",
            cited.len()
        );

        let mut unresolved: Vec<String> = cited
            .iter()
            .filter(|(_, n)| !defined.contains(n))
            .map(|(f, n)| format!("ISC-{n} cited in {f}"))
            .collect();
        unresolved.sort();
        unresolved.dedup();
        assert!(
            unresolved.is_empty(),
            "these citations resolve to no criterion in ISA.md — add the criterion \
             or correct the citation:\n  {}",
            unresolved.join("\n  ")
        );
    }

    // ----- packaging: embedded files must live inside the package -----

    /// The crates that embed the LAMA manifest, each through a symlink in its
    /// own package root. Every one hands out the manifest at run time, the
    /// three binaries through `--lama` and the C library through
    /// `lama_manifest`, so it needs the bytes embedded as well as the `[package.metadata.lama]`
    /// registry-discovery URL every crate carries.
    const LAMA_EMBEDDERS: [&str; 4] = ["crates/oxicrypt-ffi", "oxi", "acvp-harness", "esv-harness"];

    /// Every `.rs` file in the workspace, excluding build artefacts.
    fn workspace_rs_files() -> Vec<PathBuf> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if path.is_dir() {
                    if !is_outside_the_tree(&name) {
                        walk(&path, out);
                    }
                } else if name.ends_with(".rs") {
                    out.push(path);
                }
            }
        }
        let mut out = Vec::new();
        walk(&repo_root(), &mut out);
        out.sort();
        out
    }

    /// The package root owning `file` — the nearest ancestor with a Cargo.toml.
    fn owning_package_root(file: &Path) -> Option<PathBuf> {
        let mut dir = file.parent()?;
        let root = repo_root();
        loop {
            if dir.join("Cargo.toml").is_file() {
                return Some(dir.to_path_buf());
            }
            if dir == root {
                return None;
            }
            dir = dir.parent()?;
        }
    }

    /// `include_str!` and `include_bytes!` embed a file at compile time, and
    /// `cargo package` only ships what lies inside the package root. A path
    /// reaching outside it compiles here and fails for every consumer of the
    /// published crate — and because a published version is immutable, that
    /// failure cannot be corrected in place.
    ///
    /// The rule is deliberately unconditional rather than scoped to the crates
    /// currently destined for crates.io. A roster-conditional rule changes
    /// meaning when a `publish` flag moves.
    #[test]
    fn embedded_files_live_inside_their_package_root() {
        let files = workspace_rs_files();
        assert!(
            files.len() > 100,
            "walked only {} .rs files — the walk is broken and a clean result would mean nothing",
            files.len()
        );

        let mut escapes = Vec::new();
        let mut embeds = 0usize;
        for file in &files {
            let src = fs::read_to_string(file).unwrap_or_default();
            for (macro_name, rest) in src
                .match_indices("include_str!")
                .map(|(i, _)| ("include_str!", &src[i..]))
                .chain(
                    src.match_indices("include_bytes!")
                        .map(|(i, _)| ("include_bytes!", &src[i..])),
                )
            {
                let Some(open) = rest.find('"') else { continue };
                let Some(close) = rest[open + 1..].find('"') else {
                    continue;
                };
                let rel = &rest[open + 1..open + 1 + close];
                embeds += 1;
                let Some(pkg_root) = owning_package_root(file) else {
                    continue;
                };
                // Resolve textually: the target may not exist on a checkout
                // without symlink support, and that case belongs to the other
                // test rather than being silently skipped here.
                let mut resolved = file.parent().unwrap().to_path_buf();
                for part in Path::new(rel).components() {
                    match part {
                        std::path::Component::ParentDir => {
                            resolved.pop();
                        }
                        std::path::Component::Normal(p) => resolved.push(p),
                        _ => {}
                    }
                }
                if !resolved.starts_with(&pkg_root) {
                    escapes.push(format!(
                        "{}: {macro_name}(\"{rel}\") escapes {}",
                        file.strip_prefix(repo_root()).unwrap().display(),
                        pkg_root.strip_prefix(repo_root()).unwrap().display()
                    ));
                }
            }
        }
        assert!(
            embeds > 0,
            "found no include_str!/include_bytes! calls at all — the scan is broken"
        );
        assert!(
            escapes.is_empty(),
            "these embeds reach outside their package root, so `cargo package` ships a crate that \
             cannot build. Put a symlink in the package root and embed through it:\n  {}",
            escapes.join("\n  ")
        );
    }

    /// The embedded manifests must be the manifest.
    ///
    /// Each embedder reaches the canonical `docs/llm-api-manifest/llm-api.yaml`
    /// through a symlink in its own package root. Git on Windows checks a
    /// symlink out as a plain text file containing the target path unless
    /// `core.symlinks` is enabled — so `include_str!` would embed the string
    /// `../docs/llm-api-manifest/llm-api.yaml` as the manifest, and
    /// `cargo package` would publish that, immutably, with no error anywhere.
    /// Comparing bytes against the canonical file is what makes that loud.
    #[test]
    fn embedded_lama_manifests_are_the_manifest() {
        let canonical = read_doc("docs/llm-api-manifest/llm-api.yaml");
        assert!(
            canonical.starts_with("lama:"),
            "the canonical manifest does not start with `lama:` — this test's own reference is \
             wrong, so every comparison below is meaningless"
        );

        for crate_dir in LAMA_EMBEDDERS {
            let path = repo_root().join(crate_dir).join("llm-api.yaml");
            let embedded = fs::read_to_string(&path).unwrap_or_else(|e| {
                panic!(
                    "{crate_dir}/llm-api.yaml is unreadable ({e}). It should be a symlink to \
                     docs/llm-api-manifest/llm-api.yaml."
                )
            });
            assert!(
                embedded == canonical,
                "{crate_dir}/llm-api.yaml differs from the canonical manifest ({} bytes vs {}). \
                 On a checkout without symlink support this file holds the target path instead of \
                 the manifest, and publishing it would embed that string.",
                embedded.len(),
                canonical.len()
            );
        }
    }

    /// Crates whose keygen primitives hold temporary SSP material on the
    /// stack, and must clear it through the volatile path.
    const VOLATILE_SCRATCH_CRATES: [&str; 2] = ["crates/oxicrypt-dh", "crates/oxicrypt-ecdsa"];

    /// ISO/IEC 19790:2012 §7.9.7 [09.32] requires temporary SSPs to be
    /// zeroized when they are no longer needed, at security levels 2 to 4
    /// (FIPS 140-3 IG 9.7.B). Keygen scratch — rejection-sampler
    /// buffers, pairwise-consistency-test shared secrets — is temporary SSP
    /// material, and `fill(0)` on a local that is dead afterwards is an
    /// ordinary store the compiler is free to eliminate. The clear has to go
    /// through `oxicrypt-zeroize`'s `write_volatile` path.
    ///
    /// This is deliberately a source check rather than a behavioural one.
    /// Non-elision is a guarantee of `write_volatile`, not something a test
    /// can observe: reading the stack back would run under `opt-level=0`,
    /// where no dead-store elimination happens at all, so it would pass just
    /// as happily against the elidable version. A probe that cannot fail on
    /// the broken input is not a probe.
    ///
    /// Both halves matter. Banning `fill(0)` alone would be satisfied by
    /// deleting the clears outright, so each crate must also still call the
    /// volatile helper.
    #[test]
    fn keygen_scratch_is_cleared_through_the_volatile_path() {
        let root = repo_root();
        let mut elidable = Vec::new();
        for file in workspace_rs_files() {
            let Some(pkg) = owning_package_root(&file) else {
                continue;
            };
            if !pkg.starts_with(root.join("crates")) {
                continue;
            }
            let Ok(src) = fs::read_to_string(&file) else {
                continue;
            };
            for (i, line) in src.lines().enumerate() {
                if line.contains(".fill(0)") {
                    elidable.push(format!("{}:{}", file.display(), i + 1));
                }
            }
        }
        assert!(
            elidable.is_empty(),
            "in-boundary crates clear scratch with an elidable `fill(0)`; \
             use `oxicrypt_zeroize::zeroize` instead: {elidable:?}"
        );

        for crate_dir in VOLATILE_SCRATCH_CRATES {
            let dir = root.join(crate_dir).join("src");
            let calls: usize = workspace_rs_files()
                .iter()
                .filter(|f| f.starts_with(&dir))
                .filter_map(|f| fs::read_to_string(f).ok())
                .map(|s| s.matches("oxicrypt_zeroize::zeroize(").count())
                .sum();
            assert!(
                calls > 0,
                "{crate_dir} no longer clears its keygen scratch through the \
                 volatile path (AS09.32)"
            );
        }
    }
    // ----- reading the source without reading its commentary -----

    /// `src` with every `//` line comment removed.
    ///
    /// Every assertion below that pins a line of code must run against code. A
    /// bare `contains` over a source file is satisfied by a comment quoting the
    /// text it looks for, so `// was: <the arm this check pins>` left behind by
    /// the very edit the check exists to catch would keep it green. Stripping
    /// to end-of-line also cuts a string literal at a `//` inside it, so this
    /// is not a general comment stripper.
    fn code_only(src: &str) -> String {
        src.lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The text of the item of `oxicrypt-module`'s `lib.rs` that opens with
    /// `signature`, up to the first column-zero `}`. `name` is for the panic
    /// message.
    fn fn_body(name: &str, signature: &str) -> String {
        let src = read_doc("crates/oxicrypt-module/src/lib.rs");
        let start = src
            .find(signature)
            .unwrap_or_else(|| panic!("{name} is no longer declared as `{signature}`"));
        let rest = &src[start..];
        let end = rest
            .find("\n}\n")
            .unwrap_or_else(|| panic!("{name}'s body is unterminated"));
        rest[..end].to_string()
    }

    // ----- the toolchain versions: two authoritative files, several restatements -----

    /// Files whose Rust-version statements are frozen history rather than
    /// current-state claims, each with the reason it is exempt.
    ///
    /// `CHANGELOG.md` holds dated entries. The benchmark page records the
    /// compiler a published measurement was taken under, which does not move
    /// when the MSRV moves; rewriting it to track the MSRV would falsify the
    /// measurement.
    const FROZEN_RUST_VERSION_FILES: [(&str, &str); 2] = [
        (
            "CHANGELOG.md",
            "dated release entries record the MSRV of their release",
        ),
        (
            "docs/entropy-performance.md",
            "records the toolchain a published benchmark was measured under",
        ),
    ];

    /// Files that must contribute at least one Rust-version claim.
    ///
    /// The floor on the number of claims fails without saying which file
    /// stopped contributing. These are the files whose claims must be read.
    const RUST_VERSION_WITNESSES: [&str; 3] = ["README.md", "docs/building.md", "lama.yaml"];

    /// The markers that introduce a statement about the Rust version. Keying on
    /// these rather than on bare version-shaped numbers is deliberate: the tree
    /// is full of `1.NN` literals that are not toolchain versions at all — the
    /// entropy page's per-bit estimates among them — and a numeric sweep would
    /// need an allowlist long enough to hide a real defect inside it.
    const RUST_VERSION_MARKERS: [&str; 8] = [
        "minimum_toolchain",
        "toolchain",
        "rust-version",
        "Rust ",
        "rust ",
        "rustc ",
        "stable ",
        "MSRV",
    ];

    /// `.rs` files are not swept, so a crate doc-comment saying "requires Rust
    /// 1.94" is invisible here. Sweeping them would read this file's own must-match fixtures —
    /// which contain a deliberately stale `1.94` — as claims about the tree, so
    /// the check would fail on its own test data.
    const SWEPT_EXTENSIONS: [&str; 4] = ["md", "yaml", "yml", "toml"];

    /// The unquoted value assigned to `key`, which must be assigned exactly once.
    ///
    /// Not a TOML parser, and it does not need to be: it is pointed at one key in
    /// one file whose shape is fixed. Requiring a single assignment is what makes
    /// that safe — a second `[package]` section gaining its own `rust-version`
    /// fails here rather than silently returning whichever came first. The
    /// value is the text between the first two quotes, so a trailing `#`
    /// comment is not read.
    fn toml_value(src: &str, key: &str) -> String {
        let mut hits: Vec<String> = Vec::new();
        for line in src.lines() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix(key) else {
                continue;
            };
            let Some(rest) = rest.trim_start().strip_prefix('=') else {
                continue;
            };
            let rest = rest.trim();
            let Some(open) = rest.strip_prefix('"') else {
                continue;
            };
            let Some(value) = open.split('"').next() else {
                continue;
            };
            hits.push(value.to_string());
        }
        assert_eq!(
            hits.len(),
            1,
            "expected exactly one quoted `{key}` assignment, found {}: {hits:?}",
            hits.len()
        );
        let value = hits.remove(0);
        assert!(
            !value.is_empty() && value.chars().all(|c| c.is_ascii_digit() || c == '.'),
            "`{key}` parsed as {value:?}, which is not a version"
        );
        value
    }

    /// A version split into its numeric components.
    ///
    /// String ordering is not version ordering: `"1.100.0" < "1.95"`
    /// lexicographically.
    fn version_components(version: &str) -> Vec<u32> {
        version
            .split('.')
            .map(|p| p.parse::<u32>().unwrap_or(u32::MAX))
            .collect()
    }

    /// Whether `claim` states `target` — equal, or a less precise prefix of it.
    ///
    /// A document writing `1.97` for a pin of `1.97.1` is substantively right and
    /// must not be reported stale; `1.94` against `1.95` is neither equal nor a
    /// prefix and is.
    fn version_states(claim: &str, target: &str) -> bool {
        let (c, t) = (version_components(claim), version_components(target));
        !c.is_empty() && c.len() <= t.len() && t.starts_with(&c)
    }

    /// The version token stated shortly after `marker`, if any.
    ///
    /// The token must be *near* the marker. `Rust 1.95`, `minimum_toolchain:
    /// "rust 1.95"`, `rust-version = "1.95"` and `Rust toolchain 1.95` all put
    /// it within twenty characters; widening further would start matching the
    /// next sentence, and a version pulled out of an unrelated clause is worse
    /// than no reading at all because it fails against a value nobody wrote.
    fn version_token_after(hay: &str, marker: &str) -> Option<String> {
        let idx = hay.find(marker)?;
        let rest: Vec<char> = hay[idx.saturating_add(marker.len())..].chars().collect();
        let start = rest.iter().take(20).position(char::is_ascii_digit)?;
        let mut end = start;
        while end < rest.len() && (rest[end].is_ascii_digit() || rest[end] == '.') {
            end = end.saturating_add(1);
        }
        while end > start && rest[end.saturating_sub(1)] == '.' {
            end = end.saturating_sub(1);
        }
        let token: String = rest[start..end].iter().collect();
        // A bare integer is a count, not a version.
        token.contains('.').then_some(token)
    }

    /// Every Rust-version claim made on `line`.
    fn rust_version_claims(line: &str) -> Vec<String> {
        let mut claims = Vec::new();
        for marker in RUST_VERSION_MARKERS {
            let mut cursor = line;
            while let Some(idx) = cursor.find(marker) {
                if let Some(token) = version_token_after(cursor, marker)
                    && !claims.contains(&token)
                {
                    claims.push(token);
                }
                cursor = &cursor[idx.saturating_add(marker.len())..];
            }
        }
        claims
    }

    /// Every documentation and manifest file that could carry a version claim.
    ///
    /// Only the directories `is_outside_the_tree` names are skipped. Skipping
    /// dot-directories wholesale would exclude `.github/workflows`, where a
    /// pinned toolchain literal is exactly the drift this exists to find.
    fn docs_and_manifests() -> Vec<PathBuf> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if is_outside_the_tree(&name) {
                    continue;
                }
                if path.is_dir() {
                    walk(&path, out);
                } else if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| SWEPT_EXTENSIONS.contains(&e))
                {
                    out.push(path);
                }
            }
        }
        let mut out = Vec::new();
        walk(&repo_root(), &mut out);
        out.sort();
        out
    }

    /// The claim extractor catches the shapes the tree actually uses, and
    /// refuses the ones that would make it fire on prose.
    ///
    /// Without this the sweep below is unfalsifiable: an extractor that returned
    /// nothing would report every file clean, which reads exactly like a tree
    /// with no drift in it.
    #[test]
    fn the_rust_version_extractor_catches_what_it_must() {
        for (line, expected) in [
            ("- **Rust 1.95+** (MSRV enforced in `Cargo.toml`)", "1.95"),
            ("  minimum_toolchain: \"rust 1.95\"", "1.95"),
            ("  minimum_toolchain: rust 1.95", "1.95"),
            ("rust-version = \"1.95\"", "1.95"),
            ("oxicrypt requires **Rust 1.94 or later**.", "1.94"),
            (
                "| Ubuntu 22.04 | x86_64 | stable 1.94+ | Primary CI |",
                "1.94",
            ),
            (
                "| Toolchain | rustc 1.95.0 (2026-04-14), criterion |",
                "1.95.0",
            ),
            ("built with the Rust toolchain 1.95 or newer", "1.95"),
            ("this crate requires rust 1.95", "1.95"),
            ("the MSRV is 1.95 and moves deliberately", "1.95"),
            ("  toolchain: \"1.97.1\"", "1.97.1"),
        ] {
            let claims = rust_version_claims(line);
            assert!(
                claims.contains(&expected.to_string()),
                "extractor missed {expected} in {line:?}; it read {claims:?}"
            );
        }

        // Must NOT be read — the mirror control. Without it the extractor could
        // be widened until it fired on every number in the tree and this test
        // would still pass.
        for line in [
            "the shift is 1.5578 bits per sample",
            "CNSA 1.0 and CNSA 2.0 are both named",
            "TLS 1.2 KDF and TLS 1.3 KDF remain available",
            // A synthetic version, deliberately. A negative fixture carrying the
            // workspace's REAL current version collides with
            // `bump-version.sh`'s surviving-literal guard at every release —
            // the guard greps for the outgoing version across the tree, and a
            // fixture holding it reads as an incomplete bump. The control works
            // identically with a version that can never be ours.
            "version = \"1.2.3\"",
            "inherited via `rust-version.workspace = true`",
            "SP 800-56Cr2 and RFC 8446 §7.1 apply",
        ] {
            assert!(
                rust_version_claims(line).is_empty(),
                "extractor fired on {line:?}: {:?}",
                rust_version_claims(line)
            );
        }

        assert!(
            version_states("1.97", "1.97.1"),
            "a less precise claim states its target"
        );
        assert!(!version_states("1.94", "1.95"));
        assert!(
            !version_states("1.9", "1.95"),
            "1.9 is not a prefix of 1.95"
        );
        assert!(
            version_components("1.100.0") > version_components("1.95"),
            "component ordering must survive a three-digit minor"
        );
    }

    /// Every current-state Rust-version statement in the tree names one of the
    /// two values the authoritative files own.
    ///
    /// A stale restatement sends a reader to a toolchain that cannot build the
    /// workspace.
    #[test]
    fn rust_version_statements_match_the_authoritative_files() {
        let msrv = workspace_msrv();
        let channel = toolchain_channel();
        let root = repo_root();

        assert!(
            version_components(&channel) >= version_components(&msrv),
            "the pinned build toolchain {channel} is below the workspace MSRV {msrv}"
        );

        let mut stale: Vec<String> = Vec::new();
        let mut read = 0usize;
        let mut witnessed: BTreeSet<&str> = BTreeSet::new();
        for path in docs_and_manifests() {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if FROZEN_RUST_VERSION_FILES
                .iter()
                .any(|(frozen, _)| rel == *frozen)
            {
                continue;
            }
            let Ok(src) = fs::read_to_string(&path) else {
                continue;
            };
            for (i, line) in src.lines().enumerate() {
                for claim in rust_version_claims(line) {
                    read = read.saturating_add(1);
                    if let Some(w) = RUST_VERSION_WITNESSES.iter().find(|w| **w == rel) {
                        witnessed.insert(w);
                    }
                    if !version_states(&claim, &msrv) && !version_states(&claim, &channel) {
                        stale.push(format!("{rel}:{} states Rust {claim}", i.saturating_add(1)));
                    }
                }
            }
        }

        // A sweep that read nothing would report a clean tree, and one that read
        // only the manifests would report a clean tree while the prose it exists
        // to check went unread. The floor counts distinct claims, after
        // de-duplicating the several markers that match the same statement, and
        // the witnesses name files that must contribute.
        assert!(
            read >= 14,
            "the sweep read only {read} distinct Rust-version statements against a measured \
             15 — it is broken, not the tree"
        );
        for witness in RUST_VERSION_WITNESSES {
            assert!(
                witnessed.contains(witness),
                "{witness} contributed no Rust-version statement; the sweep is no longer \
                 reaching it"
            );
        }

        assert!(
            stale.is_empty(),
            "documents state a Rust version that is neither the workspace MSRV \
             ({msrv}) nor the pinned toolchain ({channel}): {stale:?}"
        );
    }

    /// The workspace MSRV — `[workspace.package] rust-version` in the root
    /// `Cargo.toml`. Authoritative; every current-state restatement in the tree
    /// is checked against it.
    fn workspace_msrv() -> String {
        toml_value(&read_doc("Cargo.toml"), "rust-version")
    }

    /// The pinned build toolchain — `channel` in `rust-toolchain.toml`.
    fn toolchain_channel() -> String {
        toml_value(&read_doc("rust-toolchain.toml"), "channel")
    }

    /// The Security Policy defers both toolchain values to the tree instead of
    /// restating them.
    ///
    /// §1.4 says in terms that version literals are deliberately absent from it
    /// so the paragraph cannot drift. A sentence that describes its own
    /// discipline is not evidence that the discipline holds.
    ///
    /// The detector reads any dotted literal, so these two paragraphs may not
    /// cite `CNSA 2.0` or `TLS 1.3` either: teaching it which dotted numbers
    /// are innocent would be an allowlist that could hide a real one.
    #[test]
    fn policy_defers_the_toolchain_versions_to_the_tree() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_defers_the_toolchain_versions_to_the_tree");
            return;
        };

        let deferral = paragraph_containing(&policy, "rust-toolchain.toml");
        assert!(
            deferral.contains("rust-toolchain.toml") && deferral.contains("rust-version"),
            "the toolchain paragraph no longer names both authoritative files"
        );
        assert!(
            deferral.contains("Cargo.toml"),
            "the toolchain paragraph no longer says which file owns the MSRV"
        );

        let claim = paragraph_containing(&policy, "Version literals are deliberately absent");
        for para in [deferral, claim] {
            let literals = version_literals(para);
            assert!(
                literals.is_empty(),
                "the toolchain paragraphs claim to carry no version literal and carry \
                 {literals:?}; the two authoritative files are the only place either \
                 value belongs"
            );
            for restatement in ["edition = \"", "rust-version = \""] {
                assert!(
                    !para.contains(restatement),
                    "the toolchain paragraphs restate `{restatement}...`, which is the \
                     drift this paragraph exists to avoid"
                );
            }
        }
    }

    /// Section references are not version literals, and a detector that could not
    /// tell them apart would fire on every cross-reference in the document.
    #[test]
    fn the_version_literal_detector_catches_what_it_must() {
        for text in [
            "the pin is 1.97.1 today",
            "declares `rust-version = \"1.95\"` in `[workspace.package]`",
            "tested against 1.94 and later",
            // Stated as a must-match rather than a must-miss: see the guard's
            // own docs for why these paragraphs may not cite a suite version.
            "CNSA 2.0 is named in Annex B",
        ] {
            assert!(
                !version_literals(text).is_empty(),
                "detector missed a literal in {text:?}"
            );
        }
        for text in [
            "see §1.4 and §9.2 for detail",
            "stated in §1.4. The pin is the floor",
            "inherited via `edition.workspace = true` / `rust-version.workspace = true`",
            "pinned by `rust-toolchain.toml` at the workspace root",
            "SP 800-38F and RFC 5869 are cited",
        ] {
            assert!(
                version_literals(text).is_empty(),
                "detector fired on {text:?}: {:?}",
                version_literals(text)
            );
        }
    }

    /// Version-shaped literals in `text`, section references removed first.
    ///
    /// A section reference is written `§1.4` and is not a version; a dot only
    /// continues the reference when a digit follows it, so a sentence-ending
    /// period survives. The detector reads dotted runs only: `edition = "2024"`
    /// is undotted and is left to the separate restatement check above.
    fn version_literals(text: &str) -> Vec<String> {
        let chars: Vec<char> = strip_section_refs(text).chars().collect();
        let mut found = Vec::new();
        let mut i = 0usize;
        while i < chars.len() {
            if !chars[i].is_ascii_digit() {
                i = i.saturating_add(1);
                continue;
            }
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i = i.saturating_add(1);
            }
            let mut end = i;
            let mut groups = 1usize;
            while groups < 3
                && end.saturating_add(1) < chars.len()
                && chars[end] == '.'
                && chars[end.saturating_add(1)].is_ascii_digit()
            {
                let mut j = end.saturating_add(1);
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j = j.saturating_add(1);
                }
                end = j;
                groups = groups.saturating_add(1);
            }
            if groups >= 2 {
                found.push(chars[start..end].iter().collect());
            }
            i = end.max(i);
        }
        found
    }

    /// `text` with every `§N.N` reference replaced by a space.
    fn strip_section_refs(text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut i = 0usize;
        while i < chars.len() {
            if chars[i] != '§' {
                out.push(chars[i]);
                i = i.saturating_add(1);
                continue;
            }
            i = i.saturating_add(1);
            while i < chars.len() && chars[i].is_ascii_digit() {
                i = i.saturating_add(1);
            }
            while i.saturating_add(1) < chars.len()
                && chars[i] == '.'
                && chars[i.saturating_add(1)].is_ascii_digit()
            {
                i = i.saturating_add(1);
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i = i.saturating_add(1);
                }
            }
            out.push(' ');
        }
        out
    }

    // ----- the algorithm profiles: three predicates, several descriptions -----

    /// The §4.2 abbreviation for each [`AlgorithmProfile`] variant.
    const PROFILE_ABBREVIATIONS: [(&str, &str); 4] = [
        ("U", "Unrestricted"),
        ("C1", "Cnsa1"),
        ("C2", "Cnsa2"),
        ("M", "Migration"),
    ];

    /// §4.2 rows that name a CNSA profile without being profile-gated at all,
    /// with the reason each is exempt. A row here is asserted to still exist, so
    /// the exemption cannot outlive the row it excuses.
    const UNGATED_SERVICE_ROWS: [(&str, &str); 2] = [
        (
            "Module integrity",
            "the integrity self-test runs before profile enforcement and has no `Service`, \
             so it is available under every profile rather than permitted by one",
        ),
        (
            "Comparison of secret values",
            "the comparison is not a security function and has no `Service`, so it is \
             available under every profile rather than permitted by one",
        ),
    ];

    /// The shortest entry-point token allowed to select candidate services.
    ///
    /// Not four: at four characters the module segments `hash` and
    /// `hmac` select their whole crate's block (`oxicrypt_drbg::hash::HashDrbgSha256`
    /// pulls in `HashDrbgSha384`), and correct rows are reported as
    /// understating their profiles.
    const MIN_ENTRY_TOKEN: usize = 5;

    /// Every `Service` variant, mapped to its owning crate and discriminant.
    ///
    /// The enum groups its variants under `// ----- oxicrypt-name: ... -----`
    /// banners, one per owning crate. The second return value is the number of
    /// variants *seen*, whether or not a banner claimed them, so the caller can
    /// assert the mapping is total rather than assume it: a banner that stops
    /// matching drops every variant beneath it silently, and a shrunken set only
    /// ever makes the checks below more permissive.
    fn service_owning_crates() -> (BTreeMap<String, (String, u32)>, usize) {
        let src = read_doc("crates/oxicrypt-module/src/lib.rs");
        let start = src
            .find("pub enum Service {")
            .expect("`Service` is no longer declared");
        let rest = &src[start..];
        let end = rest
            .find("\n}\n")
            .expect("`Service`'s body is unterminated");
        let mut owner = BTreeMap::new();
        let mut current: Option<String> = None;
        let mut seen = 0usize;
        for line in rest[..end].lines() {
            let t = line.trim();
            if let Some(banner) = t.strip_prefix("// -----") {
                current = banner
                    .trim()
                    .split(':')
                    .next()
                    .map(|c| c.trim().trim_end_matches(" -----").trim().to_string())
                    .filter(|c| c.starts_with("oxicrypt-"));
                continue;
            }
            let Some((name, tail)) = t.split_once(" = ") else {
                continue;
            };
            if !name.starts_with(char::is_uppercase) {
                continue;
            }
            let Ok(discriminant) = tail.trim_end_matches(',').parse::<u32>() else {
                continue;
            };
            seen = seen.saturating_add(1);
            if let Some(crate_name) = current.clone() {
                owner.insert(name.to_string(), (crate_name, discriminant));
            }
        }
        (owner, seen)
    }

    /// The services the named gate permits.
    ///
    /// The gate body is read with its commentary stripped. A gate scanned as raw
    /// text would keep admitting whatever its comments still mention: commenting out
    /// `|| is_lms_service(service)` would leave 80 services listed as permitted by a gate that refuses every
    /// one of them.
    fn gate_services(name: &str) -> BTreeSet<String> {
        let body = code_only(&fn_body(
            name,
            &format!("const fn {name}(service: Service) -> bool {{"),
        ));
        let (owner, _) = service_owning_crates();
        let mut services = BTreeSet::new();
        for token in body.split("Service::").skip(1) {
            let variant: String = token
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if owner.contains_key(&variant) {
                services.insert(variant);
            }
        }
        // The LMS block is admitted by a discriminant-range helper rather than by
        // arms. Its bounds are read from that helper, so a moved or resized block
        // follows instead of being restated here.
        if body.contains("is_lms_service(service)") {
            let range = code_only(&fn_body(
                "lms_block_contains",
                "const fn lms_block_contains(discriminant: u16) -> bool {",
            ));
            let bounds: Vec<u32> = range
                .split("Service::")
                .skip(1)
                .filter_map(|t| {
                    let v: String = t
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    owner.get(&v).map(|(_, d)| *d)
                })
                .collect();
            assert_eq!(
                bounds.len(),
                2,
                "`lms_block_contains` no longer names exactly two boundary variants"
            );
            let (lo, hi) = (bounds[0].min(bounds[1]), bounds[0].max(bounds[1]));
            // The helper admits odd discriminants only. The fold applies the
            // same parity, and must find exactly the 80 LMS verification
            // services: a fold that ignored the parity, or a variant of any
            // other family on an odd slot, changes that count.
            assert!(
                range.contains("discriminant & 1 == 1"),
                "`lms_block_contains` no longer tests for odd discriminants"
            );
            let mut folded = 0usize;
            for (variant, (_, d)) in &owner {
                if (lo..=hi).contains(d) && d % 2 == 1 {
                    assert!(
                        variant.starts_with("Lms"),
                        "{variant} sits on an LMS slot ({d})"
                    );
                    services.insert(variant.clone());
                    folded = folded.saturating_add(1);
                }
            }
            assert_eq!(
                folded, 80,
                "the LMS fold admitted {folded} services, not 80"
            );
        }
        services
    }

    /// The crates holding at least one service the named gate permits.
    fn gate_crates(name: &str) -> BTreeSet<String> {
        let (owner, _) = service_owning_crates();
        gate_services(name)
            .iter()
            .filter_map(|s| owner.get(s).map(|(c, _)| c.clone()))
            .collect()
    }

    /// The services a §4.2 entry-point cell plausibly names.
    ///
    /// The table is written per algorithm family and `Service` is per key size
    /// and mode, so no key relates them in general. What does relate many of
    /// them is that the entry point's own identifiers prefix the variant names:
    /// `oxicrypt_kdf::Pbkdf2Hmac*` selects every `Pbkdf2Hmac…` variant,
    /// `oxicrypt_sha::sha384` selects `Sha384`. Where that resolves, membership
    /// is checked service by service; where it does not, the caller falls back to
    /// the coarser crate condition.
    fn candidate_services(
        entry: &str,
        crates: &BTreeSet<String>,
        owner: &BTreeMap<String, (String, u32)>,
    ) -> BTreeSet<String> {
        let normalise = |s: &str| -> String {
            s.chars()
                .filter(char::is_ascii_alphanumeric)
                .flat_map(char::to_lowercase)
                .collect()
        };
        let mut tokens: Vec<String> = Vec::new();
        let mut current = String::new();
        for c in entry.chars() {
            if c.is_ascii_alphanumeric() || c == '_' {
                current.push(c);
            } else {
                if !current.starts_with("oxicrypt") {
                    let t = normalise(&current);
                    if t.len() >= MIN_ENTRY_TOKEN {
                        tokens.push(t);
                    }
                }
                current.clear();
            }
        }
        if !current.starts_with("oxicrypt") {
            let t = normalise(&current);
            if t.len() >= MIN_ENTRY_TOKEN {
                tokens.push(t);
            }
        }

        owner
            .iter()
            .filter(|(_, (c, _))| crates.contains(c))
            .filter(|(variant, _)| {
                let v = normalise(variant);
                tokens.iter().any(|t| v.starts_with(t.as_str()))
            })
            .map(|(variant, _)| variant.clone())
            .collect()
    }

    /// The crates named anywhere in a §4.2 entry-point cell.
    fn entry_point_crates(entry: &str) -> BTreeSet<String> {
        entry
            .split("oxicrypt_")
            .skip(1)
            .map(|t| {
                t.chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect::<String>()
            })
            .filter(|t| !t.is_empty())
            .map(|t| format!("oxicrypt-{}", t.replace('_', "-")))
            .collect()
    }

    /// The profile tokens named by a §4.2 `Profiles` cell.
    ///
    /// Footnote markers ride on the letters (`C1†`), so matching the letters and
    /// ignoring what trails them is what makes the daggers harmless. `M` and
    /// `M†` are indistinguishable here, so a drift in what a dagger *means* is
    /// outside what any of these checks can see.
    fn profile_cell_tokens(cell: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (abbrev, _) in PROFILE_ABBREVIATIONS {
            let mut rest = cell;
            while let Some(i) = rest.find(abbrev) {
                let before = rest[..i].chars().next_back();
                let after = rest[i.saturating_add(abbrev.len())..].chars().next();
                let bounded = before.is_none_or(|c| !c.is_alphanumeric())
                    && after.is_none_or(|c| !c.is_alphanumeric());
                if bounded {
                    out.insert(abbrev.to_string());
                    break;
                }
                rest = &rest[i.saturating_add(abbrev.len())..];
            }
        }
        out
    }

    /// The data rows of the §4.2 service table: `(line, service, profiles, entry)`.
    fn service_table_rows(policy: &str) -> Vec<(usize, String, String, String)> {
        let mut rows = Vec::new();
        let mut inside = false;
        for (i, line) in policy.lines().enumerate() {
            if line.starts_with("### 4.2") {
                inside = true;
                continue;
            }
            if inside && line.starts_with("### ") {
                break;
            }
            if !inside || !line.starts_with('|') {
                continue;
            }
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            if cells.len() < 5 || cells[0] == "Service" {
                continue;
            }
            if cells.iter().all(|c| c.chars().all(|ch| ch == '-')) {
                continue;
            }
            rows.push((
                i.saturating_add(1),
                cells[0].to_string(),
                cells[3].to_string(),
                cells[4].to_string(),
            ));
        }
        rows
    }

    /// `is_allowed` still defines the two profiles whose membership the
    /// description checks derive rather than restate.
    ///
    /// Everything below rests on two structural facts: `Unrestricted` permits
    /// every service but SHA-1 as a digest, and `Migration` is exactly the
    /// union of the two suites.
    /// Both are single arms in `is_allowed`. If either is rewritten, the
    /// invariants the documents are held to stop following from the code, and
    /// they would go on passing — describing a module that had changed
    /// underneath them.
    ///
    /// Asserted against `is_allowed`'s body with its commentary stripped. A pin
    /// that searches the file as text is satisfied by a comment quoting the line
    /// it looks for, so an edit narrowing the arm could leave `// was: <arm>`
    /// behind and keep this green while the invariants below stop following from
    /// anything.
    #[test]
    fn is_allowed_still_defines_the_profiles_these_checks_assume() {
        let body = code_only(&fn_body(
            "is_allowed",
            "const fn is_allowed(profile: AlgorithmProfile, service: Service) -> bool {",
        ));
        let collapsed = body.split_whitespace().collect::<Vec<_>>().join(" ");
        for arm in [
            "AlgorithmProfile::Unrestricted => !matches!(service, Service::Sha1),",
            "AlgorithmProfile::Migration => is_cnsa1_allowed(service) || is_cnsa2_allowed(service),",
        ] {
            assert!(
                collapsed.contains(arm),
                "`is_allowed`'s code no longer contains `{arm}`. The profile checks in this \
                 file derive the documented memberships from that arm; revisit them before \
                 restoring the text."
            );
        }

        let raw = read_doc("crates/oxicrypt-module/src/lib.rs");
        let start = raw
            .find("pub enum AlgorithmProfile {")
            .expect("`AlgorithmProfile` is no longer declared");
        let rest = &raw[start..];
        let end = rest
            .find("\n}\n")
            .expect("`AlgorithmProfile` is unterminated");
        let variants: BTreeSet<String> = rest[..end]
            .lines()
            .filter_map(|l| l.trim().split_once(" = "))
            .filter(|(n, t)| {
                n.starts_with(char::is_uppercase) && t.trim_end_matches(',').parse::<u32>().is_ok()
            })
            .map(|(n, _)| n.to_string())
            .collect();
        let documented: BTreeSet<String> = PROFILE_ABBREVIATIONS
            .iter()
            .map(|(_, v)| (*v).to_string())
            .collect();
        assert_eq!(
            variants, documented,
            "`AlgorithmProfile`'s variants and the documented profile set have diverged"
        );
    }

    /// The derivation the description checks rest on is healthy, in every
    /// checkout.
    ///
    /// Deliberately not gated on the Security Policy. Every input here is in the
    /// public tree. Reachable only from a policy-gated test, the derivation
    /// would verify no relationship between the gates and any document in an
    /// ordinary clone — the machinery would go unexercised and its own
    /// liveness assertions unrun.
    #[test]
    fn the_profile_gate_derivation_is_healthy() {
        // The 32 KDF identifiers, which sit under the `oxicrypt-kdf` banner so
        // that the policy rows derived from them name that crate.
        const KDF_IDENTIFIERS: [&str; 32] = [
            "HkdfSha224",
            "HkdfSha256",
            "HkdfSha384",
            "HkdfSha512",
            "HkdfSha512_224",
            "HkdfSha512_256",
            "HkdfSha3_224",
            "HkdfSha3_256",
            "HkdfSha3_384",
            "HkdfSha3_512",
            "KbkdfHmacSha1",
            "KbkdfHmacSha224",
            "KbkdfHmacSha256",
            "KbkdfHmacSha384",
            "KbkdfHmacSha512",
            "KbkdfHmacSha512_224",
            "KbkdfHmacSha512_256",
            "KbkdfHmacSha3_224",
            "KbkdfHmacSha3_256",
            "KbkdfHmacSha3_384",
            "KbkdfHmacSha3_512",
            "Pbkdf2HmacSha1",
            "Pbkdf2HmacSha224",
            "Pbkdf2HmacSha256",
            "Pbkdf2HmacSha384",
            "Pbkdf2HmacSha512",
            "Pbkdf2HmacSha512_224",
            "Pbkdf2HmacSha512_256",
            "Pbkdf2HmacSha3_224",
            "Pbkdf2HmacSha3_256",
            "Pbkdf2HmacSha3_384",
            "Pbkdf2HmacSha3_512",
        ];
        let (owner, seen) = service_owning_crates();
        assert_eq!(
            owner.len(),
            seen,
            "{} `Service` variants resolve to an owning crate out of {seen} seen; a banner \
             has stopped matching and the variants beneath it are being dropped",
            owner.len()
        );
        // A floor rather than a pin, so a new variant does not fail here and a
        // parser that stops early does.
        assert!(
            seen >= 256,
            "read only {seen} `Service` variants — the enum parser is broken, not the enum"
        );
        for id in KDF_IDENTIFIERS {
            assert_eq!(
                owner.get(id).map(|(c, _)| c.as_str()),
                Some("oxicrypt-kdf"),
                "`Service::{id}` is not under the `oxicrypt-kdf` banner"
            );
        }

        let c1 = gate_services("is_cnsa1_allowed");
        let c2 = gate_services("is_cnsa2_allowed");
        // Floors, so a gate scan that stops early fails. The CNSA 2.0 floor
        // includes the 80-service LMS block.
        assert!(
            c1.len() >= 33,
            "is_cnsa1_allowed resolved only {} services — the gate scan is broken",
            c1.len()
        );
        assert!(
            c2.len() >= 110,
            "is_cnsa2_allowed resolved only {} services; the LMS block alone is 80, so this \
             is the scan failing, not the gate",
            c2.len()
        );
        // One `Lms…Verify` service per SP 800-208 §4 parameter pair, and nothing
        // else from the LMS crate: the block holds no signing service.
        let lms: Vec<&String> = c2.iter().filter(|s| s.starts_with("Lms")).collect();
        assert_eq!(
            lms.len(),
            80,
            "CNSA 2.0 permits {} LMS services, not one per SP 800-208 parameter pair; the \
             discriminant-range fold is broken or the block has changed",
            lms.len()
        );
        assert!(
            lms.iter().all(|s| s.ends_with("Verify")),
            "a non-verification LMS service is permitted by CNSA 2.0: {lms:?}"
        );
        assert!(
            !c1.iter().any(|s| s.starts_with("Pbkdf2"))
                && !c2.iter().any(|s| s.starts_with("Pbkdf2")),
            "a CNSA gate now permits PBKDF2; neither edition of CNSSP-15 names one, so this \
             is a gate change that the documents must follow"
        );
        // `Sha3_` keeps its underscore so that `Sha384` and the services named
        // for it do not match.
        let weak_or_keccak = |s: &String| s.contains("Sha3_") || s.contains("Sha224");
        assert!(
            !c1.iter().any(weak_or_keccak) && !c2.iter().any(weak_or_keccak),
            "a CNSA gate now permits a SHA-224 or SHA-3 service; neither edition of CNSSP-15 \
             names one for a software module, so this is a gate change that the documents must \
             follow"
        );

        let crates = gate_crates("is_cnsa2_allowed");
        assert!(
            crates.contains("oxicrypt-lms") && crates.contains("oxicrypt-sha"),
            "the gate-to-crate derivation lost a known crate: {crates:?}"
        );
    }

    /// The cell parser reads the shapes the table uses, and refuses the ones
    /// that would make it fire on prose.
    #[test]
    fn the_profile_cell_parser_catches_what_it_must() {
        for (cell, expected) in [
            ("U", vec!["U"]),
            ("U, C1, C2, M", vec!["C1", "C2", "M", "U"]),
            ("U, C2, M", vec!["C2", "M", "U"]),
            ("U, C1, M", vec!["C1", "M", "U"]),
            ("U, C1†, C2†, M", vec!["C1", "C2", "M", "U"]),
            ("U, C1‡, C2‡, M", vec!["C1", "C2", "M", "U"]),
        ] {
            let got = profile_cell_tokens(cell);
            let want: BTreeSet<String> = expected.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(got, want, "parser misread {cell:?}");
        }
        for cell in ["CMAC", "MU", "C10", "SHA-1", ""] {
            assert!(
                profile_cell_tokens(cell).is_empty(),
                "parser fired on {cell:?}: {:?}",
                profile_cell_tokens(cell)
            );
        }
    }

    /// Check every §4.2 row against the gates, accumulating faults.
    fn audit_service_rows(
        rows: &[(usize, String, String, String)],
        owner: &BTreeMap<String, (String, u32)>,
        gates: &[(&str, &str, BTreeSet<String>); 2],
        faults: &mut Vec<String>,
        cnsa_rows: &mut usize,
        fine_rows: &mut usize,
    ) {
        for (line, service, cell, entry) in rows {
            let tokens = profile_cell_tokens(cell);
            if !tokens.contains("U") {
                faults.push(format!(
                    "{line}: {service} omits U, but `is_allowed` permits every service under \
                     Unrestricted except SHA-1 as a digest"
                ));
            }
            let cnsa = tokens.contains("C1") || tokens.contains("C2");
            if cnsa != tokens.contains("M") {
                faults.push(format!(
                    "{line}: {service} states {cell:?}; Migration is the union of the two \
                     suites, so M belongs exactly where C1 or C2 does"
                ));
            }
            if UNGATED_SERVICE_ROWS.iter().any(|(s, _)| s == service) {
                continue;
            }
            if cnsa {
                *cnsa_rows = cnsa_rows.saturating_add(1);
            }

            let crates = entry_point_crates(entry);
            if crates.is_empty() {
                if cnsa {
                    faults.push(format!(
                        "{line}: {service} claims a CNSA profile but its entry point {entry:?} \
                         names no crate, so the claim cannot be checked against the gates"
                    ));
                }
                continue;
            }
            let candidates = candidate_services(entry, &crates, owner);
            if candidates.is_empty() {
                for (abbrev, gate, permitted) in gates {
                    if !tokens.contains(*abbrev) {
                        continue;
                    }
                    let reachable = permitted
                        .iter()
                        .filter_map(|s| owner.get(s).map(|(c, _)| c))
                        .any(|c| crates.contains(c));
                    if !reachable {
                        faults.push(format!(
                            "{line}: {service} claims {abbrev}, but {gate} permits no service \
                             in {crates:?}"
                        ));
                    }
                }
                continue;
            }
            *fine_rows = fine_rows.saturating_add(1);
            for (abbrev, gate, permitted) in gates {
                let any_permitted = candidates.iter().any(|c| permitted.contains(c));
                match (tokens.contains(*abbrev), any_permitted) {
                    (true, false) => faults.push(format!(
                        "{line}: {service} claims {abbrev}, but {gate} permits none of the \
                         services its entry point names ({candidates:?})"
                    )),
                    (false, true) => faults.push(format!(
                        "{line}: {service} omits {abbrev}, but {gate} permits {:?} — either \
                         the row understates the gate or the entry point names a service it \
                         does not provide",
                        candidates
                            .iter()
                            .filter(|c| permitted.contains(*c))
                            .take(3)
                            .collect::<Vec<_>>()
                    )),
                    _ => {}
                }
            }
        }
    }

    /// The §4.2 service table agrees with the three predicates that decide
    /// profile membership.
    ///
    /// Four assertions, each derived rather than restated. Every row has to
    /// name `Unrestricted`, under which `is_allowed` refuses only SHA-1 as a
    /// digest. `Migration` appears exactly where a CNSA profile does, because
    /// it is defined as the union of the two. Where the entry point resolves
    /// to services, the CNSA claims are checked against those services in
    /// both directions. Where it does not, a coarser condition applies: the
    /// row must name a crate the gate reaches at all.
    ///
    /// The coarse condition is genuinely weaker and the difference matters. A
    /// row for PBKDF2 promoted to `U, C1, C2, M` satisfies it, because
    /// `oxicrypt-kdf` holds HKDF-SHA-384, which CNSA 1.0 does permit — that is
    /// the whole reason the per-service check above exists.
    #[test]
    fn policy_service_table_matches_the_profile_definitions() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_service_table_matches_the_profile_definitions");
            return;
        };

        let legend = paragraph_containing(&policy, "**Profiles** column");
        for (abbrev, variant) in PROFILE_ABBREVIATIONS {
            assert!(
                legend.contains(&format!("**{abbrev}**")),
                "the §4.2 legend no longer defines the abbreviation {abbrev} ({variant})"
            );
        }

        let rows = service_table_rows(&policy);
        assert!(
            rows.len() >= 110,
            "read only {} rows from §4.2, below the floor of 110 — the table parser is broken, \
             not the table",
            rows.len()
        );

        let (owner, _) = service_owning_crates();
        let gates = [
            ("C1", "is_cnsa1_allowed", gate_services("is_cnsa1_allowed")),
            ("C2", "is_cnsa2_allowed", gate_services("is_cnsa2_allowed")),
        ];
        let mut faults: Vec<String> = Vec::new();
        let (mut cnsa_rows, mut fine_rows) = (0usize, 0usize);
        audit_service_rows(
            &rows,
            &owner,
            &gates,
            &mut faults,
            &mut cnsa_rows,
            &mut fine_rows,
        );

        assert!(
            cnsa_rows >= 40,
            "only {cnsa_rows} rows claim a CNSA profile against a measured 44 — the cell \
             parser is broken, not the table"
        );
        assert!(
            fine_rows >= 60,
            "only {fine_rows} rows resolved to services against a measured 69 — the entry-point \
             key is broken, and the rest of the table fell back to the weaker crate condition"
        );
        for (service, _) in UNGATED_SERVICE_ROWS {
            assert!(
                rows.iter().any(|(_, s, _, _)| s == service),
                "the ungated-row exemption names {service:?}, which is no longer in §4.2"
            );
        }
        assert!(
            faults.is_empty(),
            "the §4.2 service table disagrees with the profile gates:\n  {}",
            faults.join("\n  ")
        );
    }

    #[test]
    fn manifest_profile_lists_match_the_profile_definitions() {
        let variants: BTreeSet<String> = PROFILE_ABBREVIATIONS
            .iter()
            .map(|(_, v)| (*v).to_string())
            .collect();

        let manifest = read_doc("docs/llm-api-manifest/llm-api.yaml");
        let mut lists = 0usize;
        let mut faults: Vec<String> = Vec::new();
        for (i, line) in manifest.lines().enumerate() {
            let trimmed = line.trim();
            let entries: Vec<String> = if let Some(rest) = trimmed.strip_prefix("profiles:") {
                let rest = rest.trim();
                if rest.is_empty() {
                    manifest
                        .lines()
                        .skip(i.saturating_add(1))
                        .take_while(|l| l.trim().starts_with("- "))
                        .map(|l| l.trim().trim_start_matches("- ").trim().to_string())
                        .collect()
                } else {
                    rest.trim_matches(['[', ']'])
                        .split(',')
                        .map(|e| e.trim().to_string())
                        .filter(|e| !e.is_empty())
                        .collect()
                }
            } else {
                continue;
            };
            lists = lists.saturating_add(1);
            let set: BTreeSet<String> = entries.iter().cloned().collect();
            let line_no = i.saturating_add(1);
            for name in &set {
                if !variants.contains(name) {
                    faults.push(format!(
                        "llm-api.yaml:{line_no} names unknown profile {name:?}"
                    ));
                }
            }
            if !set.contains("Unrestricted") {
                faults.push(format!(
                    "llm-api.yaml:{line_no} omits Unrestricted, which permits every service but \
                     SHA-1 as a digest"
                ));
            }
            let cnsa = set.contains("Cnsa1") || set.contains("Cnsa2");
            if cnsa != set.contains("Migration") {
                faults.push(format!(
                    "llm-api.yaml:{line_no} lists {entries:?}; Migration is the union of the two \
                     suites, so it belongs exactly where Cnsa1 or Cnsa2 does"
                ));
            }
        }
        assert!(
            lists >= 55,
            "read only {lists} profile lists from the LAMA manifest against a measured 61 — \
             the parser is broken, not the manifest"
        );

        let lama = read_doc("lama.yaml");
        let display = code_only(&fn_body(
            "AlgorithmProfile::fmt",
            "impl fmt::Display for AlgorithmProfile {",
        ));
        let mut named = 0usize;
        for line in display.lines() {
            let Some((_, tail)) = line.trim().split_once("=> \"") else {
                continue;
            };
            let Some(name) = tail.split('"').next() else {
                continue;
            };
            // `lama.yaml` carries the short name; Migration's display string
            // appends the union it stands for, which the manifest does not
            // repeat, so the leading word is what must appear.
            let short = name.split(" (").next().unwrap_or(name);
            named = named.saturating_add(1);
            if !lama.contains(&format!("name: \"{short}\"")) {
                faults.push(format!(
                    "lama.yaml does not enumerate the profile {short:?}, which \
                     `AlgorithmProfile`'s Display impl names"
                ));
            }
        }
        assert_eq!(
            named,
            PROFILE_ABBREVIATIONS.len(),
            "read {named} display names for {} profiles — the Display parser is broken",
            PROFILE_ABBREVIATIONS.len()
        );

        assert!(
            faults.is_empty(),
            "the manifests disagree with the profile gates:\n  {}",
            faults.join("\n  ")
        );
    }

    // ----- TLS key derivation: the crate, the C header and the policy -----

    /// The root that `read_source`, `read_source_dir` and every check that
    /// calls this function read from:
    /// `$OXICRYPT_DOC_GUARD_ROOT` when it is set and not empty, otherwise
    /// this checkout. `read_doc` and `workspace_rs_files` always read this
    /// checkout. A run with the variable set to a non-empty value fails
    /// `doc_guard_root_is_unset` by design, so it can never pass as a whole.
    fn source_root() -> PathBuf {
        match std::env::var(DOC_GUARD_ROOT_VAR) {
            Ok(root) if !root.is_empty() => PathBuf::from(root),
            _ => repo_root(),
        }
    }

    /// The variable [`source_root`] reads.
    const DOC_GUARD_ROOT_VAR: &str = "OXICRYPT_DOC_GUARD_ROOT";

    /// A run that reads source from another tree is not a
    /// run of this workspace, so it fails here, naming the tree. Stderr is
    /// discarded on a pass, as `security_policy_is_provisioned` states, so a
    /// note would not be seen.
    #[test]
    fn doc_guard_root_is_unset() {
        let root = std::env::var(DOC_GUARD_ROOT_VAR).unwrap_or_default();
        assert!(
            root.is_empty(),
            "{DOC_GUARD_ROOT_VAR} is set to {root:?}: every check that reads source through it \
             reads that tree, not this workspace, so this run is not evidence about the workspace"
        );
    }

    fn read_source(rel: &str) -> String {
        let path = source_root().join(rel);
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    /// Every `.rs` file under `rel`, in path order, joined.
    fn read_source_dir(rel: &str) -> String {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            let entries =
                fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(&source_root().join(rel), &mut files);
        files.sort();
        assert!(!files.is_empty(), "no `.rs` file under {rel}");
        files
            .iter()
            .map(|f| fs::read_to_string(f).unwrap_or_else(|e| panic!("read {}: {e}", f.display())))
            .collect::<Vec<_>>()
            .join("\n")
    }

    const TLS_KDF_SRC: &str = "crates/oxicrypt-tls-kdf/src";

    const FFI_HEADER: &str = "crates/oxicrypt-ffi/include/oxicrypt.h";

    /// The public functions `oxicrypt-tls-kdf` must have, and no others.
    const TLS_KDF_PUBLIC_FNS: [&str; 10] = [
        "tls12_extended_master_secret",
        "tls12_extended_master_secret_internal",
        "tls12_key_expansion",
        "tls12_key_expansion_internal",
        "tls13_hkdf_expand_label",
        "tls13_hkdf_expand_label_internal",
        "tls13_derive_secret",
        "tls13_derive_secret_internal",
        "self_test",
        "tls13_self_test",
    ];

    /// A TLS service: its identifier and printed name, the HMAC type and
    /// output length its functions are instantiated over, and the suffix of
    /// its C functions.
    struct TlsService {
        id: &'static str,
        printed: &'static str,
        /// `12` or `13`.
        version: &'static str,
        hmac: &'static str,
        len: usize,
        suffix: &'static str,
    }

    const TLS_SERVICES: [TlsService; 5] = [
        TlsService {
            id: "Tls12KdfSha256",
            printed: "TLS 1.2 KDF (HMAC-SHA-256)",
            version: "12",
            hmac: "HmacSha256",
            len: 32,
            suffix: "sha256",
        },
        TlsService {
            id: "Tls12KdfSha384",
            printed: "TLS 1.2 KDF (HMAC-SHA-384)",
            version: "12",
            hmac: "HmacSha384",
            len: 48,
            suffix: "sha384",
        },
        TlsService {
            id: "Tls12KdfSha512",
            printed: "TLS 1.2 KDF (HMAC-SHA-512)",
            version: "12",
            hmac: "HmacSha512",
            len: 64,
            suffix: "sha512",
        },
        TlsService {
            id: "Tls13KdfSha256",
            printed: "TLS 1.3 KDF (HMAC-SHA-256)",
            version: "13",
            hmac: "HmacSha256",
            len: 32,
            suffix: "sha256",
        },
        TlsService {
            id: "Tls13KdfSha384",
            printed: "TLS 1.3 KDF (HMAC-SHA-384)",
            version: "13",
            hmac: "HmacSha384",
            len: 48,
            suffix: "sha384",
        },
    ];

    /// The discriminant and printed name `oxicrypt-module` gives the service
    /// `id`: its `id = n,` line in `Service` and its `Self::id => "name",`
    /// arm.
    fn module_service(module_src: &str, id: &str) -> Option<(u32, String)> {
        let code = code_only(module_src);
        let discriminant = code.lines().find_map(|l| {
            l.trim()
                .strip_prefix(&format!("{id} = "))?
                .strip_suffix(',')?
                .parse()
                .ok()
        })?;
        let printed = code.lines().find_map(|l| {
            l.trim()
                .strip_prefix(&format!("Self::{id} => \""))?
                .strip_suffix("\",")
                .map(str::to_string)
        })?;
        Some((discriminant, printed))
    }

    /// Whether `hay` contains `needle` with no identifier character on
    /// either side of it.
    fn names_ident(hay: &str, needle: &str) -> bool {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        hay.match_indices(needle).any(|(at, _)| {
            !hay[..at].chars().next_back().is_some_and(ident)
                && !hay[at.saturating_add(needle.len())..]
                    .chars()
                    .next()
                    .is_some_and(ident)
        })
    }

    /// `list` split at every `sep` outside brackets of any kind; the `>` of
    /// `->` closes nothing.
    fn split_at_top_level(list: &str, sep: u8) -> Vec<&str> {
        let b = list.as_bytes();
        let mut parts = Vec::new();
        let (mut depth, mut start) = (0usize, 0usize);
        for (i, &c) in b.iter().enumerate() {
            match c {
                b'(' | b'[' | b'{' | b'<' => depth = depth.saturating_add(1),
                b'>' if i.checked_sub(1).and_then(|j| b.get(j)) == Some(&b'-') => {}
                b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
                _ if c == sep && depth == 0 => {
                    parts.push(&list[start..i]);
                    start = i.saturating_add(1);
                }
                _ => {}
            }
        }
        parts.push(&list[start..]);
        parts
    }

    /// The parameter names of a Rust parameter list, in order: the text of
    /// each top-level parameter before its first `:`, without `mut`, and
    /// `self` for a parameter with no `:`. A pattern that itself holds a
    /// `:`, such as `Foo { x: y }: Foo`, is cut at that `:`.
    fn parameter_names(list: &str) -> Vec<String> {
        split_at_top_level(list, b',')
            .into_iter()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| match p.split_once(':') {
                Some((pattern, _)) => {
                    let pattern = pattern.trim();
                    pattern
                        .strip_prefix("mut ")
                        .unwrap_or(pattern)
                        .trim()
                        .to_string()
                }
                None => "self".to_string(),
            })
            .collect()
    }

    /// Every `pub fn` in `src` outside items under `#[cfg(test)]`, with its
    /// parameter names. `pub(crate)` and the other restricted visibilities
    /// are not public and are not listed; `const`, `unsafe`, `async` and
    /// `extern` before `fn` are.
    ///
    /// Limits of this text reader: a function a macro generates is not
    /// listed; one a `cfg` other than `test` removes is listed; an item under
    /// `#[cfg(test)]` is skipped whatever else its attributes say; and a
    /// generic bound holding `->` ends the generics early, so the parameter
    /// names are misread. `Err` when a `#[cfg(test)]` stands on something
    /// other than an item.
    fn public_fns(src: &str) -> Result<Vec<(String, Vec<String>)>, String> {
        use slh_dsa_buffers::{ident_at, keyword_at, matching_close};
        let text = rust_code(src)?;
        let b = text.as_bytes();
        let skip_ws = |mut at: usize| {
            while b.get(at).is_some_and(u8::is_ascii_whitespace) {
                at = at.saturating_add(1);
            }
            at
        };
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(p) = text[from..].find("pub") {
            let at = from.saturating_add(p);
            from = at.saturating_add(3);
            if !keyword_at(&text, at, "pub") {
                continue;
            }
            let mut cursor = skip_ws(from);
            loop {
                let word = ident_at(&text, cursor);
                if matches!(word, "const" | "unsafe" | "async" | "extern") {
                    cursor = skip_ws(cursor.saturating_add(word.len()));
                } else {
                    break;
                }
            }
            if ident_at(&text, cursor) != "fn" {
                continue;
            }
            cursor = skip_ws(cursor.saturating_add(2));
            let name = ident_at(&text, cursor).to_string();
            cursor = skip_ws(cursor.saturating_add(name.len()));
            if b.get(cursor) == Some(&b'<') {
                let Some(close) = matching_close(&text, cursor) else {
                    continue;
                };
                cursor = skip_ws(close.saturating_add(1));
            }
            let params = (b.get(cursor) == Some(&b'('))
                .then(|| matching_close(&text, cursor))
                .flatten()
                .map(|close| parameter_names(&text[cursor.saturating_add(1)..close]));
            out.push((name, params.unwrap_or_default()));
        }
        Ok(out)
    }

    /// `src` with its comments and literals blanked and its items under
    /// `#[cfg(test)]` removed; `Err` when such an attribute stands on
    /// something other than an item.
    fn rust_code(src: &str) -> Result<String, String> {
        use slh_dsa_buffers::{blank_comments_and_literals, test_items_blanked};
        test_items_blanked(&blank_comments_and_literals(src))
    }

    /// The `pub const` and `pub static` items of `text` whose type holds a
    /// function pointer: each hands out a function under another name.
    fn public_fn_pointers(text: &str) -> Vec<String> {
        use slh_dsa_buffers::{first_top_level, ident_at, keyword_at};
        let b = text.as_bytes();
        let skip_ws = |mut at: usize| {
            while b.get(at).is_some_and(u8::is_ascii_whitespace) {
                at = at.saturating_add(1);
            }
            at
        };
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(p) = text[from..].find("pub") {
            let at = from.saturating_add(p);
            from = at.saturating_add(3);
            if !keyword_at(text, at, "pub") {
                continue;
            }
            let mut cursor = skip_ws(from);
            let kind = ident_at(text, cursor);
            if !matches!(kind, "const" | "static") {
                continue;
            }
            cursor = skip_ws(cursor.saturating_add(kind.len()));
            if ident_at(text, cursor) == "mut" {
                cursor = skip_ws(cursor.saturating_add(3));
            }
            let name = ident_at(text, cursor);
            if matches!(name, "" | "fn" | "unsafe" | "async" | "extern") {
                continue;
            }
            let Some(end) = first_top_level(text, cursor, b"=;") else {
                continue;
            };
            let ty: String = text[cursor..end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if ty.contains("fn(") {
                out.push(name.to_string());
            }
        }
        out
    }

    /// What the body of `pub trait <name>` in `text` holds beyond
    /// `const SERVICE: Service;`: a provided method there would be a public
    /// function outside [`public_fns`]'s reading.
    fn trait_body_errors(text: &str, name: &str) -> Vec<String> {
        use slh_dsa_buffers::matching_close;
        let decl = format!("pub trait {name}");
        let found: Vec<usize> = text.match_indices(&decl).map(|(at, _)| at).collect();
        let [at] = found.as_slice() else {
            return vec![format!(
                "{} declarations of `{decl}`, expected 1",
                found.len()
            )];
        };
        let Some(open) = text[*at..].find('{').map(|p| at.saturating_add(p)) else {
            return vec![format!("`{decl}` has no body")];
        };
        let Some(close) = matching_close(text, open) else {
            return vec![format!("`{decl}`'s body is unterminated")];
        };
        let body = text[open.saturating_add(1)..close]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if body == "const SERVICE: Service;" {
            Vec::new()
        } else {
            vec![format!(
                "`{decl}` holds `{body}`, not only `const SERVICE: Service;`"
            )]
        }
    }

    /// Everything [`tls_kdf_public_fn_errors`] reports for `src`, and a
    /// public function pointer or a `Tls12Prf` or `Tls13Prf` body beyond
    /// its service constant.
    fn tls_kdf_surface_errors(src: &str, expected: &[&str]) -> Vec<String> {
        let (fns, text) = match public_fns(src).and_then(|f| Ok((f, rust_code(src)?))) {
            Ok(read) => read,
            Err(e) => return vec![e],
        };
        let mut errors = tls_kdf_public_fn_errors(&fns, expected);
        for name in public_fn_pointers(&text) {
            errors.push(format!("`{name}` is a public function pointer"));
        }
        for name in ["Tls12Prf", "Tls13Prf"] {
            errors.extend(trait_body_errors(&text, name));
        }
        errors
    }

    /// What is wrong with a crate's public functions against the set it
    /// must have: none found, a name missing, extra or defined twice, and a
    /// TLS 1.2 function with a parameter whose name contains `label`.
    fn tls_kdf_public_fn_errors(fns: &[(String, Vec<String>)], expected: &[&str]) -> Vec<String> {
        let mut errors = Vec::new();
        if fns.is_empty() {
            errors.push("no public function found".to_string());
        }
        let mut found: BTreeMap<&str, usize> = BTreeMap::new();
        for (name, _) in fns {
            let n = found.entry(name.as_str()).or_insert(0);
            *n = n.saturating_add(1);
        }
        for (name, n) in &found {
            if *n > 1 {
                errors.push(format!("`{name}` is defined {n} times"));
            }
            if !expected.contains(name) {
                errors.push(format!("`{name}` is public and is not in the set"));
            }
        }
        for name in expected {
            if !found.contains_key(name) {
                errors.push(format!("`{name}` is not a public function"));
            }
        }
        for (name, params) in fns.iter().filter(|(n, _)| n.starts_with("tls12_")) {
            for param in params.iter().filter(|p| p.contains("label")) {
                errors.push(format!("`{name}` takes a parameter `{param}`"));
            }
        }
        errors
    }

    #[test]
    fn tls_kdf_public_functions() {
        let errors = tls_kdf_surface_errors(&read_source_dir(TLS_KDF_SRC), &TLS_KDF_PUBLIC_FNS);
        assert!(
            errors.is_empty(),
            "the public functions of {TLS_KDF_SRC}:\n  {}",
            errors.join("\n  ")
        );
    }

    const KDF_SRC: &str = "crates/oxicrypt-kdf/src";

    /// The source of `oxicrypt-kdf`: the files under [`KDF_SRC`], or the
    /// single file `$DOC_GUARD_KDF_SOURCE` names, so that the checks below
    /// can be run against another revision of the crate as a control.
    fn kdf_source() -> String {
        match std::env::var("DOC_GUARD_KDF_SOURCE") {
            Ok(path) if !path.is_empty() => {
                fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
            }
            _ => read_source_dir(KDF_SRC),
        }
    }

    /// The four macros that generate the HKDF and SP 800-108 power-up
    /// self-tests of `oxicrypt-kdf`; each takes the function's name as its first argument.
    const KDF_KAT_MACROS: [&str; 4] = [
        "kda_hkdf_kat_fn",
        "kbkdf_kat_fn",
        "kbkdf_feedback_kat_fn",
        "kbkdf_dp_kat_fn",
    ];

    /// The public functions of `oxicrypt-kdf` the key-derivation PRD lists:
    /// nine service and deprecated functions, `hkdf_expand_internal`, five
    /// hidden SP 800-108 functions and 44 self-tests. A method carries the
    /// name of the type its `impl` block is for.
    fn kdf_expected_public_fns() -> Vec<String> {
        let mut names: Vec<String> = [
            "Hkdf::derive",
            "Hkdf::extract",
            "Hkdf::expand",
            "hkdf_sha512_extract_deprecated",
            "hkdf_sha512_expand_deprecated",
            "hkdf_expand_internal",
            "Sp800_108Counter::derive",
            "Sp800_108Feedback::derive",
            "Sp800_108DoublePipeline::derive",
            "Sp800_108Counter::derive_with_fixed_data_internal",
            "Sp800_108Feedback::derive_with_fixed_data_internal",
            "Sp800_108Feedback::derive_with_counter_internal",
            "Sp800_108DoublePipeline::derive_with_fixed_data_internal",
            "Sp800_108DoublePipeline::derive_with_counter_internal",
            "Pbkdf2::derive",
            "pbkdf2_self_test_sha224",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let hkdf_hashes = [
            "sha224",
            "sha256",
            "sha384",
            "sha512",
            "sha512_224",
            "sha512_256",
            "sha3_224",
            "sha3_256",
            "sha3_384",
            "sha3_512",
        ];
        for h in hkdf_hashes {
            names.push(format!("hkdf_self_test_{h}"));
        }
        for mode in ["counter", "feedback", "dp"] {
            for h in std::iter::once("sha1").chain(hkdf_hashes) {
                names.push(format!("kbkdf_{mode}_self_test_{h}"));
            }
        }
        names.sort();
        names
    }

    /// The `impl` blocks of `text` (comments and literals blanked): the span
    /// of each body and the name of the type it is for, the identifier after
    /// `for` when there is one and otherwise after the generics.
    fn impl_spans(text: &str) -> Vec<(usize, usize, String)> {
        use slh_dsa_buffers::{ident_at, keyword_at, matching_close};
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(p) = text[from..].find("impl") {
            let at = from.saturating_add(p);
            from = at.saturating_add(4);
            if !keyword_at(text, at, "impl") {
                continue;
            }
            let Some(open) = text[at..].find('{').map(|q| at.saturating_add(q)) else {
                continue;
            };
            let Some(close) = matching_close(text, open) else {
                continue;
            };
            let mut header = text[from..open].trim_start();
            if header.starts_with('<') {
                let start = open.saturating_sub(header.len());
                if let Some(end) = matching_close(text, start) {
                    header = text[end.saturating_add(1)..open].trim_start();
                }
            }
            let target = header.split_once(" for ").map_or(header, |(_, ty)| ty);
            let name = ident_at(target.trim_start(), 0).to_string();
            out.push((open, close, name));
        }
        out
    }

    /// Each `fn` of `text` declared `pub`, with `const`, `unsafe` or both
    /// between: the offset of the `fn` keyword and of the text after it.
    fn pub_fn_sites(text: &str) -> Vec<(usize, usize)> {
        use slh_dsa_buffers::keyword_at;
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(p) = text[from..].find("fn ") {
            let at = from.saturating_add(p);
            from = at.saturating_add(3);
            if !keyword_at(text, at, "fn") {
                continue;
            }
            let mut head = text[..at].trim_end();
            for qualifier in ["unsafe", "const"] {
                if let Some(rest) = head.strip_suffix(qualifier)
                    && rest.ends_with(char::is_whitespace)
                {
                    head = rest.trim_end();
                }
            }
            if let Some(rest) = head.strip_suffix("pub")
                && !rest.ends_with(|c: char| c.is_alphanumeric() || c == '_')
            {
                out.push((at, from));
            }
        }
        out
    }

    /// Every public function of `src` outside test items, `const` and
    /// `unsafe` ones included, a method named `Type::name` after its `impl`
    /// block, with each function a KAT macro generates taken from the
    /// macro's invocations in place of the template inside the macro.
    fn kdf_public_fns(src: &str) -> Result<Vec<String>, String> {
        use slh_dsa_buffers::{ident_at, keyword_at};
        let text = rust_code(src)?;
        let impls = impl_spans(&text);
        let mut names = Vec::new();
        for (at, from) in pub_fn_sites(&text) {
            let name = ident_at(&text, from);
            if name.is_empty() {
                // `pub fn $name` inside a macro template.
                continue;
            }
            match impls
                .iter()
                .find(|(open, close, _)| *open < at && at < *close)
            {
                Some((_, _, ty)) => names.push(format!("{ty}::{name}")),
                None => names.push(name.to_string()),
            }
        }
        for mac in KDF_KAT_MACROS {
            let call = format!("{mac}!(");
            let mut from = 0usize;
            while let Some(p) = text[from..].find(&call) {
                let at = from.saturating_add(p);
                from = at.saturating_add(call.len());
                if !keyword_at(&text, at, mac) {
                    continue;
                }
                let arg = text[from..].trim_start();
                let name = ident_at(arg, 0);
                if name.is_empty() {
                    return Err(format!("`{mac}!` invoked without a function name"));
                }
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    /// What differs between the public functions read from `src` and
    /// `expected`: each name extra, missing or listed twice.
    fn kdf_public_fn_errors(src: &str, expected: &[String]) -> Vec<String> {
        let found = match kdf_public_fns(src) {
            Ok(f) => f,
            Err(e) => return vec![e],
        };
        let mut errors = Vec::new();
        for (i, name) in found.iter().enumerate() {
            if i > 0 && found.get(i.saturating_sub(1)) == Some(name) {
                errors.push(format!("`{name}` is defined more than once"));
            }
            if !expected.contains(name) {
                errors.push(format!("`{name}` is public and is not in the PRD's set"));
            }
        }
        for name in expected {
            if !found.contains(name) {
                errors.push(format!("`{name}` is not a public function"));
            }
        }
        errors
    }

    /// ISC-327: the public functions of `oxicrypt-kdf` are the 59 the
    /// key-derivation PRD lists under its Rust interface.
    #[test]
    fn kdf_public_functions() {
        let expected = kdf_expected_public_fns();
        assert_eq!(expected.len(), 59);
        let errors = kdf_public_fn_errors(&kdf_source(), &expected);
        assert!(
            errors.is_empty(),
            "the public functions of {KDF_SRC}:\n  {}",
            errors.join("\n  ")
        );
    }

    #[test]
    fn the_kdf_public_function_reader_catches_what_it_must() {
        const SRC: &str = "\
pub struct Hkdf<P, const L: usize> { m: P }
impl<P: HkdfPrf<L>, const L: usize> Hkdf<P, L> {
    pub fn derive() {}
    pub(crate) fn derive_internal() {}
}
impl<P: HkdfTls13Prf<L>, const L: usize> Hkdf<P, L> {
    pub fn from_prk() {}
    pub const fn from_prk_const() {}
    pub unsafe fn from_raw() {}
    pub const unsafe fn from_raw_const() {}
    const fn private_const() {}
}
macro_rules! kda_hkdf_kat_fn { ($name:ident) => { pub fn $name() {} }; }
kda_hkdf_kat_fn!(hkdf_self_test_sha256);
pub fn hkdf_expand_internal<P: PrfHmac<L>, const L: usize>() {}
#[cfg(test)]
mod tests { pub fn helper() {} }
";
        assert_eq!(
            kdf_public_fns(SRC).unwrap(),
            [
                "Hkdf::derive",
                "Hkdf::from_prk",
                "Hkdf::from_prk_const",
                "Hkdf::from_raw",
                "Hkdf::from_raw_const",
                "hkdf_expand_internal",
                "hkdf_self_test_sha256"
            ]
        );
        let expected: Vec<String> = ["Hkdf::derive", "Hkdf::extract", "hkdf_expand_internal"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let errors = kdf_public_fn_errors(SRC, &expected);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("`Hkdf::from_prk` is public")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("`Hkdf::extract` is not")),
            "{errors:?}"
        );
    }

    /// The return type written after `->` in `sig`, the text from the
    /// parameter list's close to the body or `;`, without a `where` clause.
    fn return_type(sig: &str) -> Option<String> {
        let ret = sig.split_once("->")?.1;
        let ret = ret.split(" where ").next().unwrap_or(ret);
        Some(ret.split_whitespace().collect::<Vec<_>>().join(" "))
    }

    /// The types of `text` declared as a `struct` or `enum` whose body holds
    /// a byte array or `Self`, and the `type` aliases of a byte array or of
    /// such a type.
    fn secret_holding_types(text: &str) -> BTreeSet<String> {
        use slh_dsa_buffers::{first_top_level, ident_at, keyword_at, matching_close};
        let mut out = BTreeSet::new();
        for kw in ["struct", "enum"] {
            let mut from = 0usize;
            while let Some(p) = text[from..].find(kw) {
                let at = from.saturating_add(p);
                from = at.saturating_add(kw.len());
                if !keyword_at(text, at, kw) {
                    continue;
                }
                let rest = &text[from..];
                let name_at =
                    from.saturating_add(rest.len().saturating_sub(rest.trim_start().len()));
                let name = ident_at(text, name_at).to_string();
                let Some(open) = text[name_at..]
                    .find(['{', '(', ';'])
                    .map(|q| name_at.saturating_add(q))
                else {
                    continue;
                };
                let Some(close) = matching_close(text, open) else {
                    continue;
                };
                let body: String = text[open..close].split_whitespace().collect();
                if body.contains("[u8;") || names_ident(&body, "Self") {
                    out.insert(name);
                }
            }
        }
        let mut aliases = Vec::new();
        let mut from = 0usize;
        while let Some(p) = text[from..].find("type ") {
            let at = from.saturating_add(p);
            from = at.saturating_add(5);
            if !keyword_at(text, at, "type") {
                continue;
            }
            let name = ident_at(text, from).to_string();
            let Some(eq) = text[from..].find('=').map(|q| from.saturating_add(q)) else {
                continue;
            };
            let Some(end) = first_top_level(text, eq, b";") else {
                continue;
            };
            let body: String = text[eq..end].split_whitespace().collect();
            aliases.push((name, body));
        }
        for (name, body) in aliases {
            if body.contains("[u8;") || out.iter().any(|h| names_ident(&body, h)) {
                out.insert(name);
            }
        }
        out
    }

    /// Each public function and each method of each public trait of `src`,
    /// outside test items, whose return type is `Self`, a byte array or a
    /// type holding either, alone or inside `Result<…>`. The constructor
    /// `PrfHmac::prf_new` is exempt.
    fn kdf_secret_returns(src: &str) -> Result<Vec<String>, String> {
        use slh_dsa_buffers::{first_top_level, ident_at, keyword_at, matching_close};
        let text = rust_code(src)?;
        let holders = secret_holding_types(&text);
        let returns_secret = |ret: &str| {
            names_ident(ret, "Self")
                || ret.replace(' ', "").contains("[u8;")
                || holders.iter().any(|h| names_ident(ret, h))
        };
        let signature_after = |at: usize| -> Option<String> {
            let open = text[at..].find('(').map(|q| at.saturating_add(q))?;
            let close = matching_close(&text, open)?;
            let end = first_top_level(&text, close.saturating_add(1), b"{;")?;
            Some(text[close.saturating_add(1)..end].to_string())
        };
        let mut flagged = Vec::new();
        for (_, from) in pub_fn_sites(&text) {
            let name = ident_at(&text, from);
            if let Some(ret) = signature_after(from).as_deref().and_then(return_type)
                && returns_secret(&ret)
            {
                flagged.push(format!("{name} -> {ret}"));
            }
        }
        let mut from = 0usize;
        while let Some(p) = text[from..].find("pub trait ") {
            let at = from.saturating_add(p);
            from = at.saturating_add(10);
            if !keyword_at(&text, at, "pub") {
                continue;
            }
            let trait_name = ident_at(&text, from).to_string();
            let Some(open) = text[from..].find('{').map(|q| from.saturating_add(q)) else {
                continue;
            };
            let Some(close) = matching_close(&text, open) else {
                continue;
            };
            let body = &text[open..close];
            let mut f = 0usize;
            while let Some(q) = body[f..].find("fn ") {
                let m = f.saturating_add(q);
                f = m.saturating_add(3);
                if !keyword_at(body, m, "fn") {
                    continue;
                }
                let name = ident_at(body, f);
                if trait_name == "PrfHmac" && name == "prf_new" {
                    continue;
                }
                let abs = open.saturating_add(f);
                if let Some(ret) = signature_after(abs).as_deref().and_then(return_type)
                    && returns_secret(&ret)
                {
                    flagged.push(format!("{trait_name}::{name} -> {ret}"));
                }
            }
        }
        Ok(flagged)
    }

    /// ISC-328: no public function or public trait method of `oxicrypt-kdf`
    /// returns secret bytes by value or a type that holds them, the
    /// constructor of the hidden trait `PrfHmac` excepted, which returns the
    /// keyed HMAC.
    #[test]
    fn kdf_no_secret_by_value() {
        let flagged = kdf_secret_returns(&kdf_source()).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            flagged.is_empty(),
            "functions of {KDF_SRC} that return secret bytes by value:\n  {}",
            flagged.join("\n  ")
        );
    }

    #[test]
    fn the_kdf_secret_return_detector_catches_what_it_must() {
        const SRC: &str = "\
pub struct Hkdf<P, const L: usize> { prk: [u8; L], m: PhantomData<P> }
impl<P, const L: usize> Hkdf<P, L> {
    pub fn f() -> Result<Hkdf<P, L>, KdfError> { todo!() }
    pub fn g() -> [u8; L] { todo!() }
    pub fn h(out: &mut [u8]) -> Result<(), KdfError> { Ok(()) }
    pub const fn i() -> Prk { [0; 32] }
    pub unsafe fn j() -> Result<Wrapped<P, L>, KdfError> { todo!() }
    pub const fn k() -> Service { Service::HkdfSha256 }
}
pub type Prk = [u8; 32];
pub type Wrapped<P, const L: usize> = Hkdf<P, L>;
pub type Service = oxicrypt_module::Service;
pub trait Other<const L: usize> {
    fn prf_new(key: &[u8]) -> Result<Self, Error>;
    fn prf_finalize(self, out: &mut [u8; L]) -> Result<(), Error>;
}
pub trait PrfHmac<const L: usize>: Sized {
    fn prf_new(key: &[u8]) -> Result<Self, Error>;
    fn prf_finalize(&mut self) -> Result<[u8; L], Error>;
}
";
        let flagged = kdf_secret_returns(SRC).unwrap();
        assert_eq!(
            flagged,
            [
                "f -> Result<Hkdf<P, L>, KdfError>",
                "g -> [u8; L]",
                "i -> Prk",
                "j -> Result<Wrapped<P, L>, KdfError>",
                "Other::prf_new -> Result<Self, Error>",
                "PrfHmac::prf_finalize -> Result<[u8; L], Error>"
            ]
        );
    }

    /// The `prf_finalize` calls outside test items that do not write into a
    /// `Zeroizing` binding, and the offset of every call.
    fn kdf_unzeroized_finalizes(text: &str) -> (Vec<String>, Vec<usize>) {
        const CALL: &str = ".prf_finalize(";
        let mut bad = Vec::new();
        let mut sites = Vec::new();
        for (at, _) in text.match_indices(CALL) {
            sites.push(at);
            let open = at.saturating_add(CALL.len()).saturating_sub(1);
            let close = slh_dsa_buffers::matching_close(text, open).unwrap_or(open);
            let args = text[open..close].trim_start_matches('(').trim();
            let held = args.strip_prefix("&mut ").is_some_and(|binding| {
                [
                    format!("let mut {binding} = "),
                    format!("let mut {binding}:"),
                ]
                .iter()
                .filter_map(|decl| text[..at].rfind(decl.as_str()).map(|d| (d, decl.len())))
                .max()
                .is_some_and(|(d, len)| {
                    text[d.saturating_add(len)..].starts_with("Zeroizing::new(")
                })
            });
            if !held {
                let line = text[..at].matches('\n').count().saturating_add(1);
                bad.push(format!("line {line}: `prf_finalize({args})`"));
            }
        }
        (bad, sites)
    }

    /// The span of the body of each `fn <name>` in `text` with `name`
    /// ending in `_checked` or equal to `hkdf_expand_internal`.
    fn kdf_body_spans(text: &str) -> Vec<(String, usize, usize)> {
        use slh_dsa_buffers::{first_top_level, ident_at, keyword_at, matching_close};
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(p) = text[from..].find("fn ") {
            let at = from.saturating_add(p);
            from = at.saturating_add(3);
            if !keyword_at(text, at, "fn") {
                continue;
            }
            let name = ident_at(text, from);
            if !(name.ends_with("_checked") || name == "hkdf_expand_internal") {
                continue;
            }
            let Some(paren) = text[from..].find('(').map(|q| from.saturating_add(q)) else {
                continue;
            };
            let Some(close) = matching_close(text, paren) else {
                continue;
            };
            let Some(open) = first_top_level(text, close, b"{;") else {
                continue;
            };
            if text.as_bytes().get(open) != Some(&b'{') {
                continue;
            }
            if let Some(end) = matching_close(text, open) {
                out.push((name.to_string(), open, end));
            }
        }
        out
    }

    /// Every copy of a `Zeroizing` binding's value out of `Zeroizing` in
    /// `text`, and every `let` in `bodies` whose value is a dereference.
    fn kdf_plain_copies(text: &str, bodies: &[(String, usize, usize)]) -> Vec<String> {
        use slh_dsa_buffers::{first_top_level, ident_at, keyword_at};
        let line_of = |at: usize| text[..at].matches('\n').count().saturating_add(1);
        let mut held = BTreeSet::new();
        let mut from = 0usize;
        while let Some(p) = text[from..].find("let ") {
            let at = from.saturating_add(p);
            from = at.saturating_add(4);
            if !keyword_at(text, at, "let") {
                continue;
            }
            let rest = text[from..].strip_prefix("mut ").unwrap_or(&text[from..]);
            let name = ident_at(rest, 0);
            if !name.is_empty() && rest[name.len()..].starts_with(" = Zeroizing::new(") {
                held.insert(name.to_string());
            }
        }
        let mut copies = Vec::new();
        for (i, _) in text.match_indices('*') {
            let unary = text[..i]
                .trim_end()
                .ends_with(|c: char| !(c.is_alphanumeric() || c == '_' || c == ')' || c == ']'));
            let name_at = i.saturating_add(1);
            let name = ident_at(text, name_at);
            if !unary || !held.contains(name) {
                continue;
            }
            let after = text[name_at.saturating_add(name.len())..].trim_start();
            if after.starts_with('=') && !after.starts_with("==") {
                continue;
            }
            let start = text[..i]
                .rfind([';', '{', '}'])
                .map_or(0, |s| s.saturating_add(1));
            let stmt = text[start..i].trim();
            let enclosed = stmt.rfind("Zeroizing::new(").is_some_and(|z| {
                let inner = &stmt[z..];
                inner.matches('(').count() > inner.matches(')').count()
            });
            if !enclosed {
                copies.push(format!(
                    "line {}: `*{name}` copied out of `Zeroizing`",
                    line_of(i)
                ));
            }
        }
        for (body_name, open, close) in bodies {
            let body = &text[*open..*close];
            let mut from = 0usize;
            while let Some(p) = body[from..].find("let ") {
                let at = from.saturating_add(p);
                from = at.saturating_add(4);
                if !keyword_at(body, at, "let") {
                    continue;
                }
                let Some(end) = first_top_level(body, at, b";") else {
                    continue;
                };
                let stmt = &body[at..end];
                if let Some((_, value)) = stmt.split_once(" = ")
                    && value.trim_start().starts_with('*')
                {
                    copies.push(format!(
                        "line {}: `{stmt}` in `{body_name}` copies by dereference",
                        line_of(open.saturating_add(at))
                    ));
                }
            }
        }
        copies
    }

    /// What `kdf_intermediates_are_zeroizing` reports for `src`.
    fn kdf_zeroizing_errors(src: &str) -> Vec<String> {
        let text = match rust_code(src) {
            Ok(t) => t,
            Err(e) => return vec![e],
        };
        let (mut errors, sites) = kdf_unzeroized_finalizes(&text);
        if sites.len() < 9 {
            errors.push(format!(
                "{} `prf_finalize` calls found, fewer than the 9 expected",
                sites.len()
            ));
        }
        let bodies = kdf_body_spans(&text);
        for name in [
            "derive_checked",
            "extract_checked",
            "derive_with_counter_checked",
            "hkdf_expand_internal",
        ] {
            if !bodies.iter().any(|(n, _, _)| n == name) {
                errors.push(format!("no body named `{name}` found"));
            }
        }
        for (name, open, close) in &bodies {
            let n = sites.iter().filter(|s| open < *s && *s < close).count();
            if name != "expand_checked" && n == 0 {
                errors.push(format!("`{name}` makes no `prf_finalize` call"));
            }
        }
        errors.extend(kdf_plain_copies(&text, &bodies));
        errors
    }

    /// ISC-331: every PRF output and the HKDF PRK in `oxicrypt-kdf` live in
    /// `oxicrypt_zeroize::Zeroizing`.
    #[test]
    fn kdf_intermediates_are_zeroizing() {
        let errors = kdf_zeroizing_errors(&kdf_source());
        assert!(
            errors.is_empty(),
            "PRF outputs of {KDF_SRC} not held in `Zeroizing`:\n  {}",
            errors.join("\n  ")
        );
    }

    /// The body of `fn name`, generic or not, in `text`, without its braces,
    /// or `None`.
    fn named_fn_body<'a>(text: &'a str, name: &str) -> Option<&'a str> {
        use slh_dsa_buffers::{first_top_level, matching_close};
        let at = text
            .find(&format!("fn {name}("))
            .or_else(|| text.find(&format!("fn {name}<")))?;
        let paren = text[at..].find('(').map(|q| at.saturating_add(q))?;
        let close = matching_close(text, paren)?;
        let open = first_top_level(text, close, b"{")?;
        let end = matching_close(text, open)?;
        text.get(open.saturating_add(1)..end)
    }

    /// What `kdf_deprecated_pair_derives_nothing` reports for `src`: each of
    /// the two deprecated SHA-512 functions must call only its refusal,
    /// `deprecated_extract` or `deprecated_expand`, and each refusal must
    /// return `AlgorithmRestricted` and call no derivation body, no
    /// HKDF-Expand and no PRF. Neither function writes its output, `prk_out`
    /// or `okm`, and neither names `HmacSha512` other than as the type
    /// argument of the refusal call.
    fn kdf_deprecated_pair_errors(src: &str) -> Vec<String> {
        let text = match rust_code(src) {
            Ok(t) => t,
            Err(e) => return vec![e],
        };
        let derives = ["_checked(", "hkdf_expand_internal", "prf_"];
        // Each output write, matched with whitespace removed.
        let writes = |out: &str| -> Vec<String> {
            [
                "[",
                ".fill(",
                ".copy_from_slice(",
                ".clone_from_slice(",
                ".swap_with_slice(",
                ".as_mut_ptr(",
                ".iter_mut(",
                ".get_mut(",
                ".split_at_mut(",
            ]
            .iter()
            .map(|op| format!("{out}{op}"))
            .chain([
                format!("*{out}="),
                "ptr::write".to_string(),
                "copy_nonoverlapping".to_string(),
                "write_bytes".to_string(),
            ])
            .collect()
        };
        let output_errors = |fn_name: &str, body: &str, out: &str| -> Vec<String> {
            let squeezed: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let mut found: Vec<String> = writes(out)
                .into_iter()
                .filter(|w| squeezed.contains(w.as_str()))
                .map(|w| format!("`{fn_name}` writes its output: `{w}`"))
                .collect();
            if squeezed.contains("HmacSha512") {
                found.push(format!("`{fn_name}` names `HmacSha512`"));
            }
            found
        };
        let mut errors = Vec::new();
        for (name, refusal, out) in [
            (
                "hkdf_sha512_extract_deprecated",
                "deprecated_extract",
                "prk_out",
            ),
            ("hkdf_sha512_expand_deprecated", "deprecated_expand", "okm"),
        ] {
            match named_fn_body(&text, name) {
                None => errors.push(format!("no `fn {name}` found")),
                Some(body) if !body.contains(&format!("{refusal}::<")) => {
                    errors.push(format!("`{name}` does not call `{refusal}`"));
                }
                Some(body) => {
                    errors.extend(
                        derives
                            .iter()
                            .filter(|d| body.contains(**d))
                            .map(|d| format!("`{name}` calls `{d}`")),
                    );
                    // The refusal call's type argument names the PRF; it
                    // is cut before the `HmacSha512` search.
                    let call = format!("{refusal}::<");
                    let without_turbofish = body.find(&call).map_or_else(
                        || body.to_string(),
                        |at| {
                            let lt = at.saturating_add(call.len()).saturating_sub(1);
                            match slh_dsa_buffers::matching_close(body, lt) {
                                Some(gt) => format!(
                                    "{}{}",
                                    &body[..lt],
                                    body.get(gt.saturating_add(1)..).unwrap_or("")
                                ),
                                None => body.to_string(),
                            }
                        },
                    );
                    errors.extend(output_errors(name, &without_turbofish, out));
                }
            }
            match named_fn_body(&text, refusal) {
                None => errors.push(format!("no `fn {refusal}` found")),
                Some(body) => {
                    if !body.contains("Error::AlgorithmRestricted") {
                        errors.push(format!("`{refusal}` does not return `AlgorithmRestricted`"));
                    }
                    errors.extend(
                        derives
                            .iter()
                            .filter(|d| body.contains(**d))
                            .map(|d| format!("`{refusal}` calls `{d}`")),
                    );
                    errors.extend(output_errors(refusal, body, out));
                }
            }
        }
        errors
    }

    /// ISC-365: the deprecated SHA-512 extract and expand derive nothing.
    #[test]
    fn kdf_deprecated_pair_derives_nothing() {
        let errors = kdf_deprecated_pair_errors(&kdf_source());
        assert!(errors.is_empty(), "{KDF_SRC}:\n  {}", errors.join("\n  "));
    }

    /// Each KDF capability value `docs/cavp-mapping/kdf.md` states: the doc
    /// phrase, the function of `acvp-harness/src/handlers/caps.rs` that
    /// registers it, and the statements in that function's body that
    /// register it, each compared with whitespace removed.
    const KDF_CAPS_CLAIMS: [(&str, &str, &[&str]); 6] = [
        (
            "registers 1,000 to 10,000 iterations",
            "pub fn pbkdf_capability()",
            &["(\"iterationCount\", range_domain(1000, 10000, 1))"],
        ),
        (
            "passwords of 10 to 128 characters",
            "pub fn pbkdf_capability()",
            &["(\"passwordLen\", range_domain(10, 128, 1))"],
        ),
        (
            "registers counter mode with a 32-bit counter before the fixed data",
            "pub fn kbkdf_capability()",
            &["kbkdf_mode_fields(\"counter\", &[\"before fixed data\"], &[32])"],
        ),
        (
            "feedback and double pipeline each with `fixedDataOrder` `\"none\"` and \
             `counterLength` 0, the form the public `derive` functions compute, beside \
             `\"before fixed data\"` with 32",
            "pub fn kbkdf_capability()",
            &[
                "kbkdf_mode_fields(\"feedback\", &[\"none\", \"before fixed data\"], &[0, 32])",
                "kbkdf_mode_fields(\"double pipeline iteration\", \
                 &[\"none\", \"before fixed data\"], &[0, 32],)",
            ],
        ),
        (
            "beside `\"before fixed data\"` with 32",
            "fn kbkdf_mode_fields(",
            &[
                "(\"counterLength\", num_array(counter_lengths))",
                "(\"fixedDataOrder\", str_array(fixed_data_orders))",
            ],
        ),
        (
            "feedback registers `supportsEmptyIv` and `requiresEmptyIv` false",
            "pub fn kbkdf_capability()",
            &[
                "feedback.push((\"supportsEmptyIv\", JsonValue::Bool(false)))",
                "feedback.push((\"requiresEmptyIv\", JsonValue::Bool(false)))",
            ],
        ),
    ];

    /// The text of the function that opens with `signature`, up to the first
    /// line holding only `}`.
    fn caps_fn_body<'a>(src: &'a str, signature: &str) -> Option<&'a str> {
        let start = src.find(signature)?;
        let rest = src.get(start..)?;
        let end = rest.find("\n}\n")?;
        rest.get(..end)
    }

    /// The [`KDF_CAPS_CLAIMS`] missing from the doc (whitespace collapsed),
    /// and each registering statement not found exactly once in its
    /// function's body (whitespace removed).
    fn kdf_caps_claim_errors(doc: &str, caps: &str) -> Vec<String> {
        let flat = doc.split_whitespace().collect::<Vec<_>>().join(" ");
        let strip = |s: &str| s.split_whitespace().collect::<String>();
        let mut errors = Vec::new();
        for (phrase, signature, statements) in KDF_CAPS_CLAIMS {
            if !flat.contains(phrase) {
                errors.push(format!("docs/cavp-mapping/kdf.md lacks `{phrase}`"));
            }
            let Some(body) = caps_fn_body(caps, signature) else {
                errors.push(format!("caps.rs lacks `{signature}`"));
                continue;
            };
            let body = strip(body);
            for statement in statements {
                let count = body.matches(&strip(statement)).count();
                if count != 1 {
                    errors.push(format!(
                        "`{signature}` holds `{statement}` {count} times, for `{phrase}`"
                    ));
                }
            }
        }
        errors
    }

    /// `docs/cavp-mapping/kdf.md`, and the capability source: the file
    /// `$DOC_GUARD_CAPS_SOURCE` names, so that the check can be run against a
    /// changed copy as a control, or `acvp-harness/src/handlers/caps.rs`.
    fn kdf_caps_inputs() -> (String, String) {
        let root = repo_root();
        let doc = fs::read_to_string(root.join("docs/cavp-mapping/kdf.md")).expect("read kdf.md");
        let path = match std::env::var("DOC_GUARD_CAPS_SOURCE") {
            Ok(path) if !path.is_empty() => PathBuf::from(path),
            _ => root.join("acvp-harness/src/handlers/caps.rs"),
        };
        let caps =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        (doc, caps)
    }

    #[test]
    fn kdf_cavp_mapping_states_the_registered_caps() {
        let (doc, caps) = kdf_caps_inputs();
        let errors = kdf_caps_claim_errors(&doc, &caps);
        assert!(errors.is_empty(), "\n  {}", errors.join("\n  "));
    }

    #[test]
    fn the_kdf_caps_claim_check_catches_what_it_must() {
        let (doc, caps) = kdf_caps_inputs();
        assert!(kdf_caps_claim_errors(&doc, &caps).is_empty());
        let mutations = [
            ("range_domain(1000, 10000, 1)", "range_domain(1, 10000, 1)"),
            ("range_domain(10, 128, 1)", "range_domain(8, 128, 1)"),
            (
                "(\"supportsEmptyIv\", JsonValue::Bool(false))",
                "(\"supportsEmptyIv\", JsonValue::Bool(true))",
            ),
            (
                "kbkdf_mode_fields(\"feedback\", &[\"none\", \"before fixed data\"], &[0, 32])",
                "kbkdf_mode_fields(\"feedback\", &[\"before fixed data\"], &[32])",
            ),
            (
                "kbkdf_mode_fields(\"counter\", &[\"before fixed data\"], &[32])",
                "kbkdf_mode_fields(\"counter\", &[\"before fixed data\"], &[8])",
            ),
        ];
        for (from, to) in mutations {
            assert_eq!(caps.matches(from).count(), 1, "`{from}` occurs once");
            let changed = caps.replacen(from, to, 1);
            assert!(
                !kdf_caps_claim_errors(&doc, &changed).is_empty(),
                "the check passes caps.rs with `{to}`"
            );
        }
        let old_doc = doc.replacen("passwords of 10 to 128", "passwords of 8 to 128", 1);
        assert_eq!(kdf_caps_claim_errors(&old_doc, &caps).len(), 1);
    }

    #[test]
    fn the_kdf_deprecated_pair_check_catches_what_it_must() {
        const GOOD: &str = "\
pub fn hkdf_sha512_extract_deprecated(prk_out: &mut [u8; 64]) -> Result<(), KdfError> {
    deprecated_extract::<HmacSha512, 64>(salt, ikm, prk_out)
}
pub fn hkdf_sha512_expand_deprecated(okm: &mut [u8]) -> Result<(), KdfError> {
    deprecated_expand::<HmacSha512, 64>(prk, info, okm)
}
fn deprecated_extract<P: HkdfPrf<L>, const L: usize>(prk_out: &mut [u8; L]) -> Result<(), KdfError> {
    require_operational()?;
    Err(KdfError::Module(Error::AlgorithmRestricted { service: P::SERVICE }))
}
fn deprecated_expand<P: HkdfPrf<L>, const L: usize>(okm: &mut [u8]) -> Result<(), KdfError> {
    require_operational()?;
    Err(KdfError::Module(Error::AlgorithmRestricted { service: P::SERVICE }))
}
";
        assert!(kdf_deprecated_pair_errors(GOOD).is_empty());
        let derived = GOOD.replacen(
            "deprecated_extract::<HmacSha512, 64>(salt, ikm, prk_out)",
            "HkdfSha512::extract_checked(require_operational_for_output, salt, ikm, prk_out)",
            1,
        );
        let errors = kdf_deprecated_pair_errors(&derived);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors
                .first()
                .is_some_and(|e| e.contains("hkdf_sha512_extract_deprecated")),
            "{errors:?}"
        );
        let expanding = GOOD.replacen(
            "    require_operational()?;\n    Err(KdfError::Module(Error::AlgorithmRestricted { \
             service: P::SERVICE }))\n}\n",
            "    hkdf_expand_internal::<P, L>(prk, info, okm)\n}\n",
            2,
        );
        let errors = kdf_deprecated_pair_errors(&expanding);
        assert_eq!(errors.len(), 4, "{errors:?}");
        let call = "    deprecated_extract::<HmacSha512, 64>(salt, ikm, prk_out)\n";
        let expand_call = "    deprecated_expand::<HmacSha512, 64>(prk, info, okm)\n";
        let refusal_end =
            "    Err(KdfError::Module(Error::AlgorithmRestricted { service: P::SERVICE }))\n";
        assert_eq!(GOOD.matches(refusal_end).count(), 2);
        for (from, to, expected) in [
            (
                call,
                format!("    prk_out.fill(0);\n{call}"),
                "`hkdf_sha512_extract_deprecated` writes its output: `prk_out.fill(`",
            ),
            (
                call,
                format!("    prk_out [0] = 1;\n{call}"),
                "`hkdf_sha512_extract_deprecated` writes its output: `prk_out[`",
            ),
            (
                call,
                format!("    *prk_out = [1; 64];\n{call}"),
                "`hkdf_sha512_extract_deprecated` writes its output: `*prk_out=`",
            ),
            (
                expand_call,
                format!(
                    "    okm.copy_from_slice(&HmacSha512::new(prk).finalize());\n{expand_call}"
                ),
                "`hkdf_sha512_expand_deprecated` writes its output: `okm.copy_from_slice(`",
            ),
            (
                expand_call,
                format!("    let _ = HmacSha512::new(prk);\n{expand_call}"),
                "`hkdf_sha512_expand_deprecated` names `HmacSha512`",
            ),
            (
                refusal_end,
                format!(
                    "    unsafe {{ core::ptr::write(prk_out.as_ptr() as *mut u8, 1) }};\n{refusal_end}"
                ),
                "`deprecated_extract` writes its output: `ptr::write`",
            ),
            (
                refusal_end,
                format!(
                    "    unsafe {{ core::ptr::copy_nonoverlapping(src, prk_out as *mut _, 1) }};\n{refusal_end}"
                ),
                "`deprecated_extract` writes its output: `copy_nonoverlapping`",
            ),
        ] {
            let changed = GOOD.replacen(from, &to, 1);
            assert_ne!(changed, GOOD, "the fixture changed for {expected:?}");
            let errors = kdf_deprecated_pair_errors(&changed);
            assert!(
                errors.iter().any(|e| e == expected),
                "expected {expected:?}, got {errors:?}"
            );
        }
    }

    #[test]
    fn the_kdf_zeroizing_check_catches_what_it_must() {
        const HELD: &str = "\
fn derive_checked() {
    let mut prk = Zeroizing::new([0u8; L]);
    mac.prf_finalize(&mut prk)?;
    let mut t = Zeroizing::new([0u8; L]);
    mac.prf_finalize(&mut t)?;
}
";
        const PLAIN: &str = "\
fn derive_checked() {
    let mut block = Zeroizing::new([0u8; L]);
    let mut block = [0u8; L];
    mac.prf_finalize(&mut block)?;
}
";
        const NONE: &str = "fn derive_checked() { let x = 1; }\n";
        const COPIED: &str = "\
fn derive_checked() {
    let mut u_prev = Zeroizing::new([0u8; L]);
    let mut xor_fold = Zeroizing::new(*u_prev);
    let mut fold = *u_prev;
    mac.prf_finalize(&mut u_prev)?;
    let same = *u_prev == *u_prev;
}
fn extract_checked(prk: &[u8; L]) {
    let p = *prk;
    let q = 2 * prk.len();
}
";
        let text = rust_code(HELD).unwrap();
        assert!(kdf_unzeroized_finalizes(&text).0.is_empty());
        assert_eq!(kdf_unzeroized_finalizes(&text).1.len(), 2);
        assert!(kdf_plain_copies(&text, &kdf_body_spans(&text)).is_empty());

        let text = rust_code(COPIED).unwrap();
        let copies = kdf_plain_copies(&text, &kdf_body_spans(&text));
        assert_eq!(copies.len(), 6, "{copies:#?}");
        assert!(
            copies.iter().any(|c| c.starts_with("line 4: `*u_prev`")),
            "{copies:#?}"
        );
        assert!(
            copies.iter().any(|c| c.contains("`let p = *prk`")),
            "{copies:#?}"
        );

        let text = rust_code(PLAIN).unwrap();
        assert_eq!(kdf_unzeroized_finalizes(&text).0.len(), 1);

        let errors = kdf_zeroizing_errors(NONE);
        assert!(
            errors.iter().any(|e| e.contains("0 `prf_finalize` calls")),
            "{errors:?}"
        );
    }

    /// The parameter reader on a receiver, a nested bracket and a `->`, and
    /// the limits [`public_fns`] states.
    #[test]
    fn the_public_function_reader_has_the_limits_it_states() {
        assert_eq!(
            parameter_names("&self, f: fn(u8, u8) -> u8, g: [u8; 2], mut h: Vec<(u8, u8)>"),
            ["self", "f", "g", "h"]
        );
        let limits = "macro_rules! make { ($n:ident) => { pub fn $n() {} } }\n\
                      make!(generated);\n\
                      #[cfg(feature = \"x\")]\n\
                      pub fn gated() {}\n\
                      pub fn bounded<F: Fn(u8) -> u8>(g: F) {}\n";
        let read = public_fns(limits).unwrap();
        assert!(!read.iter().any(|(n, _)| n == "generated"), "{read:?}");
        assert!(read.iter().any(|(n, _)| n == "gated"), "{read:?}");
        assert!(
            read.iter()
                .any(|(n, params)| n == "bounded" && params.is_empty()),
            "{read:?}"
        );
    }

    #[test]
    fn the_public_function_reader_catches_what_it_must() {
        const GOOD: &str = "\
/// pub fn in_a_doc_comment(label: &[u8]) {}
pub fn tls12_key_expansion<P: Tls12Prf<L>, const L: usize>(
    master_secret: &[u8; 48],
    mut key_block_out: &mut [u8],
) -> Result<(), Error> { let s = \"pub fn in_a_string()\"; Ok(()) }
pub fn tls13_derive_secret(secret: &[u8], label: &[u8]) {}
fn tls12_prf_internal(secret: &[u8], label: &[u8]) {}
pub(crate) fn helper() {}
pub const KATS: &[u8] = &[];
pub trait Tls12Prf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    /// The service.
    const SERVICE: Service;
}
pub trait Tls13Prf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    const SERVICE: Service;
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    pub fn only_in_tests() {}
}
#[cfg(test)]
thread_local! { pub static ONLY_IN_TESTS: fn() = || {}; }
";
        let expected = ["tls12_key_expansion", "tls13_derive_secret"];
        let fns = public_fns(GOOD).unwrap();
        assert_eq!(fns.len(), 2, "{fns:?}");
        assert_eq!(fns[0].1, ["master_secret", "key_block_out"]);
        assert_eq!(
            tls_kdf_surface_errors(GOOD, &expected),
            Vec::<String>::new()
        );

        let reject = |src: &str, needle: &str| {
            let errors = tls_kdf_surface_errors(src, &expected);
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected an error containing {needle:?}, got {errors:?}"
            );
        };
        reject(
            &format!("{GOOD}pub fn tls12_prf(secret: &[u8], label: &[u8], out: &mut [u8]) {{}}"),
            "`tls12_prf` is public",
        );
        reject(
            &format!("{GOOD}pub fn tls12_prf(secret: &[u8], label: &[u8]) {{}}"),
            "`tls12_prf` takes a parameter `label`",
        );
        reject(
            &GOOD.replace("master_secret: &[u8; 48]", "tls_label: &[u8]"),
            "takes a parameter `tls_label`",
        );
        reject(
            &format!("{GOOD}pub const fn tls12_master_secret() {{}}"),
            "`tls12_master_secret` is public",
        );
        reject(
            &format!("{GOOD}pub unsafe extern \"C\" fn exported() {{}}"),
            "`exported` is public",
        );
        reject(
            &format!("{GOOD}mod inner {{ pub fn tls13_derive_secret() {{}} }}"),
            "defined 2 times",
        );
        reject(
            &GOOD.replace("pub fn tls13_derive_secret", "fn tls13_derive_secret"),
            "`tls13_derive_secret` is not a public function",
        );
        reject(
            &format!(
                "{GOOD}struct S {{ #[cfg(test)] probe: u8 }}\n\
                 pub fn tls12_prf(secret: &[u8], label: &[u8]) {{}}\n"
            ),
            "does not stand on an item",
        );
        reject(
            &GOOD.replace(
                "    const SERVICE: Service;\n}\npub trait Tls13Prf",
                "    const SERVICE: Service;\n    fn prf(s: &[u8], label: &[u8]) {}\n}\n\
                 pub trait Tls13Prf",
            ),
            "`pub trait Tls12Prf` holds",
        );
        reject(
            &format!("{GOOD}pub const F: fn(&[u8], &[u8], &mut [u8]) = tls12_prf_internal;\n"),
            "`F` is a public function pointer",
        );
        reject(
            &format!("{GOOD}pub static G: Option<unsafe fn (&[u8])> = None;\n"),
            "`G` is a public function pointer",
        );
        reject(
            &GOOD.replace("pub trait Tls13Prf", "pub trait Other"),
            "0 declarations of `pub trait Tls13Prf`",
        );
        reject("", "no public function found");
    }

    /// Every `impl … Trait<N> for Type` in `src` outside items under
    /// `#[cfg(test)]`: `N`, the last path segment of `Type`, and the body.
    /// Read from the text, with the limits [`public_fns`] states, and `Err`
    /// as it is.
    fn trait_impls(src: &str, trait_name: &str) -> Result<Vec<(String, String, String)>, String> {
        use slh_dsa_buffers::{first_top_level, keyword_at, matching_close};
        let text = rust_code(src)?;
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(p) = text[from..].find("impl") {
            let at = from.saturating_add(p);
            from = at.saturating_add(4);
            if !keyword_at(&text, at, "impl") {
                continue;
            }
            let Some(open) = first_top_level(&text, at, b"{;") else {
                continue;
            };
            if text.as_bytes()[open] != b'{' {
                continue;
            }
            let header = text[from..open]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let Some((trait_part, ty)) = header.split_once(" for ") else {
                continue;
            };
            let trait_part = trait_part.trim();
            let trait_part = if trait_part.starts_with('<') {
                let Some(close) = matching_close(trait_part, 0) else {
                    continue;
                };
                trait_part[close.saturating_add(1)..].trim()
            } else {
                trait_part
            };
            let Some((path, arg)) = trait_part.split_once('<') else {
                continue;
            };
            if path.rsplit("::").next() != Some(trait_name) {
                continue;
            }
            let ty = ty.split(" where ").next().unwrap_or(ty).trim();
            let end = matching_close(&text, open).unwrap_or(text.len().saturating_sub(1));
            out.push((
                arg.trim_end_matches('>').trim().to_string(),
                ty.rsplit("::").next().unwrap_or(ty).to_string(),
                text[open..=end].to_string(),
            ));
        }
        Ok(out)
    }

    /// [`tls_impl_errors`] over the implementations [`trait_impls`] reads
    /// from `src`, or the reason it could not read them.
    fn tls_impl_errors_in(
        src: &str,
        trait_name: &str,
        expected: &[(String, &str, &str)],
    ) -> Vec<String> {
        match trait_impls(src, trait_name) {
            Ok(impls) => tls_impl_errors(&impls, trait_name, expected),
            Err(e) => vec![e],
        }
    }

    /// What is wrong with the implementations of `trait_name` against the
    /// expected `(N, type, service)` triples: a count that differs, an
    /// implementation for a type or length not expected, a body that does
    /// not name `Service::<service>`, and an expected triple not implemented
    /// exactly once.
    fn tls_impl_errors(
        impls: &[(String, String, String)],
        trait_name: &str,
        expected: &[(String, &str, &str)],
    ) -> Vec<String> {
        let mut errors = Vec::new();
        if impls.len() != expected.len() {
            errors.push(format!(
                "{} implementations of `{trait_name}`, expected {}",
                impls.len(),
                expected.len()
            ));
        }
        for (len, ty, body) in impls {
            match expected.iter().find(|(l, t, _)| l == len && t == ty) {
                None => errors.push(format!(
                    "`impl {trait_name}<{len}> for {ty}` is not a hash the PRD names"
                )),
                Some((_, _, id)) if !names_ident(body, &format!("Service::{id}")) => {
                    errors.push(format!(
                        "`impl {trait_name}<{len}> for {ty}` does not name `Service::{id}`"
                    ));
                }
                Some(_) => {}
            }
        }
        for (len, ty, _) in expected {
            let n = impls.iter().filter(|(l, t, _)| l == len && t == ty).count();
            if n != 1 {
                errors.push(format!(
                    "`impl {trait_name}<{len}> for {ty}` appears {n} times, expected once"
                ));
            }
        }
        errors
    }

    /// The `(N, type, service)` triples the TLS `version` trait must be
    /// implemented for.
    fn expected_tls_impls(version: &str) -> Vec<(String, &'static str, &'static str)> {
        TLS_SERVICES
            .iter()
            .filter(|s| s.version == version)
            .map(|s| (s.len.to_string(), s.hmac, s.id))
            .collect()
    }

    #[test]
    fn tls_kdf_hash_bounds() {
        let src = read_source_dir(TLS_KDF_SRC);
        for (trait_name, version, count) in [("Tls12Prf", "12", 3), ("Tls13Prf", "13", 2)] {
            let expected = expected_tls_impls(version);
            assert_eq!(expected.len(), count, "the table of TLS {version} hashes");
            let errors = tls_impl_errors_in(&src, trait_name, &expected);
            assert!(
                errors.is_empty(),
                "{TLS_KDF_SRC}:\n  {}",
                errors.join("\n  ")
            );
        }
    }

    #[test]
    fn the_hash_bound_reader_catches_what_it_must() {
        const GOOD: &str = "\
/// impl Tls12Prf<32> for InADocComment { const SERVICE: Service = Service::Tls12KdfSha256; }
impl sealed::Sealed for oxicrypt_hmac::HmacSha256 {}
impl Tls12Prf<32> for oxicrypt_hmac::HmacSha256 {
    const SERVICE: Service = Service::Tls12KdfSha256;
}
impl crate::Tls12Prf<48> for HmacSha384 {
    const SERVICE: Service = Service::Tls12KdfSha384;
}
impl Tls13Prf<32> for oxicrypt_hmac::HmacSha256 {
    const SERVICE: Service = Service::Tls13KdfSha256;
}
#[cfg(test)]
mod tests {
    impl<const L: usize> Tls12Prf<L> for FailingPrf { const SERVICE: Service = Service::Tls12KdfSha256; }
}
";
        let expected: Vec<(String, &str, &str)> = vec![
            ("32".to_string(), "HmacSha256", "Tls12KdfSha256"),
            ("48".to_string(), "HmacSha384", "Tls12KdfSha384"),
        ];
        let impls = trait_impls(GOOD, "Tls12Prf").unwrap();
        assert_eq!(impls.len(), 2, "{impls:?}");
        assert!(tls_impl_errors(&impls, "Tls12Prf", &expected).is_empty());

        let reject = |src: &str, needle: &str| {
            let errors = tls_impl_errors_in(src, "Tls12Prf", &expected);
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected an error containing {needle:?}, got {errors:?}"
            );
        };
        reject(
            &format!(
                "{GOOD}impl Tls12Prf<20> for oxicrypt_hmac::HmacSha1 {{ \
                 const SERVICE: Service = Service::Tls12KdfSha256; }}"
            ),
            "for HmacSha1` is not a hash the PRD names",
        );
        reject(
            &format!(
                "{GOOD}struct S {{ #[cfg(test)] probe: u8 }}\n\
                 impl Tls12Prf<20> for oxicrypt_hmac::HmacSha1 {{ \
                 const SERVICE: Service = Service::Tls12KdfSha256; }}"
            ),
            "does not stand on an item",
        );
        reject(
            &format!(
                "{GOOD}impl<T: PrfHmac<32>> Tls12Prf<32> for T {{ \
                 const SERVICE: Service = Service::Tls12KdfSha256; }}"
            ),
            "for T` is not a hash the PRD names",
        );
        reject(
            &GOOD.replacen("Service::Tls12KdfSha384", "Service::Tls12KdfSha256", 1),
            "does not name `Service::Tls12KdfSha384`",
        );
        reject(
            &GOOD.replace("impl crate::Tls12Prf<48>", "impl crate::Other<48>"),
            "1 implementations of `Tls12Prf`, expected 2",
        );
        reject(
            &format!(
                "{GOOD}impl Tls12Prf<32> for HmacSha256 {{ \
                 const SERVICE: Service = Service::Tls12KdfSha256; }}"
            ),
            "appears 2 times",
        );
    }

    /// One bullet of a C function's `Returns` list: the result codes it
    /// names, in order, and a phrase of its condition as the header states
    /// it.
    type ReturnsRow = (Vec<(&'static str, u32)>, String);

    /// The bullets each TLS 1.2 C function's header contract must have, in
    /// order, as `tls_contracts_name_every_code` checks them against the
    /// header: the pointers, the overlap, not operational on entry, the
    /// profile, the length checks of `lengths`, each a code and a phrase of
    /// its condition, and leaving the operational state.
    fn tls12_returns(lengths: &[((&'static str, u32), &str)]) -> Vec<ReturnsRow> {
        let mut rows = vec![
            (
                vec![("NullPointer", 10), ("InvalidInput", 5)],
                "in parameter order".to_string(),
            ),
            (vec![("InvalidInput", 5)], "shares a byte with".to_string()),
            (
                vec![("NotOperational", 1)],
                "the module is not operational".to_string(),
            ),
            (
                vec![("AlgorithmRestricted", 6)],
                "the active profile does not admit".to_string(),
            ),
        ];
        rows.extend(
            lengths
                .iter()
                .map(|&(code, condition)| (vec![code], condition.to_string())),
        );
        rows.push((
            vec![("NotOperational", 1)],
            "leaves the operational state".to_string(),
        ));
        rows
    }

    /// The bullets each TLS 1.3 C function's header contract must have, in
    /// order, as `tls_contracts_name_every_code` checks them against the
    /// header, for hash length `h`: the pointers, the overlap, not
    /// operational on entry, the profile, a secret shorter than `h`, the
    /// label and context, then for Derive-Secret an output of other than `h`
    /// bytes and for HKDF-Expand-Label an empty output and one over
    /// `max`, and last a failed derivation or leaving the operational state.
    fn tls13_returns(derive_secret: bool, h: usize, max: &str) -> Vec<ReturnsRow> {
        let mut rows = vec![
            (
                vec![("NullPointer", 10), ("InvalidInput", 5)],
                "in parameter order".to_string(),
            ),
            (
                vec![("InvalidInput", 5)],
                "`out` shares a byte with the secret, the label or the".to_string(),
            ),
            (
                vec![("NotOperational", 1)],
                "the module is not operational".to_string(),
            ),
            (
                vec![("AlgorithmRestricted", 6)],
                "the active profile does not admit".to_string(),
            ),
            (
                vec![("InvalidInput", 5)],
                format!("`secret_len` is below {h}"),
            ),
            (vec![("InvalidInput", 5)], "the label is empty".to_string()),
        ];
        if derive_secret {
            rows.push((
                vec![("InvalidInput", 5)],
                format!("`out_len` is not {h}, `Hash.length`, 0 included"),
            ));
        } else {
            rows.push((vec![("InvalidInput", 5)], "`out_len` is 0.".to_string()));
            rows.push((
                vec![("OutputTooLong", 12)],
                format!("`out_len` exceeds {max}"),
            ));
        }
        rows.push((
            vec![("NotOperational", 1)],
            "the derivation fails, or the module leaves the operational state during the \
             derivation or before the output is copied; `out` then holds zeros for its \
             `out_len` bytes."
                .to_string(),
        ));
        rows
    }

    /// What one C function's header contract must state.
    #[derive(Debug)]
    struct CContract {
        name: String,
        returns: Vec<ReturnsRow>,
        service: &'static str,
        /// Phrases of its `Buffers:` paragraph, each a buffer and its size.
        sizes: Vec<String>,
        /// The sentence saying every refusal before the last leaves the
        /// output untouched, where the contract has one.
        untouched: Option<String>,
    }

    /// The ten TLS C functions with the `Returns` bullets each must have,
    /// the service it is gated on, the size of each buffer and the sentence
    /// on untouched output.
    fn tls_c_contracts() -> Vec<CContract> {
        let untouched = |out: &str| {
            Some(format!(
                "Every refusal before the last leaves `{out}` untouched."
            ))
        };
        let mut table = Vec::new();
        for s in &TLS_SERVICES {
            let (suffix, service) = (s.suffix, s.printed);
            if s.version == "12" {
                table.push(CContract {
                    name: format!("oxi_tls12_extended_master_secret_{suffix}"),
                    returns: tls12_returns(&[(
                        ("InvalidInput", 5),
                        "`pre_master_secret_len` is below 14",
                    )]),
                    service,
                    untouched: untouched("master_secret_out"),
                    sizes: vec![
                        "`pre_master_secret`, `pre_master_secret_len` readable bytes, at least 14"
                            .to_string(),
                        format!("`session_hash`, {} readable bytes", s.len),
                        "`master_secret_out`, 48 writable bytes".to_string(),
                    ],
                });
                table.push(CContract {
                    name: format!("oxi_tls12_key_expansion_{suffix}"),
                    returns: tls12_returns(&[
                        (("InvalidInput", 5), "`key_block_len` is 0"),
                        (("OutputTooLong", 12), "`key_block_len` exceeds 256."),
                    ]),
                    service,
                    untouched: untouched("key_block_out"),
                    sizes: vec![
                        "`master_secret`, 48 readable bytes".to_string(),
                        "`server_random` and `client_random`, 32 readable bytes each".to_string(),
                        "`key_block_out`, `key_block_len` writable bytes, 1 to 256".to_string(),
                    ],
                });
            } else {
                let h = s.len;
                let max = if h == 32 { "8,160" } else { "12,240" };
                let secret = format!("`secret_ptr`, `secret_len` readable bytes, at least {h}");
                table.push(CContract {
                    name: format!("oxi_tls13_hkdf_expand_label_{suffix}"),
                    returns: tls13_returns(false, h, max),
                    service,
                    sizes: vec![
                        secret.clone(),
                        format!("`out`, `out_len` writable bytes, 1 to {max}"),
                    ],
                    untouched: untouched("out"),
                });
                table.push(CContract {
                    name: format!("oxi_tls13_derive_secret_{suffix}"),
                    returns: tls13_returns(true, h, max),
                    service,
                    sizes: vec![
                        secret,
                        format!(
                            "`transcript_hash_ptr`, `transcript_hash_len` readable bytes, \
                             exactly {h}"
                        ),
                        format!("`out`, `out_len` writable bytes, exactly {h}"),
                    ],
                    untouched: untouched("out"),
                });
            }
        }
        table
    }

    /// The comment written immediately above the one declaration
    /// `int name(` in `header`, and that declaration's parameter list.
    fn header_contract<'a>(header: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
        let decl = format!("\nint {name}(");
        let mut hits = header.match_indices(&decl);
        let (at, _) = hits.next()?;
        if hits.next().is_some() {
            return None;
        }
        let before = header[..at].trim_end().strip_suffix("*/")?;
        let start = before.rfind("/*")?;
        let comment = &before[start.saturating_add(2)..];
        let params_start = at.saturating_add(decl.len());
        let params_end = params_start.saturating_add(header[params_start..].find(')')?);
        Some((comment, &header[params_start..params_end]))
    }

    /// The paragraph of `comment` that starts at `marker`, its whitespace
    /// collapsed.
    fn contract_paragraph(comment: &str, marker: &str) -> Option<String> {
        let at = comment.find(marker)?;
        let rest = &comment[at..];
        let para = rest.split("\n\n").next().unwrap_or(rest);
        Some(para.split_whitespace().collect::<Vec<_>>().join(" "))
    }

    /// The bullets of the `Returns` paragraph of `comment`, each with its
    /// whitespace collapsed: a bullet starts at a line whose text starts
    /// with `- ` and runs to the next.
    fn returns_bullets(comment: &str) -> Vec<String> {
        let Some(at) = comment.find("Returns") else {
            return Vec::new();
        };
        let rest = &comment[at..];
        let para = rest.split("\n\n").next().unwrap_or(rest);
        let mut bullets: Vec<String> = Vec::new();
        for line in para.lines().skip(1) {
            let t = line.trim();
            if let Some(start) = t.strip_prefix("- ") {
                bullets.push(start.to_string());
            } else if let Some(last) = bullets.last_mut() {
                last.push(' ');
                last.push_str(t);
            }
        }
        bullets
            .iter()
            .map(|b| b.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect()
    }

    /// The `` `Name = n` `` result codes of `text` in order, `Ok = 0` left
    /// out.
    fn named_codes(text: &str) -> Vec<(String, u32)> {
        text.split('`')
            .skip(1)
            .step_by(2)
            .filter_map(|span| {
                let (name, value) = span.split_once(" = ")?;
                let named = name.starts_with(|c: char| c.is_ascii_uppercase())
                    && name.chars().all(|c| c.is_ascii_alphanumeric());
                let value: u32 = value.parse().ok()?;
                (named && name != "Ok").then(|| (name.to_string(), value))
            })
            .collect()
    }

    /// What a header contract fails to state against its table entry.
    fn c_contract_errors(header: &str, entry: &CContract, services: &[&str]) -> Vec<String> {
        let name = &entry.name;
        let Some((comment, params)) = header_contract(header, name) else {
            return vec![format!(
                "`{name}`: no single declaration with a contract above it"
            )];
        };
        let mut errors = Vec::new();
        let flat = comment.split_whitespace().collect::<Vec<_>>().join(" ");
        if !flat.contains(&format!("Gated on the service `{}`", entry.service)) {
            errors.push(format!(
                "`{name}`: does not say it is gated on `{}`",
                entry.service
            ));
        }
        for other in services.iter().filter(|s| **s != entry.service) {
            if flat.contains(&format!("`{other}`")) {
                errors.push(format!("`{name}`: names the service `{other}`"));
            }
        }
        if !flat.contains("Returns `Ok = 0` on success, otherwise the first of, in this order:") {
            errors.push(format!(
                "`{name}`: does not say it returns `Ok = 0` on success"
            ));
        }
        let bullets = returns_bullets(comment);
        if bullets.len() != entry.returns.len() {
            errors.push(format!(
                "`{name}`: `Returns` has {} bullets, the table has {}",
                bullets.len(),
                entry.returns.len()
            ));
        }
        for (i, ((codes, condition), bullet)) in entry.returns.iter().zip(&bullets).enumerate() {
            let want: Vec<(String, u32)> =
                codes.iter().map(|(n, v)| ((*n).to_string(), *v)).collect();
            let got = named_codes(bullet);
            if got != want || !bullet.contains(condition.as_str()) {
                errors.push(format!(
                    "`{name}`: `Returns` bullet {} names {got:?}, the table says {want:?} \
                     when {condition:?}: {bullet:?}",
                    i.saturating_add(1)
                ));
            }
        }
        if let Some(sentence) = &entry.untouched
            && !flat.contains(sentence.as_str())
        {
            errors.push(format!("`{name}`: does not say {sentence:?}"));
        }
        let buffers = contract_paragraph(comment, "Buffers:").unwrap_or_default();
        let pointers: Vec<&str> = params
            .split(',')
            .filter(|p| p.contains('*'))
            .filter_map(|p| p.split(['*', ' ', '\n']).rfind(|t| !t.is_empty()))
            .collect();
        if pointers.is_empty() {
            errors.push(format!(
                "`{name}`: the declaration has no pointer parameter"
            ));
        }
        for pointer in pointers {
            if !buffers.contains(&format!("`{pointer}`")) {
                errors.push(format!("`{name}`: `Buffers:` does not state `{pointer}`"));
            }
        }
        for size in &entry.sizes {
            if !buffers.contains(size.as_str()) {
                errors.push(format!("`{name}`: `Buffers:` does not state {size:?}"));
            }
        }
        errors
    }

    /// Each TLS contract entry refuses the header with one of its codes,
    /// conditions or sentences made wrong: every changed phrase fails
    /// exactly the functions whose contract states it.
    #[test]
    fn tls_contracts_refuse_a_wrong_contract() {
        let header = read_source(FFI_HEADER);
        let table = tls_c_contracts();
        let services: Vec<&str> = TLS_SERVICES.iter().map(|s| s.printed).collect();
        let suffixed = |prefix: &str, suffixes: &[&str]| -> BTreeSet<String> {
            suffixes.iter().map(|s| format!("{prefix}{s}")).collect()
        };
        let all3 = ["sha256", "sha384", "sha512"];
        let tls13 = ["sha256", "sha384"];
        let expand = suffixed("oxi_tls13_hkdf_expand_label_", &tls13);
        let derive = suffixed("oxi_tls13_derive_secret_", &tls13);
        let both13: BTreeSet<String> = expand.union(&derive).cloned().collect();
        let cases = [
            (
                "`OutputTooLong = 12`: `key_block_len` exceeds 256.",
                "`InvalidInput = 5`: `key_block_len` exceeds 256.",
                suffixed("oxi_tls12_key_expansion_", &all3),
            ),
            (
                "`pre_master_secret_len` is below 14",
                "`pre_master_secret_len` is 0",
                suffixed("oxi_tls12_extended_master_secret_", &all3),
            ),
            (
                "`OutputTooLong = 12`: `out_len` exceeds",
                "`InvalidInput = 5`: `out_len` exceeds",
                expand.clone(),
            ),
            ("`out_len` is not", "`out_len` is never", derive.clone()),
            (
                "`out` shares a byte with the secret",
                "`out` overlaps the secret",
                both13.clone(),
            ),
            (
                "`secret_len` is below",
                "`secret_len` is short",
                both13.clone(),
            ),
            (
                "Every refusal before the last leaves `out` untouched.",
                "Every refusal leaves `out` zeroized.",
                both13.clone(),
            ),
            ("the derivation fails, or the module", "the module", both13),
        ];
        for (from, to, want) in cases {
            let wrong = header.replace(from, to);
            assert_ne!(wrong, header, "{from:?} is not in {FFI_HEADER}");
            let failing: BTreeSet<String> = table
                .iter()
                .filter(|entry| !c_contract_errors(&wrong, entry, &services).is_empty())
                .map(|entry| entry.name.clone())
                .collect();
            assert_eq!(failing, want, "with {from:?} made {to:?}");
        }
    }

    #[test]
    fn tls_contracts_name_every_code() {
        let header = read_source(FFI_HEADER);
        let table = tls_c_contracts();
        assert_eq!(table.len(), 10, "six TLS 1.2 and four TLS 1.3 functions");
        for entry in &table {
            assert!(
                entry
                    .returns
                    .iter()
                    .any(|(codes, _)| codes.contains(&("NullPointer", 10))),
                "`{}` must return `NullPointer = 10`",
                entry.name
            );
        }
        let services: Vec<&str> = TLS_SERVICES.iter().map(|s| s.printed).collect();
        let errors: Vec<String> = table
            .iter()
            .flat_map(|entry| c_contract_errors(&header, entry, &services))
            .collect();
        assert!(
            errors.is_empty(),
            "{FFI_HEADER}:\n  {}",
            errors.join("\n  ")
        );

        let declared: BTreeSet<&str> = header
            .lines()
            .filter_map(|l| l.strip_prefix("int ")?.split('(').next())
            .filter(|n| n.starts_with("oxi_tls1"))
            .collect();
        let tabled: BTreeSet<&str> = table.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(declared, tabled, "the TLS functions the header declares");

        let result_codes = code_only(&read_source("crates/oxicrypt-ffi/src/error.rs"));
        let codes: BTreeSet<(&str, u32)> = table
            .iter()
            .flat_map(|entry| {
                entry
                    .returns
                    .iter()
                    .flat_map(|(codes, _)| codes.iter().copied())
            })
            .collect();
        for (code, value) in codes {
            assert!(
                result_codes
                    .lines()
                    .any(|l| l.trim() == format!("{code} = {value},")),
                "`OxiResult` has no `{code} = {value}`"
            );
        }
        let module = read_source("crates/oxicrypt-module/src/lib.rs");
        for s in &TLS_SERVICES {
            assert_eq!(
                module_service(&module, s.id).map(|(_, printed)| printed),
                Some(s.printed.to_string()),
                "the printed name of `Service::{}`",
                s.id
            );
        }
    }

    /// The bullets each KDF C function's header contract must have, in
    /// order, as `kdf_contracts_name_every_code` checks them against the
    /// header: the pointers, the overlap, not operational on entry, the
    /// profile, one `InvalidInput = 5` bullet per input check in `checks`, the
    /// output over its maximum, and leaving the operational state.
    fn kdf_returns(
        out: &str,
        inputs: &str,
        checks: &[&str],
        out_len: &str,
        max: &str,
    ) -> Vec<ReturnsRow> {
        let mut rows = vec![
            (
                vec![("NullPointer", 10), ("InvalidInput", 5)],
                "in parameter order".to_string(),
            ),
            (
                vec![("InvalidInput", 5)],
                format!("`{out}` shares a byte with {inputs}."),
            ),
            (
                vec![("NotOperational", 1)],
                "the module is not operational".to_string(),
            ),
            (
                vec![("AlgorithmRestricted", 6)],
                "the active profile does not admit".to_string(),
            ),
        ];
        rows.extend(
            checks
                .iter()
                .map(|check| (vec![("InvalidInput", 5)], (*check).to_string())),
        );
        rows.push((
            vec![("OutputTooLong", 12)],
            format!("`{out_len}` exceeds {max}."),
        ));
        rows.push((
            vec![("NotOperational", 1)],
            format!(
                "the derivation fails, or the module leaves the operational state during the \
                 derivation or before the output is copied; `{out}` then holds zeros for its \
                 `{out_len}` bytes."
            ),
        ));
        rows
    }

    /// One hash of the KDF C functions: the suffix, `H`, the HKDF maximum
    /// output as the header writes it, the identifier and printed name of
    /// the HKDF, PBKDF2 and SP 800-108 services, and those of the service the
    /// HKDF-Extract and HKDF-Expand functions are gated on.
    struct KdfHash {
        suffix: &'static str,
        len: usize,
        hkdf_max: &'static str,
        services: [(&'static str, &'static str); 3],
        extract_expand: (&'static str, &'static str),
    }

    const KDF_HASHES: [KdfHash; 3] = [
        KdfHash {
            suffix: "sha256",
            len: 32,
            hkdf_max: "8,160",
            services: [
                ("HkdfSha256", "HKDF-SHA-256"),
                ("Pbkdf2HmacSha256", "PBKDF2-HMAC-SHA-256"),
                ("KbkdfHmacSha256", "KBKDF-HMAC-SHA-256"),
            ],
            extract_expand: ("Tls13KdfSha256", "TLS 1.3 KDF (HMAC-SHA-256)"),
        },
        KdfHash {
            suffix: "sha384",
            len: 48,
            hkdf_max: "12,240",
            services: [
                ("HkdfSha384", "HKDF-SHA-384"),
                ("Pbkdf2HmacSha384", "PBKDF2-HMAC-SHA-384"),
                ("KbkdfHmacSha384", "KBKDF-HMAC-SHA-384"),
            ],
            extract_expand: ("Tls13KdfSha384", "TLS 1.3 KDF (HMAC-SHA-384)"),
        },
        KdfHash {
            suffix: "sha512",
            len: 64,
            hkdf_max: "16,320",
            services: [
                ("HkdfSha512", "HKDF-SHA-512"),
                ("Pbkdf2HmacSha512", "PBKDF2-HMAC-SHA-512"),
                ("KbkdfHmacSha512", "KBKDF-HMAC-SHA-512"),
            ],
            extract_expand: ("HkdfSha512", "HKDF-SHA-512"),
        },
    ];

    /// The bullets of an HKDF-Extract (`expand_len` `None`) or HKDF-Expand
    /// (`Some` of its length parameter and maximum) header contract, in order: the
    /// pointers, the output `out` sharing a byte with `inputs`, not
    /// operational on entry, the profile, for extract an empty input keying
    /// material, for expand an empty output and then the output over its
    /// maximum, and leaving the operational state.
    fn extract_expand_returns(
        out: &str,
        inputs: &str,
        expand_len: Option<(&str, &str)>,
    ) -> Vec<ReturnsRow> {
        let mut rows = vec![
            (
                vec![("NullPointer", 10), ("InvalidInput", 5)],
                "in parameter order".to_string(),
            ),
            (
                vec![("InvalidInput", 5)],
                format!("`{out}` shares a byte with {inputs}."),
            ),
            (
                vec![("NotOperational", 1)],
                "the module is not operational".to_string(),
            ),
            (
                vec![("AlgorithmRestricted", 6)],
                "the active profile does not admit".to_string(),
            ),
        ];
        match expand_len {
            Some((len, max)) => {
                rows.push((vec![("InvalidInput", 5)], format!("`{len}` is 0.")));
                rows.push((
                    vec![("OutputTooLong", 12)],
                    format!("`{len}` exceeds {max}."),
                ));
            }
            None => rows.push((vec![("InvalidInput", 5)], "`ikm_len` is 0.".to_string())),
        }
        rows.push((
            vec![("NotOperational", 1)],
            "leaves the operational state".to_string(),
        ));
        rows
    }

    /// The one-call HKDF, PBKDF2 and SP 800-108 C functions and the HKDF
    /// extract and expand functions over SHA-256 and SHA-384, with the
    /// `Returns` bullets each must have, the service it is gated on, the size of each buffer and the
    /// sentence on untouched output.
    #[allow(clippy::too_many_lines, reason = "one table entry per function")]
    fn kdf_c_contracts() -> Vec<CContract> {
        let untouched = |out: &str| {
            Some(format!(
                "Every refusal before the last leaves `{out}` untouched."
            ))
        };
        let kbkdf_sizes = |iv: Option<usize>| {
            let mut sizes = vec![
                "`key`, `key_len` readable bytes, at least 14".to_string(),
                "`label`, `label_len` readable bytes, with no 0x00 byte".to_string(),
                "`context`, `context_len` readable bytes".to_string(),
                "`out`, `out_len` writable bytes, 1 to 16,320".to_string(),
            ];
            if let Some(len) = iv {
                sizes.push(format!("`iv`, `iv_len` readable bytes, exactly {len}"));
            }
            sizes
        };
        let mut table = Vec::new();
        for h in &KDF_HASHES {
            let [(_, hkdf), (_, pbkdf2), (_, kbkdf)] = h.services;
            table.push(CContract {
                name: format!("oxi_hkdf_{}", h.suffix),
                returns: kdf_returns(
                    "okm_out",
                    "`salt`, `ikm` or `info`",
                    &["`ikm_len` is 0", "`okm_len` is 0"],
                    "okm_len",
                    h.hkdf_max,
                ),
                service: hkdf,
                sizes: vec![
                    "`salt`, `salt_len` readable bytes, any length".to_string(),
                    "`ikm`, `ikm_len` readable bytes, at least 1".to_string(),
                    "`info`, `info_len` readable bytes".to_string(),
                    format!("`okm_out`, `okm_len` writable bytes, 1 to {}", h.hkdf_max),
                    format!("default salt of {} zero bytes", h.len),
                ],
                untouched: untouched("okm_out"),
            });
            table.push(CContract {
                name: format!("oxi_pbkdf2_hmac_{}", h.suffix),
                returns: kdf_returns(
                    "key_out",
                    "`password` or `salt`",
                    &[
                        "`password_len` is below 10",
                        "`salt_len` is below 16",
                        "`iterations` is below 1,000",
                        "`key_len` is below 14",
                    ],
                    "key_len",
                    "16,320",
                ),
                service: pbkdf2,
                sizes: vec![
                    "`password`, `password_len` readable bytes, at least 10".to_string(),
                    "`salt`, `salt_len` readable bytes, at least 16".to_string(),
                    "`key_out`, `key_len` writable bytes, 14 to 16,320".to_string(),
                    "`iterations` is at least 1,000".to_string(),
                ],
                untouched: untouched("key_out"),
            });
            let label_checks = [
                "`key_len` is below 14",
                "`label` contains a 0x00 byte",
                "`out_len` is 0",
            ];
            for mode in ["counter", "double_pipeline"] {
                table.push(CContract {
                    name: format!("oxi_kbkdf_{mode}_hmac_{}", h.suffix),
                    returns: kdf_returns(
                        "out",
                        "`key`, `label` or `context`",
                        &label_checks,
                        "out_len",
                        "16,320",
                    ),
                    service: kbkdf,
                    sizes: kbkdf_sizes(None),
                    untouched: untouched("out"),
                });
            }
            let iv_check = format!("`iv_len` is not {}", h.len);
            table.push(CContract {
                name: format!("oxi_kbkdf_feedback_hmac_{}", h.suffix),
                returns: kdf_returns(
                    "out",
                    "`key`, `iv`, `label` or `context`",
                    &[label_checks[0], &iv_check, label_checks[1], label_checks[2]],
                    "out_len",
                    "16,320",
                ),
                service: kbkdf,
                sizes: kbkdf_sizes(Some(h.len)),
                untouched: untouched("out"),
            });
            let (_, extract_expand) = h.extract_expand;
            // The deprecated SHA-512 pair derives nothing; its contract is
            // `deprecated_sha512_contract_errors`'s.
            if !extract_expand.starts_with("TLS 1.3") {
                continue;
            }
            table.push(CContract {
                name: format!("oxi_hkdf_{}_extract", h.suffix),
                returns: extract_expand_returns("prk_out", "`salt_ptr` or `ikm_ptr`", None),
                service: extract_expand,
                sizes: vec![
                    format!("default salt of {} zero bytes", h.len),
                    format!("`prk_out`, {} writable bytes", h.len),
                ],
                untouched: untouched("prk_out"),
            });
            table.push(CContract {
                name: format!("oxi_hkdf_{}_expand", h.suffix),
                returns: extract_expand_returns(
                    "okm_out",
                    "`prk_ptr` or `info_ptr`",
                    Some(("okm_len", h.hkdf_max)),
                ),
                service: extract_expand,
                sizes: vec![
                    format!("`prk_ptr`, {} readable bytes", h.len),
                    format!("`okm_out`, `okm_len` writable bytes, 1 to {}", h.hkdf_max),
                ],
                untouched: untouched("okm_out"),
            });
        }
        table
    }

    /// What the contract of an HKDF-Extract or HKDF-Expand function over
    /// SHA-256 or SHA-384 fails to state beyond its table entry: that it is
    /// for the TLS 1.3 key schedule only, that every CNSA profile refuses
    /// it, and the one-call HKDF to call under a CNSA profile,
    /// `oxi_hkdf_sha384`, the only one-call HKDF every CNSA profile admits.
    fn tls13_restriction_errors(header: &str, name: &str) -> Vec<String> {
        let Some((comment, _)) = header_contract(header, name) else {
            return vec![format!("`{name}`: no contract")];
        };
        let flat = comment.split_whitespace().collect::<Vec<_>>().join(" ");
        [
            "for the TLS 1.3 key schedule only",
            "which every CNSA profile refuses",
            "[`oxi_hkdf_sha384`]",
        ]
        .iter()
        .filter(|phrase| !flat.contains(**phrase))
        .map(|phrase| format!("`{name}`: does not say {phrase:?}"))
        .collect()
    }

    /// The deprecated SHA-512 extract and expand, each with its output.
    const DEPRECATED_SHA512: [(&str, &str); 2] = [
        ("oxi_hkdf_sha512_extract", "prk_out"),
        ("oxi_hkdf_sha512_expand", "okm_out"),
    ];

    /// Whether `flat`, a contract with its whitespace collapsed, names a
    /// success result. `named_codes` leaves `Ok = 0` out, so this looks
    /// directly: outside one "and never `Ok = 0`", written with or without
    /// backticks, any `Ok` as a word, any `= 0` not followed by a digit and
    /// any `` `0` ``, backticked or not, counts.
    ///
    /// The functions it reads never succeed, so their contracts state what
    /// they return without the vocabulary of success. A contract for them
    /// must not use, in any case or sentence, the words success, successful,
    /// successfully, succeed, succeeds or succeeded, nor "return 0" or
    /// "returns 0" not followed by a digit. This holds even where the
    /// sentence denies it, as in "never succeeds": describe the refusal
    /// instead, by the result it returns.
    fn names_success(flat: &str) -> bool {
        let rest = ["and never `Ok = 0`", "and never Ok = 0"]
            .iter()
            .find(|allowed| flat.contains(**allowed))
            .map_or_else(|| flat.to_string(), |allowed| flat.replacen(allowed, "", 1));
        let ident = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let ok_word = rest.match_indices("Ok").any(|(at, _)| {
            !ident(rest[..at].chars().next_back())
                && !ident(rest[at.saturating_add(2)..].chars().next())
        });
        let zero = rest
            .match_indices("= 0")
            .any(|(at, _)| !rest[at.saturating_add(3)..].starts_with(|c: char| c.is_ascii_digit()));
        let lower = rest.to_lowercase();
        let success_word = lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| {
                [
                    "success",
                    "successful",
                    "successfully",
                    "succeed",
                    "succeeds",
                    "succeeded",
                ]
                .contains(&word)
            });
        let returns_zero = ["return 0", "returns 0"].iter().any(|phrase| {
            lower.match_indices(phrase).any(|(at, _)| {
                !ident(lower[..at].chars().next_back())
                    && !lower[at.saturating_add(phrase.len())..]
                        .starts_with(|c: char| c.is_ascii_digit())
            })
        });
        ok_word || zero || rest.contains("`0`") || success_word || returns_zero
    }

    #[test]
    fn names_success_reads_every_spelling() {
        for promise in [
            "On valid inputs, Ok = 0.",
            "returns Ok.",
            "returns `Ok`.",
            "result = 0 on success.",
            "`Ok = 0`",
            "returns `0`.",
            "(Ok)",
        ] {
            assert!(names_success(promise), "{promise:?}");
        }
        for clean in [
            "Returns the first of, in this order, and never `Ok = 0`:",
            "Returns the first of, in this order, and never Ok = 0:",
            "`NotOperational = 1`; `NullPointer = 10`; Okay; Token; `SIZE_MAX / 2`; = 05",
        ] {
            assert!(!names_success(clean), "{clean:?}");
        }
        assert!(names_success(
            "and never `Ok = 0`: - `AlgorithmRestricted = 6`, or Ok = 0."
        ));
    }

    #[test]
    fn names_success_reads_a_promise_in_prose() {
        for promise in [
            "returns 0 on success.",
            "Returns 0 once the derivation completes.",
            "and never `Ok = 0`: or return 0.",
            "The call succeeds on valid inputs.",
            "a Successful derivation fills `okm_out`.",
        ] {
            assert!(names_success(promise), "{promise:?}");
        }
        for clean in [
            "Returns the first of, in this order, and never `Ok = 0`:",
            "returns 05; returns 10; return 012",
        ] {
            assert!(!names_success(clean), "{clean:?}");
        }
    }

    #[test]
    fn names_success_rejects_the_words_in_any_sentence() {
        for promise in [
            "returns 0 on success.",
            "Returns 0 when it succeeds.",
            "It never fails. It returns 0.",
            "If no error occurs, it returns 0 on success.",
            "This function never succeeds.",
            "This function does not return 0.",
            "It returns no success.",
        ] {
            assert!(names_success(promise), "{promise:?}");
        }
        for clean in ["successive calls", "the succeeding bullet"] {
            assert!(!names_success(clean), "{clean:?}");
        }
    }

    /// What the header contract of a deprecated SHA-512 function, whose
    /// output is `out`, fails to state (ISC-365): that it derives nothing
    /// and returns `AlgorithmRestricted = 6` under every profile, never
    /// `Ok = 0`; its four `Returns` bullets, the pointers, the overlap, not
    /// operational and `AlgorithmRestricted = 6`; and that every result
    /// leaves `out` untouched. It names no service it is gated on.
    fn deprecated_sha512_contract_errors(header: &str, name: &str, out: &str) -> Vec<String> {
        let Some((comment, _)) = header_contract(header, name) else {
            return vec![format!("`{name}`: no contract")];
        };
        let flat = comment.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut errors: Vec<String> = [
            "which derives nothing and returns `AlgorithmRestricted = 6` under every profile"
                .to_string(),
            "Returns the first of, in this order, and never `Ok = 0`:".to_string(),
            format!("Every result leaves `{out}` untouched and allocates nothing."),
        ]
        .into_iter()
        .filter(|phrase| !flat.contains(phrase.as_str()))
        .map(|phrase| format!("`{name}`: does not say {phrase:?}"))
        .collect();
        if flat.contains("Gated on the service") {
            errors.push(format!("`{name}`: names a service it is gated on"));
        }
        if names_success(&flat) {
            errors.push(format!("`{name}`: names `Ok = 0` as a result"));
        }
        let want: Vec<Vec<(String, u32)>> = [
            &[("NullPointer", 10), ("InvalidInput", 5)][..],
            &[("InvalidInput", 5)],
            &[("NotOperational", 1)],
            &[("AlgorithmRestricted", 6)],
        ]
        .iter()
        .map(|codes| codes.iter().map(|(n, v)| ((*n).to_string(), *v)).collect())
        .collect();
        let got: Vec<Vec<(String, u32)>> = returns_bullets(comment)
            .iter()
            .map(|b| named_codes(b))
            .collect();
        if got != want {
            errors.push(format!(
                "`{name}`: `Returns` bullets name {got:?}, expected {want:?}"
            ));
        }
        errors
    }

    #[test]
    fn the_deprecated_sha512_contract_check_catches_what_it_must() {
        let header = read_source(FFI_HEADER);
        for (name, out) in DEPRECATED_SHA512 {
            assert!(deprecated_sha512_contract_errors(&header, name, out).is_empty());
        }
        let mutations = [
            ("which derives nothing", "which derives"),
            (
                "- `AlgorithmRestricted = 6`, under every profile.",
                "- `InvalidInput = 5`.",
            ),
            ("and never `Ok = 0`:", ":"),
            ("Every result leaves", "Every refusal leaves"),
        ];
        for (from, to) in mutations {
            assert!(header.contains(from), "`{from}` is in the header");
            let changed = header.replace(from, to);
            assert!(
                !deprecated_sha512_contract_errors(&changed, "oxi_hkdf_sha512_extract", "prk_out")
                    .is_empty(),
                "the check passes a header with `{to}`"
            );
        }
        let returns_success = header.replacen(
            "- `AlgorithmRestricted = 6`, under every profile.",
            "- `AlgorithmRestricted = 6`, under every profile.\n - `OutputTooLong = 12`.",
            1,
        );
        assert_eq!(
            deprecated_sha512_contract_errors(
                &returns_success,
                "oxi_hkdf_sha512_extract",
                "prk_out"
            )
            .len(),
            1
        );
        for (name, out) in DEPRECATED_SHA512 {
            for promise in [
                ", or `Ok = 0` once the derivation completes",
                ", or `Ok` when the module is operational",
                ", or `0` on success",
                ". On valid inputs, Ok = 0",
                ", or Ok",
                ", or a result = 0 on success",
                ", and returns 0 on success",
            ] {
                let at = header
                    .find(&format!("int {name}("))
                    .expect("the declaration");
                let (head, tail) = header.split_at(at);
                let bullet = "- `AlgorithmRestricted = 6`, under every profile";
                let head = head.rsplit_once(bullet).map_or_else(
                    || panic!("`{name}` has the bullet"),
                    |(before, after)| format!("{before}{bullet}{promise}{after}"),
                );
                let changed = format!("{head}{tail}");
                assert_eq!(
                    deprecated_sha512_contract_errors(&changed, name, out),
                    vec![format!("`{name}`: names `Ok = 0` as a result")],
                    "the check passes `{name}` promising {promise:?}"
                );
            }
        }
    }

    #[test]
    fn kdf_contracts_name_every_code() {
        let header = read_source(FFI_HEADER);
        let table = kdf_c_contracts();
        assert_eq!(
            table.len(),
            19,
            "three hashes of five functions, and extract and expand over two"
        );
        let mut services: Vec<&str> = KDF_HASHES
            .iter()
            .flat_map(|h| h.services.iter().map(|(_, printed)| *printed))
            .collect();
        assert_eq!(services.len(), 9, "three services per hash");
        services.extend(
            KDF_HASHES
                .iter()
                .map(|h| h.extract_expand.1)
                .filter(|s| s.starts_with("TLS 1.3")),
        );
        assert_eq!(services.len(), 11, "and the two TLS 1.3 KDF services");
        let tls13: Vec<String> = ["sha256", "sha384"]
            .iter()
            .flat_map(|h| ["extract", "expand"].map(|f| format!("oxi_hkdf_{h}_{f}")))
            .collect();
        assert_eq!(tls13.len(), 4);
        let errors: Vec<String> = table
            .iter()
            .flat_map(|entry| c_contract_errors(&header, entry, &services))
            .chain(
                tls13
                    .iter()
                    .flat_map(|name| tls13_restriction_errors(&header, name)),
            )
            .chain(
                DEPRECATED_SHA512
                    .iter()
                    .flat_map(|(name, out)| deprecated_sha512_contract_errors(&header, name, out)),
            )
            .collect();
        assert!(
            errors.is_empty(),
            "{FFI_HEADER}:\n  {}",
            errors.join("\n  ")
        );

        let declared: BTreeSet<&str> = header
            .lines()
            .filter_map(|l| l.strip_prefix("int ")?.split('(').next())
            .filter(|n| {
                n.starts_with("oxi_pbkdf2_")
                    || n.starts_with("oxi_kbkdf_")
                    || n.starts_with("oxi_hkdf_")
            })
            .collect();
        let tabled: BTreeSet<&str> = table
            .iter()
            .map(|c| c.name.as_str())
            .chain(DEPRECATED_SHA512.iter().map(|(name, _)| *name))
            .collect();
        assert_eq!(declared, tabled, "the KDF functions the header declares");

        let module = read_source("crates/oxicrypt-module/src/lib.rs");
        for h in &KDF_HASHES {
            for (id, printed) in h.services.iter().chain([&h.extract_expand]) {
                assert_eq!(
                    module_service(&module, id).map(|(_, name)| name),
                    Some(printed.to_string()),
                    "the printed name of `Service::{id}`"
                );
            }
        }
    }

    /// The sentence every PBKDF2 contract carries, after FIPS 140-3 IG D.N:
    /// "keys derived from passwords, as shown in SP 800-132, may only be
    /// used in storage applications."
    const PBKDF2_STORAGE_ONLY: &str =
        "Keys derived from passwords are for storage applications only.";

    const PBKDF2_IMPL: &str = "impl<P: Pbkdf2Prf<L>, const L: usize> Pbkdf2<P, L> {";

    /// The `///` rustdoc written immediately above the first line whose text
    /// starts with `item`, searching from the first line that contains
    /// `after`, its whitespace collapsed; attribute lines between the two
    /// are skipped.
    fn rustdoc_above(src: &str, after: &str, item: &str) -> Option<String> {
        let lines: Vec<&str> = src.lines().collect();
        let from = lines.iter().position(|l| l.contains(after))?;
        let at = from.saturating_add(
            lines
                .get(from..)?
                .iter()
                .position(|l| l.trim().starts_with(item))?,
        );
        let mut doc: Vec<&str> = lines[..at]
            .iter()
            .rev()
            .skip_while(|l| l.trim().starts_with("#["))
            .map_while(|l| l.trim().strip_prefix("///"))
            .collect();
        doc.reverse();
        (!doc.is_empty()).then(|| {
            doc.join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
    }

    const MODULE_IMPL: &str = "impl Module {";

    /// The text of the `impl` block of `src` whose header is `header`, from
    /// the header to its closing brace, or `None`. Braces in comments and
    /// literals are not counted.
    fn impl_block<'a>(src: &'a str, header: &str) -> Option<&'a str> {
        use slh_dsa_buffers::{blank_comments_and_literals, matching_close};
        let blanked = blank_comments_and_literals(src);
        let at = blanked.find(header)?;
        let open = blanked[at..].find('{').map(|q| at.saturating_add(q))?;
        let close = matching_close(&blanked, open)?;
        src.get(at..=close)
    }

    /// The PBKDF2 contracts, of `kdf` (`oxicrypt-kdf`), `header` (the C
    /// header) and `ops` (`oxicrypt`'s `Module`), that do not state
    /// [`PBKDF2_STORAGE_ONLY`]. `Pbkdf2::derive` is read inside the
    /// `Pbkdf2` impl and the `Module` methods inside `impl Module`.
    fn pbkdf2_storage_only_errors(kdf: &str, header: &str, ops: &str) -> Vec<String> {
        let pbkdf2_impl = impl_block(kdf, PBKDF2_IMPL).unwrap_or("");
        let module_impl = impl_block(ops, MODULE_IMPL).unwrap_or("");
        let hashes = ["sha256", "sha384", "sha512"];
        let mut sites: Vec<(String, Option<String>)> = vec![
            (
                "`Pbkdf2`".to_string(),
                rustdoc_above(kdf, "pub struct Pbkdf2<", "pub struct Pbkdf2<"),
            ),
            (
                "`Pbkdf2::derive`".to_string(),
                rustdoc_above(pbkdf2_impl, PBKDF2_IMPL, "pub fn derive("),
            ),
        ];
        for h in hashes {
            let name = format!("oxi_pbkdf2_hmac_{h}");
            let flat = header_contract(header, &name)
                .map(|(c, _)| c.split_whitespace().collect::<Vec<_>>().join(" "));
            sites.push((format!("`{name}`"), flat));
        }
        for h in hashes {
            let item = format!("pub fn pbkdf2_hmac_{h}(");
            sites.push((
                format!("`Module::pbkdf2_hmac_{h}`"),
                rustdoc_above(module_impl, MODULE_IMPL, &item),
            ));
        }
        sites
            .into_iter()
            .filter_map(|(site, doc)| match doc {
                None => Some(format!("{site}: no contract found")),
                Some(d) if !d.contains(PBKDF2_STORAGE_ONLY) => {
                    Some(format!("{site}: does not state {PBKDF2_STORAGE_ONLY:?}"))
                }
                Some(_) => None,
            })
            .collect()
    }

    /// ISC-368: the eight PBKDF2 contracts, two in `oxicrypt-kdf`, three in
    /// the C header and three on `oxicrypt`'s `Module`, state that keys
    /// derived from passwords are for storage applications only.
    #[test]
    fn pbkdf2_storage_only_everywhere() {
        let kdf = read_source("crates/oxicrypt-kdf/src/lib.rs");
        let header = read_source(FFI_HEADER);
        let ops = read_source("oxicrypt/src/ops.rs");
        let errors = pbkdf2_storage_only_errors(&kdf, &header, &ops);
        assert!(
            errors.is_empty(),
            "PBKDF2 storage-only statement:\n  {}",
            errors.join("\n  ")
        );
    }

    /// Control for `pbkdf2_storage_only_everywhere`: a copy of the
    /// `oxicrypt-kdf` source without the sentence in `Pbkdf2::derive`'s
    /// rustdoc fails the check, by name.
    #[test]
    fn the_pbkdf2_storage_only_check_catches_what_it_must() {
        let kdf = read_source("crates/oxicrypt-kdf/src/lib.rs");
        let header = read_source(FFI_HEADER);
        let ops = read_source("oxicrypt/src/ops.rs");
        let at = kdf.find(PBKDF2_IMPL).expect("the `Pbkdf2` impl");
        let sentence = format!("    /// {PBKDF2_STORAGE_ONLY}\n    ///\n");
        let (head, tail) = kdf.split_at(at);
        assert!(
            tail.contains(&sentence),
            "`Pbkdf2::derive` states the sentence"
        );
        let removed = format!("{head}{}", tail.replacen(&sentence, "", 1));
        assert_eq!(
            pbkdf2_storage_only_errors(&removed, &header, &ops),
            vec![format!(
                "`Pbkdf2::derive`: does not state {PBKDF2_STORAGE_ONLY:?}"
            )]
        );
    }

    /// Control for `pbkdf2_storage_only_everywhere`: a `pbkdf2_hmac_sha256`
    /// in another impl, written above `impl Module` and carrying the
    /// sentence, does not stand in for `Module::pbkdf2_hmac_sha256`, whose
    /// rustdoc lacks it.
    #[test]
    fn the_pbkdf2_storage_only_check_reads_impl_module_only() {
        let kdf = read_source("crates/oxicrypt-kdf/src/lib.rs");
        let header = read_source(FFI_HEADER);
        let ops = read_source("oxicrypt/src/ops.rs");
        assert!(pbkdf2_storage_only_errors(&kdf, &header, &ops).is_empty());
        let module_sentence = "over `iterations` iterations. Keys\n    /// derived from passwords are for storage applications only.";
        let sha256_doc = format!(
            "PBKDF2 with HMAC-SHA-256 (SP 800-132 §5.3): the master key of `len`\n    /// bytes from `password` and `salt` {module_sentence}"
        );
        assert_eq!(ops.matches(&sha256_doc).count(), 1, "the sha256 rustdoc");
        let decoy = format!(
            "impl Decoy {{\n    /// {PBKDF2_STORAGE_ONLY}\n    pub fn pbkdf2_hmac_sha256(\n    ) {{}}\n}}\n\n{MODULE_IMPL}"
        );
        let changed = ops
            .replacen(
                &sha256_doc,
                &sha256_doc.replace(module_sentence, "over `iterations` iterations."),
                1,
            )
            .replacen(MODULE_IMPL, &decoy, 1);
        assert_eq!(
            pbkdf2_storage_only_errors(&kdf, &header, &changed),
            vec![format!(
                "`Module::pbkdf2_hmac_sha256`: does not state {PBKDF2_STORAGE_ONLY:?}"
            )]
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one fixture and each variant it must reject"
    )]
    fn the_contract_reader_catches_what_it_must() {
        const GOOD: &str = "\
int other(void);

/*
 Derives.

 Buffers: `a`, 32 readable bytes; `out`, 48 writable bytes.

 Gated on the service `TLS 1.2 KDF (HMAC-SHA-256)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `a` is NULL;
   `InvalidInput = 5` when it wraps.
 - `NotOperational = 1`: the module is not operational.
 - `InvalidInput = 5`: `len` is 0.
 - `NotOperational = 1`: the module leaves the operational state.

 Every refusal before the last leaves `out` untouched.

 # Safety

 `a` must point to 32 readable bytes.
 */
int oxi_f(const uint8_t *a,
          uint8_t *out);
";
        let entry = CContract {
            name: "oxi_f".to_string(),
            returns: vec![
                (
                    vec![("NullPointer", 10), ("InvalidInput", 5)],
                    "in parameter order".to_string(),
                ),
                (
                    vec![("NotOperational", 1)],
                    "the module is not operational".to_string(),
                ),
                (vec![("InvalidInput", 5)], "`len` is 0".to_string()),
                (
                    vec![("NotOperational", 1)],
                    "leaves the operational state".to_string(),
                ),
            ],
            service: "TLS 1.2 KDF (HMAC-SHA-256)",
            sizes: vec!["`a`, 32 readable bytes".to_string()],
            untouched: Some("Every refusal before the last leaves `out` untouched.".to_string()),
        };
        let services = ["TLS 1.2 KDF (HMAC-SHA-256)", "TLS 1.2 KDF (HMAC-SHA-384)"];
        assert_eq!(
            c_contract_errors(GOOD, &entry, &services),
            Vec::<String>::new()
        );

        let reject = |header: &str, needle: &str| {
            let errors = c_contract_errors(header, &entry, &services);
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected an error containing {needle:?}, got {errors:?}"
            );
        };
        reject(
            &GOOD.replace("`NullPointer = 10` when `a` is NULL;", ""),
            "bullet 1 names",
        );
        reject(
            &GOOD.replace(
                "`NotOperational = 1`: the module is not",
                "`AlgorithmRestricted = 6`: the module is not",
            ),
            "bullet 2 names",
        );
        reject(
            &GOOD
                .replace(
                    "`NotOperational = 1`: the module is not operational.",
                    "SWAP",
                )
                .replace(
                    "`NotOperational = 1`: the module leaves the operational state.",
                    "`NotOperational = 1`: the module is not operational.",
                )
                .replace(
                    "SWAP",
                    "`NotOperational = 1`: the module leaves the operational state.",
                ),
            "bullet 2 names",
        );
        reject(
            &GOOD.replace(" - `InvalidInput = 5`: `len` is 0.\n", ""),
            "`Returns` has 3 bullets, the table has 4",
        );
        reject(
            &GOOD.replace(
                " Every refusal before the last leaves `out` untouched.\n",
                "",
            ),
            "does not say \"Every refusal before the last",
        );
        reject(
            &GOOD.replace("Gated on the service `TLS 1.2 KDF (HMAC-SHA-256)`.", ""),
            "does not say it is gated",
        );
        reject(
            &GOOD.replace(
                "HMAC-SHA-256)`.",
                "HMAC-SHA-256)`, or `TLS 1.2 KDF (HMAC-SHA-384)`.",
            ),
            "names the service `TLS 1.2 KDF (HMAC-SHA-384)`",
        );
        reject(
            &GOOD.replace("; `out`, 48 writable bytes", ""),
            "does not state `out`",
        );
        reject(
            &GOOD.replace("`a`, 32 readable bytes", "`a`, readable bytes"),
            "does not state \"`a`, 32 readable bytes\"",
        );
        reject(
            &GOOD.replace("int oxi_f(", "int oxi_g("),
            "no single declaration",
        );
        reject(
            &format!("{GOOD}\n/* again */\nint oxi_f(void);\n"),
            "no single declaration",
        );
        reject(
            &GOOD.replace(" */\nint oxi_f", "\nint oxi_f"),
            "no single declaration",
        );
    }

    // ----- the Security Policy's TLS statements (ISC-308) -----

    /// The text of the section whose heading line starts with `heading`
    /// (`"### 4.2 "`), up to the next heading of the same or a higher level.
    fn policy_section<'a>(policy: &'a str, heading: &str) -> Option<&'a str> {
        let level = heading.chars().take_while(|c| *c == '#').count();
        let mut offset = 0usize;
        let mut start = None;
        for line in policy.split_inclusive('\n') {
            let hashes = line.chars().take_while(|c| *c == '#').count();
            match start {
                Some(s) if hashes > 0 && hashes <= level && line[hashes..].starts_with(' ') => {
                    return Some(&policy[s..offset]);
                }
                None if line.starts_with(heading) => start = Some(offset),
                _ => {}
            }
            offset = offset.saturating_add(line.len());
        }
        start.map(|s| &policy[s..])
    }

    /// The cells of every table row in `text`, separator rows left out. A
    /// `|` inside a cell splits it.
    fn table_rows(text: &str) -> Vec<Vec<String>> {
        text.lines()
            .filter(|l| l.starts_with('|'))
            .map(|l| {
                l.trim()
                    .trim_matches('|')
                    .split('|')
                    .map(|c| c.trim().to_string())
                    .collect::<Vec<_>>()
            })
            .filter(|cells| {
                !cells
                    .iter()
                    .all(|c| c.chars().all(|ch| ch == '-' || ch == ':'))
            })
            .collect()
    }

    /// The sentences of each paragraph of `text`, whitespace collapsed. A
    /// sentence ends at `. ` before an upper-case letter, a backtick or `*`,
    /// so `Rev. 1` and `§4.2.2` do not end one.
    fn sentences(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        for para in text.split("\n\n") {
            let flat = para.split_whitespace().collect::<Vec<_>>().join(" ");
            let mut start = 0usize;
            for (i, _) in flat.match_indices(". ") {
                let next = flat[i.saturating_add(2)..].chars().next();
                if next.is_some_and(|c| c.is_uppercase() || c == '`' || c == '*') {
                    out.push(flat[start..=i].trim().to_string());
                    start = i.saturating_add(2);
                }
            }
            let rest = flat[start..].trim();
            if !rest.is_empty() {
                out.push(rest.to_string());
            }
        }
        out
    }

    /// The approved TLS `version` functions of `oxicrypt-tls-kdf` as the
    /// crate defines them: its public `tls<version>_` functions, the
    /// `_internal` forms and the self-test left out.
    fn tls_entry_points(version: &str) -> Vec<String> {
        let prefix = format!("tls{version}_");
        let fns: Vec<String> = public_fns(&read_source_dir(TLS_KDF_SRC))
            .unwrap_or_else(|e| panic!("{TLS_KDF_SRC}: {e}"))
            .into_iter()
            .map(|(name, _)| name)
            .filter(|n| {
                n.starts_with(&prefix) && !n.ends_with("_internal") && !n.ends_with("_self_test")
            })
            .collect();
        assert!(!fns.is_empty(), "no public TLS {version} function found");
        fns
    }

    /// The C functions of the current ABI inventory named `oxi_tls<version>_…_<suffix>`.
    fn tls_c_functions(version: &str, suffix: &str) -> Vec<String> {
        let abi = abi_version_in(&read_source("crates/oxicrypt-ffi/src/abi_version.rs"));
        let inventory = read_source(&format!("crates/oxicrypt-ffi/abi/v{abi}.txt"));
        let fns: Vec<String> = inventory
            .lines()
            .filter(|l| is_inventory_fn_line(l))
            .filter_map(|l| l.split('(').next())
            .filter(|n| n.starts_with(&format!("oxi_tls{version}_")) && n.ends_with(suffix))
            .map(str::to_string)
            .collect();
        assert!(
            !fns.is_empty(),
            "no `oxi_tls{version}_…_{suffix}` in the inventory"
        );
        fns
    }

    /// One §4.2 row the policy must carry for a TLS service.
    struct TlsServiceRow {
        id: &'static str,
        discriminant: u32,
        printed: &'static str,
        /// `12` or `13`.
        version: &'static str,
        rust: Vec<String>,
        instance: String,
        c: Vec<String>,
        /// A citation the Standard cell must hold.
        standard: &'static str,
    }

    /// What §4.2 fails to state for the TLS services against `expected`.
    fn tls_service_row_errors(policy: &str, expected: &[TlsServiceRow]) -> Vec<String> {
        let rows = service_table_rows(policy);
        let tls: Vec<&(usize, String, String, String)> = rows
            .iter()
            .filter(|(_, service, _, entry)| {
                service.starts_with("TLS ") || entry.contains("oxicrypt_tls_kdf")
            })
            .collect();
        let mut errors = Vec::new();
        if tls.len() != expected.len() {
            let lines: Vec<usize> = tls.iter().map(|r| r.0).collect();
            errors.push(format!(
                "§4.2 has {} TLS rows (lines {lines:?}), expected {}",
                tls.len(),
                expected.len()
            ));
        }
        for want in expected {
            let service = format!("Service::{}", want.id);
            let mine: Vec<_> = tls.iter().filter(|r| names_ident(&r.3, &service)).collect();
            let [row] = mine.as_slice() else {
                errors.push(format!(
                    "{} §4.2 rows name `{service}`, expected 1",
                    mine.len()
                ));
                continue;
            };
            let (line, cell, entry) = (row.0, &row.1, &row.3);
            if cell != want.printed {
                errors.push(format!(
                    "line {line}: service `{cell}`, expected `{}`",
                    want.printed
                ));
            }
            let mut wanted = vec![
                format!("`{service}` ({})", want.discriminant),
                want.instance.clone(),
            ];
            wanted.extend(want.c.iter().map(|c| format!("`{c}`")));
            for phrase in wanted.iter().filter(|p| !entry.contains(p.as_str())) {
                errors.push(format!("line {line}: does not name {phrase}"));
            }
            for f in want.rust.iter().filter(|f| !names_ident(entry, f)) {
                errors.push(format!("line {line}: does not name `{f}`"));
            }
            for other in expected.iter().filter(|o| o.id != want.id) {
                let mut foreign: Vec<String> = other.c.iter().map(|c| format!("`{c}`")).collect();
                if other.instance != want.instance {
                    foreign.push(other.instance.clone());
                }
                for phrase in foreign.iter().filter(|p| entry.contains(p.as_str())) {
                    errors.push(format!("line {line}: also names {phrase}"));
                }
                if other.version != want.version {
                    for f in other.rust.iter().filter(|f| names_ident(entry, f)) {
                        errors.push(format!("line {line}: also names `{f}`"));
                    }
                }
            }
            let full = policy.lines().nth(line.saturating_sub(1)).unwrap_or("");
            let standard = full
                .trim()
                .trim_matches('|')
                .split('|')
                .nth(2)
                .unwrap_or("");
            if !standard.contains(want.standard) || standard.contains("§8.1") {
                errors.push(format!(
                    "line {line}: Standard `{}` must cite {} and not RFC 5246 §8.1",
                    standard.trim(),
                    want.standard
                ));
            }
        }
        errors
    }

    /// ISC-308: §4.2 has one approved-service row per TLS service, each
    /// naming its Rust and C entry points.
    #[test]
    fn policy_tls_service_rows() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_tls_service_rows");
            return;
        };
        let module = read_source("crates/oxicrypt-module/src/lib.rs");
        let expected: Vec<TlsServiceRow> = TLS_SERVICES
            .iter()
            .map(|s| {
                let (discriminant, printed) = module_service(&module, s.id)
                    .unwrap_or_else(|| panic!("`Service::{}` is not in oxicrypt-module", s.id));
                assert_eq!(
                    printed, s.printed,
                    "the printed name of `Service::{}`",
                    s.id
                );
                TlsServiceRow {
                    id: s.id,
                    discriminant,
                    printed: s.printed,
                    version: s.version,
                    rust: tls_entry_points(s.version),
                    instance: format!("<{}, {}>", s.hmac, s.len),
                    c: tls_c_functions(s.version, s.suffix),
                    standard: if s.version == "12" {
                        "RFC 7627 §4"
                    } else {
                        "RFC 8446 §7.1"
                    },
                }
            })
            .collect();
        let errors = tls_service_row_errors(&policy, &expected);
        assert!(errors.is_empty(), "policy §4.2:\n  {}", errors.join("\n  "));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one fixture and each variant it must reject"
    )]
    fn the_tls_service_row_reader_catches_what_it_must() {
        let expected = [
            TlsServiceRow {
                id: "Tls12KdfSha256",
                discriminant: 242,
                printed: "TLS 1.2 KDF (HMAC-SHA-256)",
                version: "12",
                rust: vec!["tls12_a".to_string(), "tls12_b".to_string()],
                instance: "<HmacSha256, 32>".to_string(),
                c: vec![
                    "oxi_tls12_a_sha256".to_string(),
                    "oxi_tls12_b_sha256".to_string(),
                ],
                standard: "RFC 7627 §4",
            },
            TlsServiceRow {
                id: "Tls12KdfSha384",
                discriminant: 243,
                printed: "TLS 1.2 KDF (HMAC-SHA-384)",
                version: "12",
                rust: vec!["tls12_a".to_string(), "tls12_b".to_string()],
                instance: "<HmacSha384, 48>".to_string(),
                c: vec![
                    "oxi_tls12_a_sha384".to_string(),
                    "oxi_tls12_b_sha384".to_string(),
                ],
                standard: "RFC 7627 §4",
            },
            TlsServiceRow {
                id: "Tls13KdfSha256",
                discriminant: 245,
                printed: "TLS 1.3 KDF (HMAC-SHA-256)",
                version: "13",
                rust: vec!["tls13_c".to_string()],
                instance: "<HmacSha256, 32>".to_string(),
                c: vec!["oxi_tls13_c_sha256".to_string()],
                standard: "RFC 8446 §7.1",
            },
        ];
        let good = "### 4.2 Approved services\n\n\
| Service | Description | Standard | Profiles | Entry point |\n\
|---|---|---|---|---|\n\
| PBKDF2 | p | SP 800-132 | U | `oxicrypt_kdf::Pbkdf2Hmac*` |\n\
| TLS 1.2 KDF (HMAC-SHA-256) | d | RFC 7627 §4; RFC 5246 §6.3 | U | `oxicrypt_tls_kdf::{tls12_a, tls12_b}::<HmacSha256, 32>` (C: `oxi_tls12_a_sha256`, `oxi_tls12_b_sha256`); `Service::Tls12KdfSha256` (242) |\n\
| TLS 1.2 KDF (HMAC-SHA-384) | d | RFC 7627 §4; RFC 5246 §6.3 | U | `oxicrypt_tls_kdf::{tls12_a, tls12_b}::<HmacSha384, 48>` (C: `oxi_tls12_a_sha384`, `oxi_tls12_b_sha384`); `Service::Tls12KdfSha384` (243) |\n\
| TLS 1.3 KDF (HMAC-SHA-256) | d | RFC 8446 §7.1 | U | `oxicrypt_tls_kdf::tls13_c::<HmacSha256, 32>` (C: `oxi_tls13_c_sha256`); `Service::Tls13KdfSha256` (245) |\n\
\n### 4.3 Non-approved services\n";
        assert_eq!(
            tls_service_row_errors(good, &expected),
            Vec::<String>::new()
        );

        let reject = |policy: &str, needle: &str| {
            let errors = tls_service_row_errors(policy, &expected);
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected an error containing {needle:?}, got {errors:?}"
            );
        };
        reject(
            &good.replace(", `oxi_tls12_b_sha256`", ""),
            "does not name `oxi_tls12_b_sha256`",
        );
        reject(
            &good.replace("{tls12_a, tls12_b}", "tls12_a"),
            "does not name `tls12_b`",
        );
        reject(
            &good.replace("(242)", "(240)"),
            "does not name `Service::Tls12KdfSha256` (242)",
        );
        reject(
            &good.replace("<HmacSha256, 32>` (C: `oxi_tls13", "` (C: `oxi_tls13"),
            "does not name <HmacSha256, 32>",
        );
        reject(
            &good.replace("| TLS 1.3 KDF (HMAC-SHA-256) |", "| TLS 1.3 KDF |"),
            "expected `TLS 1.3 KDF (HMAC-SHA-256)`",
        );
        reject(
            &good.replace(
                "| PBKDF2 |",
                "| TLS 1.2 KDF | TLS 1.2 PRF | SP 800-135r1 | U | `oxicrypt_tls_kdf::tls12_prf` |\n| PBKDF2 |",
            ),
            "has 4 TLS rows",
        );
        reject(
            &good.replace(
                "`oxi_tls12_b_sha384`);",
                "`oxi_tls12_b_sha384`, `oxi_tls12_a_sha256`);",
            ),
            "also names `oxi_tls12_a_sha256`",
        );
        reject(
            &good.replace(
                "::<HmacSha384, 48>`",
                "::<HmacSha384, 48>`, `<HmacSha256, 32>`",
            ),
            "also names <HmacSha256, 32>",
        );
        reject(
            &good.replace("tls13_c::<HmacSha256", "{tls13_c, tls12_a}::<HmacSha256"),
            "also names `tls12_a`",
        );
        reject(
            &good.replacen(
                "RFC 7627 §4; RFC 5246 §6.3",
                "RFC 7627 §4; RFC 5246 §8.1",
                1,
            ),
            "and not RFC 5246 §8.1",
        );
        reject(
            &good.replace("| RFC 8446 §7.1 |", "| RFC 8446 |"),
            "must cite RFC 8446 §7.1",
        );
        reject(
            &good.replace(
                "`Service::Tls13KdfSha256` (245)",
                "`Service::Tls12KdfSha256` (242)",
            ),
            "2 §4.2 rows name `Service::Tls12KdfSha256`",
        );
    }

    /// Whether a sentence of `text` states, in the affirmative, that the
    /// module supports the RFC 7627 form of the TLS 1.2 KDF and not the RFC
    /// 5246 form: `The module supports the RFC 7627`, with no `no longer`,
    /// `not support` or `never` qualifying it.
    fn states_the_tls12_form(text: &str) -> bool {
        sentences(text).iter().any(|s| {
            s.contains("The module supports the RFC 7627")
                && s.contains("TLS 1.2 KDF")
                && s.contains("and not the RFC 5246 form")
                && !["no longer", "not support", "never"]
                    .iter()
                    .any(|q| s.contains(q))
        })
    }

    /// ISC-308: §4.2 states the IG D.Q statement: the RFC 7627 form of the
    /// TLS 1.2 KDF, not the RFC 5246 form.
    #[test]
    fn policy_tls12_version_statement() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_tls12_version_statement");
            return;
        };
        let section = policy_section(&policy, "### 4.2 ").expect("policy has §4.2");
        assert!(
            states_the_tls12_form(section),
            "policy §4.2 does not state that the module supports the RFC 7627 form of the TLS \
             1.2 KDF and not the RFC 5246 form"
        );
    }

    #[test]
    fn the_tls12_form_reader_catches_what_it_must() {
        let good = "Intro.\n\n**Rows.** The module supports the RFC 7627 (extended master \
                    secret) form of the TLS 1.2 KDF\nand not the RFC 5246 form. Rev. 1 applies.";
        assert!(states_the_tls12_form(good));
        assert_eq!(
            sentences("See SP 800-135 Rev. 1 §4.2.2. `x` is\nnext. *Bold* last.\n\nNew."),
            [
                "See SP 800-135 Rev. 1 §4.2.2.",
                "`x` is next.",
                "*Bold* last.",
                "New."
            ]
        );
        assert!(!states_the_tls12_form(
            "The module supports the RFC 7627 form of the TLS 1.2 KDF."
        ));
        assert!(!states_the_tls12_form(
            "The module supports the RFC 5246 form of the TLS 1.2 KDF and not the RFC 7627 form."
        ));
        assert!(!states_the_tls12_form(
            "The module supports the RFC 7627 form of the TLS 1.2 KDF. And not the RFC 5246 form."
        ));
        assert!(!states_the_tls12_form(
            "The module supports the RFC 7627 form of the TLS 1.2 KDF\n\nand not the RFC 5246 form."
        ));
        assert!(!states_the_tls12_form(
            "The module no longer supports the RFC 7627 form of the TLS 1.2 KDF and not the RFC \
             5246 form."
        ));
        assert!(!states_the_tls12_form(
            "The module supports the RFC 7627 form of the TLS 1.2 KDF no longer, and not the RFC \
             5246 form."
        ));
    }

    /// The sentences of `text` restricting the TLS `version` functions to
    /// that version's protocol: each says, in the normative form the policy
    /// uses, `shall be used only within the TLS <version> protocol`, names
    /// every one of `fns` and none of `other`.
    fn restriction_sentences(
        text: &str,
        version: &str,
        fns: &[String],
        other: &[String],
    ) -> Vec<String> {
        let marker = format!("shall be used only within the TLS {version} protocol");
        sentences(text)
            .into_iter()
            .filter(|s| {
                s.contains(&marker)
                    && fns.iter().all(|f| names_ident(s, f))
                    && !other.iter().any(|f| names_ident(s, f))
            })
            .collect()
    }

    /// ISC-308: §11.3 has one sentence per TLS version restricting that
    /// version's functions to that version's protocol (IG 2.4.B).
    #[test]
    fn policy_tls_protocol_restriction() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_tls_protocol_restriction");
            return;
        };
        let section = policy_section(&policy, "### 11.3 ").expect("policy has §11.3");
        let (tls12, tls13) = (tls_entry_points("12"), tls_entry_points("13"));
        for (version, fns, other) in [("1.2", &tls12, &tls13), ("1.3", &tls13, &tls12)] {
            let found = restriction_sentences(section, version, fns, other);
            assert_eq!(
                found.len(),
                1,
                "policy §11.3: {} sentences restrict {fns:?} to the TLS {version} protocol, \
                 expected one: {found:?}",
                found.len()
            );
        }
    }

    #[test]
    fn the_restriction_reader_catches_what_it_must() {
        let (a, b) = (
            vec!["tls12_a".to_string(), "tls12_b".to_string()],
            vec!["tls13_c".to_string()],
        );
        let good = "**Restriction.** The TLS 1.2 functions (`tls12_a`, `tls12_b`) shall be used \
                    only within the TLS 1.2 protocol. The TLS 1.3 functions (`tls13_c`) shall \
                    be used only within the TLS 1.3 protocol.";
        assert_eq!(restriction_sentences(good, "1.2", &a, &b).len(), 1);
        assert_eq!(restriction_sentences(good, "1.3", &b, &a).len(), 1);
        let one = "The TLS functions (`tls12_a`, `tls12_b`, `tls13_c`) shall be used only \
                   within the TLS 1.2 protocol or the TLS 1.3 protocol.";
        assert_eq!(restriction_sentences(one, "1.2", &a, &b).len(), 0);
        assert_eq!(restriction_sentences(one, "1.3", &b, &a).len(), 0);
        let partial = good.replace("`tls12_a`, ", "");
        assert_eq!(restriction_sentences(&partial, "1.2", &a, &b).len(), 0);
        let twice = format!(
            "{good}\n\nAgain, `tls12_a` and `tls12_b` shall be used only within the TLS 1.2 \
             protocol."
        );
        assert_eq!(restriction_sentences(&twice, "1.2", &a, &b).len(), 2);
        let optional = good.replace("`tls12_b`) shall be used", "`tls12_b`) need not be used");
        assert_eq!(restriction_sentences(&optional, "1.2", &a, &b).len(), 0);
    }

    /// One SSP row §9.1 must have for TLS key derivation: the start of the
    /// first cell, the functions the row names, and a phrase each of its
    /// storage and destruction cells must hold.
    type SspRow = (
        &'static str,
        &'static [&'static str],
        &'static str,
        &'static str,
    );

    const TLS_SSP_ROWS: [SspRow; 4] = [
        (
            "TLS 1.2 pre-master secret",
            &["tls12_extended_master_secret"],
            "caller-owned buffer",
            "the caller zeroizes its buffer",
        ),
        (
            "TLS 1.2 master secret",
            &["tls12_extended_master_secret", "tls12_key_expansion"],
            "derived in a zeroizing buffer",
            "the module's buffer is zeroized when dropped",
        ),
        (
            "TLS 1.2 key block",
            &["tls12_key_expansion"],
            "derived in a zeroizing buffer",
            "the module's buffer is zeroized when dropped",
        ),
        (
            "TLS 1.3 secrets",
            &["tls13_hkdf_expand_label", "tls13_derive_secret"],
            "caller-owned input and output buffers",
            "zeroize `out` when the derivation fails",
        ),
    ];

    /// What the TLS SSP rows of `section` fail to state against `wanted`.
    fn tls_ssp_row_errors(section: &str, wanted: &[SspRow]) -> Vec<String> {
        let rows = table_rows(section);
        let mut errors = Vec::new();
        for row in rows.iter().filter(|r| r[0].starts_with("TLS")) {
            if !wanted.iter().any(|(name, ..)| row[0].starts_with(name)) {
                errors.push(format!("SSP row `{}` is not one of the TLS rows", row[0]));
            }
        }
        for (name, fns, storage, destruction) in wanted {
            let mine: Vec<&Vec<String>> = rows.iter().filter(|r| r[0].starts_with(name)).collect();
            let [row] = mine.as_slice() else {
                errors.push(format!("{} SSP rows for `{name}`, expected 1", mine.len()));
                continue;
            };
            if row.len() != 7 {
                errors.push(format!("`{name}` has {} cells, expected 7", row.len()));
            }
            let last = row.last().map_or("", String::as_str);
            let storage_cell = row.len().checked_sub(2).and_then(|i| row.get(i));
            if !storage_cell.is_some_and(|c| c.contains(storage)) {
                errors.push(format!("`{name}` storage does not say {storage:?}"));
            }
            if !last.contains(destruction) {
                errors.push(format!("`{name}` destruction does not say {destruction:?}"));
            }
            for denial in ["not zeroized", "never zeroized"] {
                if last.contains(denial) {
                    errors.push(format!("`{name}` destruction says {denial:?}"));
                }
            }
            if row.get(1).map(String::as_str) != Some("CSP") {
                errors.push(format!("`{name}` is not a CSP: {:?}", row.get(1)));
            }
            if row.get(2).map(String::as_str) != Some("`oxicrypt-tls-kdf`") {
                errors.push(format!(
                    "`{name}` is not owned by `oxicrypt-tls-kdf`: {:?}",
                    row.get(2)
                ));
            }
            let text = row.join(" | ");
            for f in fns.iter().filter(|f| !names_ident(&text, f)) {
                errors.push(format!("`{name}` does not name `{f}`"));
            }
        }
        errors
    }

    /// ISC-308: §9.1 has rows for the pre-master secret, the master secret,
    /// the key block and the TLS 1.3 secrets.
    #[test]
    fn policy_tls_ssp_rows() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_tls_ssp_rows");
            return;
        };
        let section = policy_section(&policy, "### 9.1 ").expect("policy has §9.1");
        let errors = tls_ssp_row_errors(section, &TLS_SSP_ROWS);
        assert!(errors.is_empty(), "policy §9.1:\n  {}", errors.join("\n  "));
    }

    #[test]
    fn the_ssp_row_reader_catches_what_it_must() {
        let wanted: [SspRow; 2] = [
            (
                "TLS 1.2 key block",
                &["tls12_b"],
                "zeroizing buffer",
                "zeroized when dropped",
            ),
            (
                "TLS 1.3 secrets",
                &["tls13_c"],
                "caller-owned",
                "zeroize `out`",
            ),
        ];
        let good = "| SSP | Type | Crate | Source | Entry | Storage | Zeroization |\n|---|---|---|---|---|---|---|\n\
| HMAC key | CSP | `oxicrypt-hmac` | external | x | y | z |\n\
| TLS 1.2 key block (1 to 256 bytes) | CSP | `oxicrypt-tls-kdf` | derived in `tls12_b` | x | a zeroizing buffer | zeroized when dropped |\n\
| TLS 1.3 secrets | CSP | `oxicrypt-tls-kdf` | `tls13_c` | x | caller-owned | the functions zeroize `out` |\n";
        assert_eq!(tls_ssp_row_errors(good, &wanted), Vec::<String>::new());
        assert_eq!(
            table_rows("| a | x || y |\n|---|:-:|\ntext\n"),
            [["a", "x", "", "y"]]
        );
        let reject = |text: &str, needle: &str| {
            let errors = tls_ssp_row_errors(text, &wanted);
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected an error containing {needle:?}, got {errors:?}"
            );
        };
        reject(
            &good.replace("| TLS 1.3 secrets |", "| HKDF secrets |"),
            "0 SSP rows for `TLS 1.3 secrets`",
        );
        reject(
            &good.replace(
                "| CSP | `oxicrypt-tls-kdf` | `tls13_c`",
                "| PSP | `oxicrypt-tls-kdf` | `tls13_c`",
            ),
            "is not a CSP",
        );
        reject(
            &good.replace("derived in `tls12_b`", "derived"),
            "does not name `tls12_b`",
        );
        reject(
            &format!(
                "{good}| TLS 1.2 key block again | CSP | `oxicrypt-tls-kdf` | `tls12_b` | x | y | z |\n"
            ),
            "2 SSP rows",
        );
        reject(
            &good.replace(
                "| CSP | `oxicrypt-tls-kdf` | `tls13_c`",
                "| CSP | `oxicrypt-kdf` | `tls13_c`",
            ),
            "is not owned by `oxicrypt-tls-kdf`",
        );
        reject(
            &good.replace(
                "| zeroized when dropped |",
                "| zeroized when dropped; the copy is not zeroized |",
            ),
            "destruction says \"not zeroized\"",
        );
        reject(
            &good.replace("| zeroized when dropped |", "| kept |"),
            "destruction does not say",
        );
        reject(
            &good.replace("| a zeroizing buffer |", "| a plain buffer |"),
            "storage does not say",
        );
        reject(
            &format!(
                "{good}| TLS 1.2 PRF output | CSP | `oxicrypt-tls-kdf` | `tls12_prf` | x | y | z |\n"
            ),
            "SSP row `TLS 1.2 PRF output` is not one of the TLS rows",
        );
        reject(
            &good.replace(" | x | caller-owned |", " | x | caller-owned | extra |"),
            "has 8 cells",
        );
    }

    /// The number of `KatEntry` values in the initializer of `pub const KATS`
    /// in `src`, outside items under `#[cfg(test)]`.
    fn kats_len(src: &str) -> Result<usize, String> {
        use slh_dsa_buffers::first_top_level;
        let text = rust_code(src)?;
        let at = text.find("pub const KATS").ok_or("no `pub const KATS`")?;
        let end = first_top_level(&text, at, b";").ok_or("`pub const KATS` is unterminated")?;
        Ok(text[at..end].matches("KatEntry {").count())
    }

    /// What the §10.1 table fails to state for the TLS self-tests, which hold
    /// `entries` entries.
    fn tls_self_test_row_errors(section: &str, entries: usize) -> Vec<String> {
        let rows = table_rows(section);
        let mine: Vec<&Vec<String>> = rows
            .iter()
            .filter(|r| {
                r.last()
                    .is_some_and(|c| c.contains("`oxicrypt_tls_kdf::KATS`"))
            })
            .collect();
        let [row] = mine.as_slice() else {
            return vec![format!(
                "{} self-test rows name `oxicrypt_tls_kdf::KATS`, expected 1",
                mine.len()
            )];
        };
        let mut errors = Vec::new();
        let count = format!("`oxicrypt_tls_kdf::KATS` ({entries} entries)");
        if !row.last().is_some_and(|c| c.contains(&count)) {
            errors.push(format!("the row does not state {count}"));
        }
        for phrase in [
            "RFC 7627",
            "extended master secret",
            "TLS-v1.2",
            "RFC7627",
            "group 1, case 1",
        ] {
            if !row[0].contains(phrase) {
                errors.push(format!("the row does not name {phrase:?}"));
            }
        }
        let text = row.join(" | ");
        let plain_master = text
            .match_indices("master secret")
            .filter(|(at, _)| !text[..*at].ends_with("extended "))
            .count();
        if plain_master > 0 {
            errors.push(format!(
                "the row names a master secret that is not the extended one {plain_master} times"
            ));
        }
        for retired in ["§8.1", "PRF KAT"] {
            if text.contains(retired) {
                errors.push(format!("the row names the retired {retired:?}"));
            }
        }
        errors
    }

    /// ISC-308: the self-test table names the RFC 7627 extended master
    /// secret vector and as many entries in `oxicrypt_tls_kdf::KATS` as the
    /// crate defines.
    #[test]
    fn policy_tls_self_test_row() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_tls_self_test_row");
            return;
        };
        let entries = kats_len(&read_source_dir(TLS_KDF_SRC))
            .unwrap_or_else(|e| panic!("{TLS_KDF_SRC}: {e}"));
        assert!(entries > 0, "`oxicrypt_tls_kdf::KATS` read as empty");
        let section = policy_section(&policy, "### 10.1 ").expect("policy has §10.1");
        let errors = tls_self_test_row_errors(section, entries);
        assert!(
            errors.is_empty(),
            "policy §10.1:\n  {}",
            errors.join("\n  ")
        );
    }

    #[test]
    fn the_self_test_row_reader_catches_what_it_must() {
        let src = "pub const KATS: &[KatEntry] = &[\n    KatEntry { name: \"a; b\", run: a },\n    KatEntry { name: \"c\", run: c },\n];\n#[cfg(test)]\nmod tests { const X: [KatEntry; 1] = [KatEntry { name: \"\", run: x }]; }\n";
        assert_eq!(kats_len(src), Ok(2));
        assert!(
            kats_len(&format!("struct S {{ #[cfg(test)] probe: u8 }}\n{src}"))
                .is_err_and(|e| e.contains("does not stand on an item"))
        );
        let good = "| Test | Standard | Source |\n|---|---|---|\n\
| TLS 1.2 KDF KAT (RFC 7627 extended master secret; NIST ACVP TLS-v1.2 RFC7627 sample group 1, case 1) and TLS 1.3 KDF KAT | FIPS 140-3 §7.10 | `oxicrypt_tls_kdf::KATS` (2 entries) |\n";
        assert_eq!(tls_self_test_row_errors(good, 2), Vec::<String>::new());
        let reject = |text: &str, entries: usize, needle: &str| {
            let errors = tls_self_test_row_errors(text, entries);
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected an error containing {needle:?}, got {errors:?}"
            );
        };
        reject(good, 3, "(3 entries)");
        reject(
            &good.replace("RFC 7627 extended master secret; ", ""),
            2,
            "\"RFC 7627\"",
        );
        reject(
            &good.replace("group 1, case 1", "group 2, case 1"),
            2,
            "group 1, case 1",
        );
        reject(
            &good.replace("`oxicrypt_tls_kdf::KATS`", "`oxicrypt_kdf::KATS`"),
            2,
            "0 self-test rows",
        );
        reject(
            &good.replace(
                "sample group 1, case 1)",
                "sample group 1, case 1; and the \"master secret\" of RFC 5246 §8.1)",
            ),
            2,
            "not the extended one",
        );
        reject(
            &good.replace(") and TLS 1.3", "; RFC 5246 §8.1) and TLS 1.3"),
            2,
            "the retired \"§8.1\"",
        );
    }

    /// The names `tls12_prf` and `tls12_master_secret` that `text` holds,
    /// under any suffix.
    fn removed_tls12_names(text: &str) -> Vec<&'static str> {
        ["tls12_prf", "tls12_master_secret"]
            .into_iter()
            .filter(|n| text.contains(n))
            .collect()
    }

    /// What the `oxicrypt-tls-kdf` entry of the §2.1 crate inventory fails
    /// to state: one bullet for the crate, naming every one of `fns` and no
    /// `tls12_…` or `tls13_…` identifier outside `known`.
    fn crate_bullet_errors(section: &str, fns: &[String], known: &[String]) -> Vec<String> {
        let bullets: Vec<&str> = section
            .lines()
            .filter(|l| l.starts_with("- `oxicrypt-tls-kdf`"))
            .collect();
        let [bullet] = bullets.as_slice() else {
            return vec![format!(
                "{} inventory bullets for `oxicrypt-tls-kdf`, expected 1",
                bullets.len()
            )];
        };
        let mut errors: Vec<String> = fns
            .iter()
            .filter(|f| !names_ident(bullet, f))
            .map(|f| format!("the inventory bullet does not name `{f}`"))
            .collect();
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        for prefix in ["tls12_", "tls13_"] {
            for (at, _) in bullet.match_indices(prefix) {
                if bullet[..at].chars().next_back().is_some_and(ident) {
                    continue;
                }
                let name: String = bullet[at..].chars().take_while(|c| ident(*c)).collect();
                if !known.contains(&name) {
                    errors.push(format!(
                        "the inventory bullet names `{name}`, which the crate does not define"
                    ));
                }
            }
        }
        errors
    }

    /// ISC-308: the policy names neither `tls12_prf` nor
    /// `tls12_master_secret` anywhere, and its crate inventory names the
    /// public TLS functions as built.
    #[test]
    fn policy_tls_crate_inventory() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_tls_crate_inventory");
            return;
        };
        let removed = removed_tls12_names(&policy);
        assert!(
            removed.is_empty(),
            "the policy names removed functions: {removed:?}"
        );
        let mut fns = tls_entry_points("12");
        fns.extend(tls_entry_points("13"));
        let known: Vec<String> = public_fns(&read_source_dir(TLS_KDF_SRC))
            .unwrap_or_else(|e| panic!("{TLS_KDF_SRC}: {e}"))
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let section = policy_section(&policy, "### 2.1 ").expect("policy has §2.1");
        let errors = crate_bullet_errors(section, &fns, &known);
        assert!(errors.is_empty(), "policy §2.1:\n  {}", errors.join("\n  "));
    }

    #[test]
    fn the_crate_inventory_reader_catches_what_it_must() {
        assert_eq!(
            removed_tls12_names("`tls12_extended_master_secret`, `tls12_key_expansion`"),
            Vec::<&str>::new()
        );
        assert_eq!(
            removed_tls12_names("a public counterpart (`tls12_prf`)"),
            ["tls12_prf"]
        );
        assert_eq!(removed_tls12_names("tls12_prf_internal"), ["tls12_prf"]);
        assert_eq!(
            removed_tls12_names("tls12_master_secret_internal"),
            ["tls12_master_secret"]
        );
        let fns = ["tls12_a".to_string(), "tls13_c".to_string()];
        let good =
            "- `oxicrypt-hmac` — HMAC.\n- `oxicrypt-tls-kdf` — TLS (`tls12_a`; `tls13_c`).\n";
        let known = [
            "tls12_a".to_string(),
            "tls12_a_internal".to_string(),
            "tls13_c".to_string(),
        ];
        assert_eq!(
            crate_bullet_errors(good, &fns, &known),
            Vec::<String>::new()
        );
        assert_eq!(
            crate_bullet_errors(&good.replace("`tls12_a`; ", ""), &fns, &known),
            ["the inventory bullet does not name `tls12_a`"]
        );
        assert_eq!(
            crate_bullet_errors("- `oxicrypt-hmac` — HMAC.\n", &fns, &known).len(),
            1
        );
        assert_eq!(
            crate_bullet_errors(
                &good.replace("`tls13_c`)", "`tls13_c`; `tls12_finished`)"),
                &fns,
                &known
            ),
            ["the inventory bullet names `tls12_finished`, which the crate does not define"]
        );
    }

    /// The paragraphs of `text` that mention both KDF components and TLS,
    /// each cut to its first 80 characters. Case, spaces and punctuation are
    /// ignored, so `kdf-components / tls`, `KDF components (TLS)` and
    /// `kdf_components` with `TLS` all match; a spelling that splits the
    /// words differently, such as `components of the KDF`, does not.
    fn kdf_components_tls_paragraphs(text: &str) -> Vec<String> {
        text.split("\n\n")
            .filter(|p| {
                let squeezed: String = p
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .flat_map(char::to_lowercase)
                    .collect();
                squeezed.contains("kdfcomponents") && squeezed.contains("tls")
            })
            .map(|p| p.chars().take(80).collect())
            .collect()
    }

    /// The paragraphs of `policy` describing the `kdf-components / tls`
    /// algorithm, or `Err` when `policy` has no §11.4 listing the
    /// `TLS-v1.2` / `KDF` / `RFC7627` algorithm, which shows the text read
    /// is the policy with its vendor-testing section.
    fn kdf_components_tls_in_policy(policy: &str) -> Result<Vec<String>, String> {
        let section = policy_section(policy, "### 11.4 ").ok_or("the text has no §11.4")?;
        if !section.contains("| `TLS-v1.2` | `KDF` | `RFC7627` |") {
            return Err("§11.4 does not list `TLS-v1.2` / `KDF` / `RFC7627`".to_string());
        }
        Ok(kdf_components_tls_paragraphs(policy))
    }

    // ----- the Security Policy's key-derivation statements (ISC-349) -----

    /// The 32 KDF identifiers with the Rust entry point each §4.2 row names.
    fn kdf_rows_expected() -> Vec<(String, String)> {
        let hashes = [
            "Sha224",
            "Sha256",
            "Sha384",
            "Sha512",
            "Sha512_224",
            "Sha512_256",
            "Sha3_224",
            "Sha3_256",
            "Sha3_384",
            "Sha3_512",
        ];
        let mut rows: Vec<(String, String)> = hashes
            .iter()
            .map(|h| {
                (
                    format!("Hkdf{h}"),
                    format!("`oxicrypt_kdf::Hkdf{h}::derive`"),
                )
            })
            .collect();
        for h in std::iter::once("Sha1").chain(hashes) {
            rows.push((
                format!("KbkdfHmac{h}"),
                format!(
                    "`oxicrypt_kdf::Sp800_108{{Counter, Feedback, DoublePipeline}}Hmac{h}::derive`"
                ),
            ));
        }
        for h in std::iter::once("Sha1").chain(hashes) {
            rows.push((
                format!("Pbkdf2Hmac{h}"),
                format!("`oxicrypt_kdf::Pbkdf2Hmac{h}::derive`"),
            ));
        }
        rows
    }

    /// The C functions the §4.2 row of KDF identifier `id` names: the
    /// one-call HKDF, PBKDF2 and the three SP 800-108 modes over SHA-256,
    /// SHA-384 and SHA-512, and none for any other hash.
    fn kdf_c_functions(id: &str) -> Vec<String> {
        let c_hash = |h: &str| match h {
            "Sha256" | "Sha384" | "Sha512" => Some(h.to_ascii_lowercase()),
            _ => None,
        };
        if let Some(h) = id.strip_prefix("Hkdf").and_then(c_hash) {
            vec![format!("`oxi_hkdf_{h}`")]
        } else if let Some(h) = id.strip_prefix("KbkdfHmac").and_then(c_hash) {
            ["counter", "feedback", "double_pipeline"]
                .iter()
                .map(|mode| format!("`oxi_kbkdf_{mode}_hmac_{h}`"))
                .collect()
        } else if let Some(h) = id.strip_prefix("Pbkdf2Hmac").and_then(c_hash) {
            vec![format!("`oxi_pbkdf2_hmac_{h}`")]
        } else {
            Vec::new()
        }
    }

    #[test]
    fn the_kdf_c_functions_are_the_exported_fifteen() {
        let abi = read_doc(&abi_inventory());
        let names: Vec<String> = kdf_rows_expected()
            .iter()
            .flat_map(|(id, _)| kdf_c_functions(id))
            .collect();
        assert_eq!(names.len(), 15, "{names:?}");
        for name in &names {
            let symbol = format!("{}(", name.trim_matches('`'));
            let count = abi.lines().filter(|l| l.starts_with(&symbol)).count();
            assert_eq!(
                count,
                1,
                "{symbol} appears {count} times in {}",
                abi_inventory()
            );
        }
    }

    /// The phrases `text` lacks, each reported by name.
    fn missing_phrases(text: &str, phrases: &[&str]) -> Vec<String> {
        phrases
            .iter()
            .filter(|p| !text.contains(**p))
            .map(|p| format!("does not state {p:?}"))
            .collect()
    }

    /// What §4.2 fails to state about the KDF services.
    fn kdf_service_row_errors(
        section: &str,
        c1: &BTreeSet<String>,
        c2: &BTreeSet<String>,
    ) -> Vec<String> {
        let rows = table_rows(section);
        let mut errors = Vec::new();
        for (id, entry) in kdf_rows_expected() {
            let tag = format!("`Service::{id}`");
            let mine: Vec<&Vec<String>> = rows
                .iter()
                .filter(|r| r.last().is_some_and(|c| c.contains(&tag)))
                .collect();
            let [row] = mine.as_slice() else {
                errors.push(format!("{} rows name {tag}, expected 1", mine.len()));
                continue;
            };
            if !row.last().is_some_and(|c| c.contains(&entry)) {
                errors.push(format!("the {tag} row does not name {entry}"));
            }
            for c_fn in kdf_c_functions(&id) {
                if !row.last().is_some_and(|c| c.contains(&c_fn)) {
                    errors.push(format!("the {tag} row does not name the C function {c_fn}"));
                }
            }
            let (a1, a2) = (c1.contains(&id), c2.contains(&id));
            let mut want = vec!["U"];
            if a1 {
                want.push("C1");
            }
            if a2 {
                want.push("C2");
            }
            if a1 || a2 {
                want.push("M");
            }
            let want = want.join(", ");
            if row.get(3).map(String::as_str) != Some(want.as_str()) {
                errors.push(format!(
                    "the {tag} row's profiles read {:?}, the gates admit {want:?}",
                    row.get(3)
                ));
            }
        }
        for gone in ["`Service::HkdfSha1`", "KbkdfCmac", "CMAC PRF"] {
            if rows.iter().any(|r| r.iter().any(|c| c.contains(gone))) {
                errors.push(format!("a row names {gone}"));
            }
        }
        let rust = "The Rust functions `hkdf_sha512_extract_deprecated` and \
                    `hkdf_sha512_expand_deprecated` are deprecated entry points";
        let c = "The C functions `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`";
        for (marker, phrases) in [
            (
                rust,
                &[
                    "one mode of operation, the approved mode, and no non-approved key-derivation service",
                    "perform no cryptographic operation",
                    "every call is refused, under every profile, `Unrestricted` included",
                    "`AlgorithmRestricted` carrying `Service::HkdfSha512`",
                    "`OXI_ABI_VERSION` deletes them",
                ][..],
            ),
            (
                c,
                &[
                    "deprecated entry points that perform no cryptographic operation",
                    "every call is refused, under every profile",
                    "`AlgorithmRestricted = 6`",
                    "`OXI_ABI_VERSION` deletes them",
                ][..],
            ),
        ] {
            match section.split("\n\n").find(|p| p.contains(marker)) {
                None => errors.push(format!("no paragraph states {marker:?}")),
                Some(p) => errors.extend(missing_phrases(p, phrases)),
            }
        }
        for stale in ["non-conformance", "the same success", "cannot be submitted"] {
            if section.contains(stale) {
                errors.push(format!("§4.2 still says {stale:?} of the deprecated pair"));
            }
        }
        errors
    }

    /// ISC-349: §4.2 has one row per KDF identifier, 32, naming its Rust
    /// entry point and, over SHA-256, SHA-384 and SHA-512, its C functions,
    /// with the profiles the gates admit, and states that the deprecated
    /// HKDF-Extract and HKDF-Expand over SHA-512, in Rust and C, perform no
    /// cryptographic operation and refuse every call under every profile.
    #[test]
    fn policy_kdf_service_rows() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_kdf_service_rows");
            return;
        };
        let section = policy_section(&policy, "### 4.2 ").expect("policy has §4.2");
        let errors = kdf_service_row_errors(
            section,
            &gate_services("is_cnsa1_allowed"),
            &gate_services("is_cnsa2_allowed"),
        );
        assert!(errors.is_empty(), "policy §4.2:\n  {}", errors.join("\n  "));
    }

    #[test]
    fn the_kdf_service_row_check_catches_what_it_must() {
        let c1: BTreeSet<String> = ["HkdfSha384".to_string()].into();
        let c2 = c1.clone();
        let errors = kdf_service_row_errors(
            "| A | B | C | U, C1, C2, M | `oxicrypt_kdf::HkdfSha384::derive` (C: `oxi_hkdf_sha384`); `Service::HkdfSha384` |\n\
             | A | B | C | U | `oxicrypt_kdf::HkdfSha256`; `Service::HkdfSha256` |\n",
            &c1,
            &c2,
        );
        assert!(
            !errors.iter().any(|e| e.contains("HkdfSha384")),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("`Service::HkdfSha256` row does not name")),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("0 rows name `Service::HkdfSha224`")),
            "{errors:?}"
        );
        let wrong = kdf_service_row_errors(
            "| A | B | C | U | `oxicrypt_kdf::HkdfSha384::derive`; `Service::HkdfSha384` |\n",
            &c1,
            &c2,
        );
        assert!(
            wrong.iter().any(|e| e.contains("profiles read")),
            "{wrong:?}"
        );
        assert!(
            wrong
                .iter()
                .any(|e| e.contains("does not name the C function `oxi_hkdf_sha384`")),
            "{wrong:?}"
        );
        let other_hash = kdf_service_row_errors(
            "| A | B | C | U | `oxicrypt_kdf::HkdfSha224::derive`; `Service::HkdfSha224` |\n",
            &c1,
            &c2,
        );
        assert!(
            !other_hash
                .iter()
                .any(|e| e.contains("does not name the C function")),
            "{other_hash:?}"
        );
    }

    /// The IG D.N statements for PBKDF2: the §5.4 options with their
    /// functions, the certificate sentence, the three §5.4 rules, the password
    /// minimum with its guessing arithmetic and random-choice rule, the
    /// SP 800-132 §5.2 iteration-count guidance, the storage-only,
    /// operator-authentication and salt rules.
    #[test]
    fn policy_pbkdf2_dn_statements() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_pbkdf2_dn_statements");
            return;
        };
        let section = policy_section(&policy, "### 4.2 ").expect("policy has §4.2");
        let mut errors = missing_phrases(
            section,
            &[
                "**PBKDF2 (IG D.N).**",
                "Option 1a uses the master key as the data protection key",
                "Option 1b derives the data protection key from it with the module's SP 800-108 KBKDF",
                "with Option 2b first deriving with the module's SP 800-108 KBKDF",
                "AES-GCM, AES-CCM, AES-KW or AES-KWP",
                "HKDF is not an option here",
                "\"The module must have a CAVP validation for any approved security functions used in any of the options.\"",
                "\"the correctness of the DPK shall be verified.\"",
                "using the appropriate DKP that is associated with the revised password",
                "The means to protect the DPK(s) shall use an approved authenticated encryption mode",
                "using the appropriate MK or the derived keying material that is associated with a new password",
                "shorter than `10` bytes",
                "94^10 ≈ 5.39 × 10^19",
                "log2(94^10) = 10 × 6.555 ≈ 65.5",
                "the operator shall choose each password at random from at least the 94 printable ASCII characters",
                "\"The iteration count shall be selected as large as possible, as long as the time required to generate the key using the entered password is acceptable for the users. Since the capability of user machines varies (e.g., from a smart card to high-end workstations or servers), reasonable iteration counts vary accordingly. A minimum iteration count of 1,000 is recommended. For especially critical keys, or for very powerful systems or systems where user-perceived performance is not critical, an iteration count of 10,000,000 may be appropriate.\"",
                "\"keys derived from passwords, as shown in SP 800-132, may only be used in storage applications.\"",
                "The module has no operator authentication",
                "at least 128 bits from an approved random bit generator",
            ],
        );
        if section
            .contains("Option 1b derives the data protection key from it with the module's HKDF")
        {
            errors.push("Option 1b names HKDF".to_string());
        }
        assert!(
            errors.is_empty(),
            "policy §4.2 IG D.N:\n  {}",
            errors.join("\n  ")
        );
    }

    /// Whether `line`, unindented, starts one of these blocks, each taken to
    /// end a paragraph (after CommonMark 0.31.2 §4.8, §5.2 and §5.3, but with
    /// an ordered item of any number, and without HTML blocks): a
    /// bullet `-`, `*` or `+`, or an ordered item of up to nine digits and
    /// `.` or `)`, each followed by a space or a tab; a block quote `>`; an
    /// ATX heading of one to six `#` followed by a space, a tab or the end of
    /// the line; a code fence of three or more tildes, or of three or more
    /// backticks with no backtick after them on the line (§4.5; a line such as
    /// ```` ```x``` y ```` opens with a code span, not a fence); or a
    /// thematic break of three or more `-`, `*` or `_`, all the same, with
    /// spaces or tabs between them.
    fn interrupts_paragraph(line: &str) -> bool {
        let after = |rest: &str| rest.starts_with([' ', '\t']);
        let bullet = line.strip_prefix(['-', '*', '+']).is_some_and(after);
        let digits = line.chars().take_while(char::is_ascii_digit).count();
        let ordered =
            (1..=9).contains(&digits) && line[digits..].strip_prefix(['.', ')']).is_some_and(after);
        let hashes = line.chars().take_while(|c| *c == '#').count();
        let heading = (1..=6).contains(&hashes) && (line.len() == hashes || after(&line[hashes..]));
        let fence = line.starts_with("~~~")
            || (line.starts_with("```") && !line.trim_start_matches('`').contains('`'));
        let marks: Vec<char> = line.chars().filter(|c| !matches!(c, ' ' | '\t')).collect();
        let thematic = marks.len() >= 3
            && marks
                .first()
                .is_some_and(|m| ['-', '*', '_'].contains(m) && marks.iter().all(|c| c == m));
        bullet || ordered || line.starts_with('>') || heading || fence || thematic
    }

    /// The numbered rules (`1. `, `2. `, …) in the paragraphs from
    /// `**KDF caller rules.**` up to the next bold heading, or `None` when
    /// `section` has no such heading. Each rule is whole: its opening line
    /// and the continuation lines after it, joined by single spaces, up to
    /// the next rule, a blank line or a line that `interrupts_paragraph`
    /// accepts once its indentation is removed, where that indentation is
    /// less than both the rule's content indentation and four columns
    /// (CommonMark 0.31.2 §5.2). As in CommonMark, a continuation line need
    /// not be indented.
    fn kdf_caller_rule_items(section: &str) -> Option<Vec<String>> {
        // Columns of the spaces and tabs that open `s` when it starts at
        // column `start`, with tab stops every four columns (§2.2).
        fn indent(s: &str, start: usize) -> usize {
            s.chars()
                .take_while(|c| matches!(c, ' ' | '\t'))
                .fold(start, |col, c| {
                    if c == '\t' {
                        (col | 3).saturating_add(1)
                    } else {
                        col.saturating_add(1)
                    }
                })
                .saturating_sub(start)
        }
        let (_, rest) = section.split_once("**KDF caller rules.**")?;
        let block = rest.find("\n\n**").map_or(rest, |end| &rest[..end]);
        let mut items: Vec<String> = Vec::new();
        let mut open = false;
        let mut content = 0;
        for line in block.lines() {
            let marker = line
                .split_once(". ")
                .filter(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                .map(|(n, _)| n.len().saturating_add(1));
            if let Some(marker) = marker {
                let after = indent(&line[marker..], marker);
                content = if (1..=4).contains(&after) && !line[marker..].trim().is_empty() {
                    marker.saturating_add(after)
                } else {
                    marker.saturating_add(1)
                };
                items.push(line.trim().to_string());
                open = true;
            } else if open
                && !line.trim().is_empty()
                && (indent(line, 0) >= content.min(4)
                    || !interrupts_paragraph(line.trim_start_matches([' ', '\t'])))
            {
                if let Some(item) = items.last_mut() {
                    item.push(' ');
                    item.push_str(line.trim());
                }
            } else {
                open = false;
            }
        }
        Some(items)
    }

    /// The quoted caller rules, each with the number of the rule of the list
    /// `kdf_caller_rule_items` reads that must contain it.
    const KDF_CALLER_RULE_PHRASES: [(usize, &str); 15] = [
        (
            9,
            "\"SP 800-108 KDFs may not be used to generate asymmetric keys directly.\"",
        ),
        (1, "\"Z – A byte string that represents the shared secret\""),
        (2, "HKDF's `info` is the FixedInfo of the derivation"),
        (
            2,
            "\"Label – A bit string that identifies the purpose for the derived keying material\"",
        ),
        (
            2,
            "\"Context – A bit string of context-specific data appropriate for the relying key-establishment scheme/protocol and the chosen PRF-based KDF\"",
        ),
        (2, "\"[L]2 – An agreed-upon encoding of L as a bit string\""),
        (3, "shall be (pairwise) distinct.\""),
        (
            4,
            "only if its output block length (in bits) is greater than or equal to s\"",
        ),
        (5, "\"shall only be used as secret keying material\""),
        (
            5,
            "\"shall not be used as a key stream for a stream cipher.\"",
        ),
        (6, "\"a KDK shall be a cryptographic key\""),
        (
            6,
            "\"those key-derivation keys shall not be used for any purpose other than key derivation.\"",
        ),
        (
            7,
            "\"they shall be selected from disjointed (i.e., non-overlapping) segments of the KDF output.\"",
        ),
        (
            8,
            "\"When keying material for multiple cryptographic keys is obtained from the output of multiple executions of a particular key-derivation function using the same value for KIN\"",
        ),
        (
            8,
            "shall be used for different executions of the KDF using the same KIN.\"",
        ),
    ];

    /// What §4.2 fails to state about the caller rules: the lead-in naming
    /// nine rules, exactly nine numbered rules, and each phrase of
    /// `phrases` inside the numbered rule it is paired with. A phrase in no
    /// rule is reported as missing from the list; one only in another rule
    /// is reported against its own rule.
    fn kdf_caller_rule_errors(section: &str, phrases: &[(usize, &str)]) -> Vec<String> {
        let mut errors = missing_phrases(
            section,
            &["**KDF caller rules.** The module cannot check these nine rules"],
        );
        let Some(rules) = kdf_caller_rule_items(section) else {
            errors.push("no **KDF caller rules.** heading".to_string());
            return errors;
        };
        if rules.len() != 9 {
            errors.push(format!(
                "the caller rules list {} rules, expected 9",
                rules.len()
            ));
        }
        for (n, p) in phrases {
            let prefix = format!("{n}. ");
            let own = rules
                .iter()
                .find(|rule| rule.starts_with(&prefix))
                .is_some_and(|rule| rule.contains(*p));
            if own {
                continue;
            }
            if rules.iter().any(|rule| rule.contains(*p)) {
                errors.push(format!("caller rule {n} does not state {p:?}"));
            } else {
                errors.push(format!("the numbered caller rules does not state {p:?}"));
            }
        }
        errors
    }

    #[test]
    fn the_kdf_caller_rule_check_reads_the_numbered_list_only() {
        let lead = "**KDF caller rules.** The module cannot check these nine rules:\n\n";
        let rules = "1. Rule 1 \"q1\".\n2. Rule 2 \"q2\".\n3. Rule 3 \"q3\".\n\
                     4. Rule 4 \"q4\".\n5. Rule 5 \"q5\".\n6. Rule 6 \"q6\".\n\
                     7. Rule 7 \"q7\".\n8. Rule 8 \"q8\".\n9. Rule 9 \"q9\".\n";
        let phrases = [(1, "\"q1\""), (9, "\"q9\"")];
        let good = format!("{lead}{rules}\n**PBKDF2 (IG D.N).**\n");
        assert_eq!(
            kdf_caller_rule_errors(&good, &phrases),
            Vec::<String>::new()
        );
        let moved = format!(
            "{lead}{}\n**PBKDF2 (IG D.N).**\n\n\"q9\"\n",
            rules.replace("Rule 9 \"q9\"", "Placeholder")
        );
        assert_eq!(
            kdf_caller_rule_errors(&moved, &phrases),
            ["the numbered caller rules does not state \"\\\"q9\\\"\""]
        );
        let unnumbered = format!(
            "{lead}{}\nAlso \"q9\".\n",
            rules.replace("9. Rule 9 \"q9\".\n", "")
        );
        assert_eq!(
            kdf_caller_rule_errors(&unnumbered, &phrases),
            [
                "the caller rules list 8 rules, expected 9",
                "the numbered caller rules does not state \"\\\"q9\\\"\""
            ]
        );
        let eight = good.replace("these nine rules", "these eight rules");
        assert_eq!(kdf_caller_rule_errors(&eight, &phrases).len(), 1);
        assert_eq!(kdf_caller_rule_errors("1. One.\n", &phrases).len(), 2);
        let wrapped = good.replace(
            "9. Rule 9 \"q9\".\n",
            "9. Rule 9, wrapped\n   onto \"q9\".\n",
        );
        assert_ne!(wrapped, good);
        assert_eq!(
            kdf_caller_rule_errors(&wrapped, &phrases),
            Vec::<String>::new()
        );
        let lazy = good.replace("9. Rule 9 \"q9\".\n", "9. Rule 9, wrapped\nonto \"q9\".\n");
        assert_ne!(lazy, good);
        assert_eq!(
            kdf_caller_rule_errors(&lazy, &phrases),
            Vec::<String>::new()
        );
        let code_span = good.replace(
            "9. Rule 9 \"q9\".\n",
            "9. Rule 9, in\n```SP 800-108``` mode, \"q9\".\n",
        );
        assert_ne!(code_span, good);
        assert_eq!(
            kdf_caller_rule_errors(&code_span, &phrases),
            Vec::<String>::new()
        );
        let mut joined = Vec::new();
        for marker in [
            "- ", "-\t", "* ", "+ ", "+\t", "> ", "1) ", "1.\t", "# ", "```\n", "~~~\n", "***\n",
            "___\n",
        ] {
            let interrupted = good.replace(
                "9. Rule 9 \"q9\".\n",
                &format!("9. Rule 9 [quotation omitted].\n{marker}\"q9\"\n"),
            );
            assert_ne!(interrupted, good);
            if kdf_caller_rule_errors(&interrupted, &phrases)
                != ["the numbered caller rules does not state \"\\\"q9\\\"\""]
            {
                joined.push(marker);
            }
        }
        assert_eq!(
            joined,
            Vec::<&str>::new(),
            "markers whose line was joined onto the rule"
        );
        let split_across = good.replace(
            "9. Rule 9 \"q9\".\n",
            "9. Rule 9 \"q\n   9\" wrapped mid-quote.\n",
        );
        assert_eq!(
            kdf_caller_rule_errors(&split_across, &phrases),
            ["the numbered caller rules does not state \"\\\"q9\\\"\""]
        );
        let shifted = good.replace(
            "8. Rule 8 \"q8\".\n9. Rule 9 \"q9\".\n",
            "8. Rule 8 \"q8\". \"q9\"\n9. Rule 9 [quotation omitted].\n",
        );
        assert_ne!(shifted, good);
        assert_eq!(
            kdf_caller_rule_errors(&shifted, &phrases),
            ["caller rule 9 does not state \"\\\"q9\\\"\""]
        );
    }

    #[test]
    fn a_block_start_indented_below_the_rule_content_does_not_join_the_rule() {
        let lead = "**KDF caller rules.** The module cannot check these nine rules:\n\n";
        let rules = "1. Rule 1 \"q1\".\n2. Rule 2 \"q2\".\n3. Rule 3 \"q3\".\n\
                     4. Rule 4 \"q4\".\n5. Rule 5 \"q5\".\n6. Rule 6 \"q6\".\n\
                     7. Rule 7 \"q7\".\n8. Rule 8 \"q8\".\n9. Rule 9 \"q9\".\n";
        let phrases = [(1, "\"q1\""), (9, "\"q9\"")];
        let good = format!("{lead}{rules}\n**PBKDF2 (IG D.N).**\n");
        let missing = ["the numbered caller rules does not state \"\\\"q9\\\"\""];
        let mut joined = Vec::new();
        for marker in [" > ", " -\t", "  > ", "  - ", "  1) ", " # ", "  ***\n"] {
            let interrupted = good.replace(
                "9. Rule 9 \"q9\".\n",
                &format!("9. Rule 9 [quotation omitted].\n{marker}\"q9\"\n"),
            );
            assert_ne!(interrupted, good);
            if kdf_caller_rule_errors(&interrupted, &phrases) != missing {
                joined.push(marker);
            }
        }
        assert_eq!(
            joined,
            Vec::<&str>::new(),
            "markers indented below the content of `9. ` whose line was joined onto the rule"
        );
        // A line indented to the rule's content stays inside the list item,
        // whatever block it opens there (CommonMark 0.31.2 §5.2).
        for inside in ["   > ", "   - ", "    "] {
            let nested = good.replace(
                "9. Rule 9 \"q9\".\n",
                &format!("9. Rule 9, wrapped\n{inside}onto \"q9\".\n"),
            );
            assert_ne!(nested, good);
            assert_eq!(
                kdf_caller_rule_errors(&nested, &phrases),
                Vec::<String>::new(),
                "{inside:?}"
            );
        }
        // `10. ` puts the content at four columns, so three spaces fall short.
        let ten = "1. Rule 1 \"q1\".\n10. Rule 10 [quotation omitted].\n   > \"q9\"\n";
        let ten_rules = kdf_caller_rule_items(&format!("{lead}{ten}")).expect("heading");
        assert_eq!(
            ten_rules,
            ["1. Rule 1 \"q1\".", "10. Rule 10 [quotation omitted]."]
        );
        let ten_wrapped = ten.replace("   > ", "    > ");
        let ten_rules = kdf_caller_rule_items(&format!("{lead}{ten_wrapped}")).expect("heading");
        assert_eq!(ten_rules[1], "10. Rule 10 [quotation omitted]. > \"q9\"");
    }

    /// ISC-349: the nine caller rules of SP 800-56C Rev. 2, SP 800-108
    /// Rev. 1 and IG D.M, quoted inside the numbered list, and their count
    /// stated and listed as nine.
    #[test]
    fn policy_kdf_caller_rules() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_kdf_caller_rules");
            return;
        };
        let section = policy_section(&policy, "### 4.2 ").expect("policy has §4.2");
        let errors = kdf_caller_rule_errors(section, &KDF_CALLER_RULE_PHRASES);
        assert!(
            errors.is_empty(),
            "policy §4.2 caller rules:\n  {}",
            errors.join("\n  ")
        );
    }

    /// The names of the public `…_internal` functions declared in `src`,
    /// one entry per declaration, sorted. A declaration is public when it
    /// starts with `pub` and any of `const`, `async`, `unsafe` and
    /// `extern "…"` then `fn`. `pub(crate)`, `pub(super)` and `pub(in …)`
    /// are not exported from the crate and are left out.
    fn pub_internal_fns(src: &str) -> Vec<String> {
        let mut names: Vec<String> = src
            .lines()
            .filter_map(|l| {
                let mut tokens = l.split_whitespace();
                if tokens.next() != Some("pub") {
                    return None;
                }
                let mut tokens = tokens.skip_while(|t| {
                    matches!(*t, "const" | "async" | "unsafe" | "extern") || t.starts_with('"')
                });
                if tokens.next() != Some("fn") {
                    return None;
                }
                tokens.next().map(|rest| {
                    rest.chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect::<String>()
                })
            })
            .filter(|name| name.ends_with("_internal"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn pub_internal_fns_reads_public_declarations_only() {
        let src = "pub fn a_internal<P>(x: u8) {}\n    pub fn b_internal(\npub(crate) fn c_internal() {}\npub fn d() {}\n// pub fn e_internal\n\
                   pub const fn f_internal() {}\npub unsafe fn g_internal() {}\npub extern \"C\" fn h_internal() {}\n\
                   pub const unsafe fn i_internal() {}\npub async fn j_internal() {}\npub(super) fn k_internal() {}\n\
                   pub(in crate::x) fn l_internal() {}\npub struct m_internal;\n";
        assert_eq!(
            pub_internal_fns(src),
            [
                "a_internal",
                "b_internal",
                "f_internal",
                "g_internal",
                "h_internal",
                "i_internal",
                "j_internal"
            ]
        );
    }

    /// ISC-349: the KDF indicator is the success return, stated as what the
    /// module checks, with the SHA-512 extract and expand and every public
    /// `_internal` function of `oxicrypt-kdf` and `oxicrypt-tls-kdf` excluded
    /// by name (IG 2.4.C Additional Comment 3); the C library calls none of
    /// the `_internal` functions.
    #[test]
    fn policy_kdf_indicator() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_kdf_indicator");
            return;
        };
        let kdf_internal = [
            "derive_with_counter_internal",
            "derive_with_counter_internal",
            "derive_with_fixed_data_internal",
            "derive_with_fixed_data_internal",
            "derive_with_fixed_data_internal",
            "hkdf_expand_internal",
        ];
        let tls_internal = [
            "tls12_extended_master_secret_internal",
            "tls12_key_expansion_internal",
            "tls13_derive_secret_internal",
            "tls13_hkdf_expand_label_internal",
        ];
        assert_eq!(
            pub_internal_fns(&read_source_dir(KDF_SRC)),
            kdf_internal,
            "the public `_internal` functions of {KDF_SRC}"
        );
        assert_eq!(
            pub_internal_fns(&read_source_dir(TLS_KDF_SRC)),
            tls_internal,
            "the public `_internal` functions of {TLS_KDF_SRC}"
        );
        let ffi = read_source_dir("crates/oxicrypt-ffi/src");
        for name in kdf_internal.iter().chain(&tls_internal) {
            assert!(
                !ffi.contains(name),
                "the C library calls `{name}`, which the policy says it does not export"
            );
        }
        let section = policy_section(&policy, "### 4.2 ").expect("policy has §4.2");
        let errors = match section
            .split("\n\n")
            .find(|p| p.contains("**KDF service indicator (IG 2.4.C).**"))
        {
            None => vec!["no KDF service indicator paragraph".to_string()],
            Some(p) => missing_phrases(
                p,
                &[
                    "success return, `Ok(())` in Rust and `0` in C",
                    "except `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`",
                    "`hkdf_sha512_extract_deprecated` and `hkdf_sha512_expand_deprecated`, which return no success",
                    "inputs inside the bounds the module checks",
                    "The success of a hidden `_internal` function is not an approved service indicator",
                    "(IG 2.4.C Additional Comment 3)",
                    "`oxicrypt_kdf::hkdf_expand_internal`",
                    "`derive_with_fixed_data_internal` of `Sp800_108Counter`, `Sp800_108Feedback` and `Sp800_108DoublePipeline`",
                    "`derive_with_counter_internal` of `Sp800_108Feedback` and `Sp800_108DoublePipeline`",
                    "`oxicrypt_tls_kdf::tls12_extended_master_secret_internal`, `tls12_key_expansion_internal`, `tls13_hkdf_expand_label_internal` and `tls13_derive_secret_internal`",
                    "exist for the power-up self-tests and algorithm testing",
                    "None is exported by the C library, and none is for operator use",
                ],
            ),
        };
        assert!(
            errors.is_empty(),
            "policy §4.2 indicator:\n  {}",
            errors.join("\n  ")
        );
    }

    /// ISC-349: HKDF-Extract and HKDF-Expand over SHA-256 and SHA-384, in
    /// Rust and C, are named in the two TLS 1.3 KDF rows, profile `U` only,
    /// in the words of IG 2.4.B item 7.
    #[test]
    fn policy_hkdf_tls13_restriction() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_hkdf_tls13_restriction");
            return;
        };
        let section = policy_section(&policy, "### 4.2 ").expect("policy has §4.2");
        let rows = table_rows(section);
        let mut errors = Vec::new();
        for (id, hmac, len, hash) in [
            ("Tls13KdfSha256", "HmacSha256", 32, "sha256"),
            ("Tls13KdfSha384", "HmacSha384", 48, "sha384"),
        ] {
            let tag = format!("`Service::{id}`");
            let Some(row) = rows
                .iter()
                .find(|r| r.last().is_some_and(|c| c.contains(&tag)))
            else {
                errors.push(format!("no row names {tag}"));
                continue;
            };
            let entry = row.last().map_or("", String::as_str);
            errors.extend(
                missing_phrases(
                    entry,
                    &[
                        &format!("`oxicrypt_kdf::Hkdf::<{hmac}, {len}>::{{extract, expand}}`"),
                        &format!("`oxi_hkdf_{hash}_extract`"),
                        &format!("`oxi_hkdf_{hash}_expand`"),
                    ],
                )
                .into_iter()
                .map(|e| format!("the {tag} row {e}")),
            );
            if row.get(3).map(String::as_str) != Some("U") {
                errors.push(format!("the {tag} row is not `U` only"));
            }
        }
        errors.extend(missing_phrases(
            section,
            &["\"the TLS v1.3 KDF (CVL) shall only be used within the context of the TLS 1.3 protocol\""],
        ));
        assert!(
            errors.is_empty(),
            "policy §4.2 TLS 1.3 restriction:\n  {}",
            errors.join("\n  ")
        );
    }

    /// §9.1 has one SSP row per KDF secret, each with its zeroization, and no
    /// combined HKDF / SP 800-108 row.
    #[test]
    fn policy_kdf_ssp_rows() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_kdf_ssp_rows");
            return;
        };
        let section = policy_section(&policy, "### 9.1 ").expect("policy has §9.1");
        let rows = table_rows(section);
        let mut errors = Vec::new();
        for name in [
            "HKDF input keying material",
            "HKDF PRK",
            "HKDF output keying material",
            "SP 800-108 key-derivation key `K_IN`",
            "SP 800-108 output",
            "PBKDF2 password",
            "PBKDF2 master key",
        ] {
            let mine: Vec<&Vec<String>> = rows
                .iter()
                .filter(|r| r.first().is_some_and(|c| c == name))
                .collect();
            match mine.as_slice() {
                [row] if row.iter().any(|c| c.contains("zeroiz")) => {}
                [_] => errors.push(format!("the {name:?} row states no zeroization")),
                _ => errors.push(format!("{} rows for {name:?}, expected 1", mine.len())),
            }
        }
        if rows.iter().any(|r| {
            r.first()
                .is_some_and(|c| c.starts_with("HKDF / SP 800-108"))
        }) {
            errors.push("the combined HKDF / SP 800-108 row remains".to_string());
        }
        assert!(errors.is_empty(), "policy §9.1:\n  {}", errors.join("\n  "));
    }

    /// ISC-349: the §10.1 KDF row names as many entries as
    /// `oxicrypt_kdf::KATS` holds, 44, and no HKDF over SHA-1.
    #[test]
    fn policy_kdf_self_test_row() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_kdf_self_test_row");
            return;
        };
        let entries = kats_len(&read_source_dir(KDF_SRC)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            entries, 44,
            "`oxicrypt_kdf::KATS` read as {entries} entries"
        );
        let section = policy_section(&policy, "### 10.1 ").expect("policy has §10.1");
        let rows = table_rows(section);
        let mine: Vec<&Vec<String>> = rows
            .iter()
            .filter(|r| r.last().is_some_and(|c| c.contains("`oxicrypt_kdf::KATS`")))
            .collect();
        let [row] = mine.as_slice() else {
            panic!(
                "{} §10.1 rows name `oxicrypt_kdf::KATS`, expected 1",
                mine.len()
            );
        };
        let text = row.join(" | ");
        let mut errors = missing_phrases(&text, &[&format!("({entries} entries: 10 HKDF")]);
        for gone in ["HKDF-SHA-1", "HKDF with each of the eleven"] {
            if text.contains(gone) {
                errors.push(format!("the row names {gone:?}"));
            }
        }
        assert!(
            errors.is_empty(),
            "policy §10.1:\n  {}",
            errors.join("\n  ")
        );
    }

    /// ISC-308: no paragraph of the policy describes the
    /// `kdf-components / tls` algorithm.
    #[test]
    fn policy_no_kdf_components_tls() {
        let Some(policy) = read_policy() else {
            skip_without_policy("policy_no_kdf_components_tls");
            return;
        };
        let found = kdf_components_tls_in_policy(&policy).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            found.is_empty(),
            "the policy describes `kdf-components / tls`: {found:?}"
        );
    }

    #[test]
    fn the_kdf_components_reader_catches_what_it_must() {
        let vendor = "### 11.4 Vendor testing\n\n| `TLS-v1.2` | `KDF` | `RFC7627` | AFT |\n";
        assert_eq!(kdf_components_tls_in_policy(vendor), Ok(Vec::new()));
        assert!(kdf_components_tls_in_policy("# README\n\nNothing here.\n").is_err());
        assert!(kdf_components_tls_in_policy("### 11.4 Vendor testing\n\nACVP.\n").is_err());
        assert_eq!(
            kdf_components_tls_paragraphs("The `kdf_components` handler for TLS 1.2 was tested."),
            ["The `kdf_components` handler for TLS 1.2 was tested."]
        );
        assert_eq!(
            kdf_components_tls_paragraphs("The components of the KDF in TLS 1.2."),
            Vec::<String>::new()
        );
        let long = format!("kdf-components / tls {}", "x".repeat(100));
        assert_eq!(
            kdf_components_tls_paragraphs(&long),
            [long.chars().take(80).collect::<String>()]
        );
        assert_eq!(
            kdf_components_tls_in_policy(&format!("{vendor}\nKDF components (TLS) are tested."))
                .map(|found| found.len()),
            Ok(1)
        );
        assert_eq!(
            kdf_components_tls_paragraphs("**R23 kdf-components / tls coverage.** R23 adds it.")
                .len(),
            1
        );
        assert_eq!(
            kdf_components_tls_paragraphs("| `kdf-components` | `tls` | `1.0` | AFT |").len(),
            1
        );
        assert_eq!(
            kdf_components_tls_paragraphs(
                "| `TLS-v1.2` | `KDF` | `RFC7627` |\n\n`kdf-components` / `ssh`"
            )
            .len(),
            0
        );
    }

    // ----- the ABI 5 entry of the roadmap: the typed DRBG handle functions -----

    /// The five functions each typed DRBG handle declares, as the roadmap
    /// names them: `_generate` is `_generate_df` for CTR_DRBG, so six
    /// spellings name five functions.
    const TYPED_DRBG_FUNCTIONS: [&str; 6] = [
        "_new",
        "_instantiate_from_module",
        "_reseed_from_module",
        "_generate",
        "_generate_df",
        "_free",
    ];

    /// The typed DRBG handles `header` declares, as the prefix their C
    /// function names share: each declared `oxi_<construction>_drbg_<variant>_instantiate_from_module`
    /// gives `oxi_<construction>_drbg_<variant>`. Only the typed handles
    /// have that function; the shared `OxiDrbg` handle instantiates with
    /// `oxi_drbg_instantiate`. Names inside `/* */` and `//` comments, and
    /// names not followed by `(`, are not declarations.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "byte offsets into a file held in memory, which cannot overflow usize"
    )]
    fn typed_drbg_prefixes(header: &str) -> BTreeSet<String> {
        let mut code = String::new();
        let mut rest = header;
        while let Some(open) = rest.find("/*") {
            code.push_str(&rest[..open]);
            rest = rest[open + 2..]
                .find("*/")
                .map_or("", |close| &rest[open + 2 + close + 2..]);
        }
        code.push_str(rest);
        let code = code_only(&code);
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let mut out = BTreeSet::new();
        for (at, _) in code.match_indices("oxi_") {
            if code[..at].chars().next_back().is_some_and(ident) {
                continue;
            }
            let name: String = code[at..].chars().take_while(|&c| ident(c)).collect();
            let declared = code[at + name.len()..].trim_start().starts_with('(');
            let parts: Vec<&str> = name.split('_').collect();
            if declared
                && parts.len() == 7
                && parts[2] == "drbg"
                && name.ends_with("_instantiate_from_module")
            {
                out.insert(parts[..4].join("_"));
            }
        }
        out
    }

    /// The text of the ABI 5 entry of a roadmap: from its `**ABI 5 cutover.**`
    /// bullet to the next top-level bullet or heading.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "byte offsets into a file held in memory, which cannot overflow usize"
    )]
    fn abi5_entry(roadmap: &str) -> Option<&str> {
        let start = roadmap.find("- **ABI 5 cutover.**")?;
        let rest = &roadmap[start..];
        let next_bullet = rest[1..].find("\n- ").map(|i| i + 1);
        let next_heading = rest.find("\n#");
        let end = next_bullet
            .into_iter()
            .chain(next_heading)
            .min()
            .unwrap_or(rest.len());
        Some(&rest[..end])
    }

    /// Expands each `{a,b}` group of a backticked name into one name per
    /// alternative.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "byte offsets into a name held in memory, which cannot overflow usize"
    )]
    fn expand_braces(name: &str) -> Vec<String> {
        match (name.find('{'), name.find('}')) {
            (Some(open), Some(close)) if open < close => name[open + 1..close]
                .split(',')
                .flat_map(|alt| {
                    expand_braces(&format!("{}{alt}{}", &name[..open], &name[close + 1..]))
                })
                .collect(),
            _ => vec![name.to_owned()],
        }
    }

    /// The line of the ABI 5 entry of `roadmap` that removes the typed DRBG
    /// handle functions, found by its count: five functions for each of
    /// the `handles` typed handles.
    fn typed_drbg_line(roadmap: &str, handles: usize) -> Option<&str> {
        let phrase = format!("{} typed DRBG handle functions", handles.saturating_mul(5));
        abi5_entry(roadmap)?.lines().find(|l| l.contains(&phrase))
    }

    /// Whether the ABI 5 entry of `roadmap` has the line removing the typed
    /// DRBG handle functions, and that line names each spelling of
    /// [`TYPED_DRBG_FUNCTIONS`] and exactly the DRBG prefixes `prefixes`.
    fn roadmap_lists_typed_drbgs(roadmap: &str, prefixes: &BTreeSet<String>) -> bool {
        let Some(line) = typed_drbg_line(roadmap, prefixes.len()) else {
            return false;
        };
        let names: BTreeSet<String> = line
            .split('`')
            .skip(1)
            .step_by(2)
            .flat_map(expand_braces)
            .collect();
        let listed_prefixes: BTreeSet<String> = names
            .iter()
            .filter(|n| n.starts_with("oxi_") && n.contains("_drbg_"))
            .cloned()
            .collect();
        TYPED_DRBG_FUNCTIONS.iter().all(|f| names.contains(*f)) && &listed_prefixes == prefixes
    }

    /// The ABI 5 entry of `ROADMAP.md` lists the typed DRBG handle functions
    /// the C header declares: their count, each of their five functions and
    /// every typed handle the header declares, and no other.
    #[test]
    fn roadmap_abi5_entry_lists_typed_drbg_functions() {
        let roadmap = read_doc("ROADMAP.md");
        let prefixes = typed_drbg_prefixes(&read_doc(FFI_HEADER));
        assert!(!prefixes.is_empty(), "{FFI_HEADER} declares no typed DRBG");
        assert!(
            roadmap_lists_typed_drbgs(&roadmap, &prefixes),
            "the ABI 5 entry of ROADMAP.md must list the {} typed DRBG handle functions of {prefixes:?}",
            prefixes.len().saturating_mul(5)
        );

        // Positive controls: the entry without the line, the line outside the
        // ABI 5 entry, a prefix missing, a function missing and a header with
        // one more typed handle are refused.
        let line = typed_drbg_line(&roadmap, prefixes.len()).expect("the line");
        let removed = roadmap.replacen(&format!("{line}\n"), "", 1);
        assert_ne!(removed, roadmap);
        assert!(!roadmap_lists_typed_drbgs(&removed, &prefixes));
        let moved = format!("{removed}\n## Elsewhere\n\n{line}\n");
        assert!(!roadmap_lists_typed_drbgs(&moved, &prefixes));
        let no_prefix = roadmap.replacen("{aes128,aes192,aes256}", "{aes128,aes192}", 1);
        assert_ne!(no_prefix, roadmap);
        assert!(!roadmap_lists_typed_drbgs(&no_prefix, &prefixes));
        let no_function = roadmap.replacen("`_reseed_from_module`", "reseed", 1);
        assert_ne!(no_function, roadmap);
        assert!(!roadmap_lists_typed_drbgs(&no_function, &prefixes));
        let mut more = prefixes.clone();
        more.insert("oxi_ctr_drbg_aes512".to_owned());
        assert!(!roadmap_lists_typed_drbgs(&roadmap, &more));
        assert_eq!(
            expand_braces("oxi_hash_drbg_{sha256,sha384}"),
            ["oxi_hash_drbg_sha256", "oxi_hash_drbg_sha384"]
        );
    }

    /// Control for `roadmap_abi5_entry_lists_typed_drbg_functions`: the
    /// header reader takes a typed handle from its declared
    /// `_instantiate_from_module` function only, not from a comment, a
    /// longer name, another function of the handle or the shared handle.
    #[test]
    fn the_typed_drbg_reader_reads_declarations_only() {
        let header = "\
/* int oxi_hmac_drbg_sha224_instantiate_from_module(void); */
// int oxi_hash_drbg_sha224_instantiate_from_module(void);
int oxi_hmac_drbg_sha256_instantiate_from_module(OxiHmacDrbgSha256 *handle,
                                                 const uint8_t *p);
int oxi_ctr_drbg_aes128_instantiate_from_module (OxiCtrDrbgAes128 *handle);
int oxi_hash_drbg_sha256_new(OxiHashDrbgSha256 **out_handle);
int oxi_drbg_instantiate(OxiDrbg *handle);
int xoxi_ctr_drbg_aes192_instantiate_from_module(void);
/* see oxi_ctr_drbg_aes256_instantiate_from_module */
`oxi_hash_drbg_sha512_instantiate_from_module` is named here.
";
        let got = typed_drbg_prefixes(header);
        let want: BTreeSet<String> = ["oxi_ctr_drbg_aes128", "oxi_hmac_drbg_sha256"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(got, want);
    }

    // ----- The GCM text limit -----

    /// The value of the one declaration of `GCM_MAX_TEXT_LEN` in `src`, as
    /// written, or why there is not exactly one.
    fn gcm_text_limit(src: &str) -> Result<&str, String> {
        let declarations: Vec<&str> = src
            .lines()
            .filter_map(|line| line.strip_prefix("const GCM_MAX_TEXT_LEN: u64 = "))
            .filter_map(|rest| rest.strip_suffix(';'))
            .collect();
        match declarations.as_slice() {
            [value] => Ok(value),
            found => Err(format!("{} declarations of GCM_MAX_TEXT_LEN", found.len())),
        }
    }

    /// Why the GCM text limits of two sources differ, or `None`.
    fn gcm_text_limit_fault(module: &str, crate_src: &str) -> Option<String> {
        match (gcm_text_limit(module), gcm_text_limit(crate_src)) {
            (Ok(a), Ok(b)) if a == b => None,
            (a, b) => Some(format!("module {a:?}, oxicrypt crate {b:?}")),
        }
    }

    /// The `oxicrypt` crate declares the GCM text limit once, with the value
    /// of the module's, for the two methods that allocate their output.
    #[test]
    fn gcm_text_limit_matches() {
        let module = read_source("crates/oxicrypt-aes/src/modes.rs");
        let crate_src = read_source("oxicrypt/src/ops.rs");
        assert_eq!(gcm_text_limit_fault(&module, &crate_src), None);
    }

    /// Control for `gcm_text_limit_matches`: one changed digit, a missing
    /// declaration and a second one are each a fault.
    #[test]
    fn the_gcm_text_limit_check_catches_what_it_must() {
        let module = "const GCM_MAX_TEXT_LEN: u64 = (1 << 36) - 32;\n";
        assert_eq!(gcm_text_limit_fault(module, module), None);
        for other in [
            "const GCM_MAX_TEXT_LEN: u64 = (1 << 36) - 31;\n".to_owned(),
            "const GCM_MAX_TEXT_LEN: u64 = (1 << 35) - 32;\n".to_owned(),
            String::new(),
            module.repeat(2),
        ] {
            assert!(gcm_text_limit_fault(module, &other).is_some(), "{other}");
            assert!(gcm_text_limit_fault(&other, module).is_some(), "{other}");
        }
    }

    // ----- the hash, HMAC and Hash_DRBG benchmark cases -----

    /// A case of the benchmark suite: a function its file registers with
    /// criterion, and the code that function's body holds.
    struct BenchmarkCase {
        name: &'static str,
        file: &'static str,
        function: &'static str,
        code: &'static [&'static str],
    }

    const fn benchmark_case(
        name: &'static str,
        file: &'static str,
        function: &'static str,
        code: &'static [&'static str],
    ) -> BenchmarkCase {
        BenchmarkCase {
            name,
            file,
            function,
            code,
        }
    }

    const HASH_BENCH: &str = "benches/benches/hash.rs";
    const HMAC_BENCH: &str = "benches/benches/hmac.rs";
    const DRBG_BENCH: &str = "benches/benches/drbg.rs";

    const UPDATE_LOOP: &str = "for _ in 0..chunks { h.update(black_box(&chunk)); }";

    /// The function that times a hash passed to it, and the code its body holds.
    const ONESHOT_HELPER: &str = "bench_oneshot";
    const ONESHOT_HELPER_CODE: [&str; 2] = [
        "for size in [64, 1024, 16384] {",
        "b.iter(|| hash(black_box(d))",
    ];

    /// The cases ISC-461 lists.
    const HASH_BENCHMARK_CASES: [BenchmarkCase; 15] = [
        benchmark_case("SHA-1", HASH_BENCH, "bench_sha1", &["Sha1"]),
        benchmark_case("SHA-224", HASH_BENCH, "bench_sha2_variants", &["sha224"]),
        benchmark_case("SHA-384", HASH_BENCH, "bench_sha2_variants", &["sha384"]),
        benchmark_case(
            "SHA-512/224",
            HASH_BENCH,
            "bench_sha2_variants",
            &["sha512_224"],
        ),
        benchmark_case(
            "SHA-512/256",
            HASH_BENCH,
            "bench_sha2_variants",
            &["sha512_256"],
        ),
        benchmark_case(
            "streaming SHA-512",
            HASH_BENCH,
            "bench_sha512_streaming",
            &[
                "Sha512::new()",
                "chunk = vec![0xCDu8; 4096];",
                "chunks: usize = 256;",
                UPDATE_LOOP,
            ],
        ),
        benchmark_case(
            "sub-block SHA-256",
            HASH_BENCH,
            "bench_sha256_sub_block",
            &[
                "Sha256::new()",
                "chunk = [0xCDu8; 16];",
                "chunks: usize = 64;",
                UPDATE_LOOP,
            ],
        ),
        benchmark_case("55 bytes", HASH_BENCH, "bench_sha256_oneshot", &["55"]),
        benchmark_case("56 bytes", HASH_BENCH, "bench_sha256_oneshot", &["56"]),
        benchmark_case("64 bytes", HASH_BENCH, "bench_sha256_oneshot", &["64"]),
        benchmark_case("111 bytes", HASH_BENCH, "bench_sha512_oneshot", &["111"]),
        benchmark_case("112 bytes", HASH_BENCH, "bench_sha512_oneshot", &["112"]),
        benchmark_case("128 bytes", HASH_BENCH, "bench_sha512_oneshot", &["128"]),
        benchmark_case(
            "HMAC-SHA-512",
            HMAC_BENCH,
            "bench_hmac_sha512",
            &["HmacSha512"],
        ),
        benchmark_case(
            "Hash_DRBG",
            DRBG_BENCH,
            "bench_hash_drbg_generate",
            &[
                "HashDrbgSha256",
                "calls_per_seed = (RESEED_OUTPUT_BITS / (8 * size as u64)).max(1);",
                "b.iter_custom(",
                "while left > 0 { drbg.reseed_from_module(",
                "let calls = left.min(calls_per_seed); let start = Instant::now(); \
                 for _ in 0..calls { drbg.generate(",
                "elapsed += start.elapsed();",
            ],
        ),
    ];

    /// The identifiers, numbers and punctuation characters of `text`.
    fn code_tokens(text: &str) -> Vec<&str> {
        text.split_inclusive(|c: char| !c.is_alphanumeric() && c != '_')
            .flat_map(|part| {
                let word = part.trim_end_matches(|c: char| !c.is_alphanumeric() && c != '_');
                [word, part[word.len()..].trim()]
            })
            .filter(|token| !token.is_empty())
            .collect()
    }

    /// Whether `text` holds `code`, whole tokens compared and layout ignored.
    fn has_code(text: &str, code: &str) -> bool {
        let wanted = code_tokens(code);
        assert!(!wanted.is_empty(), "no code to look for");
        code_tokens(text)
            .windows(wanted.len())
            .any(|w| w == wanted.as_slice())
    }

    /// The names of the `cases` that `read` shows no benchmark for: the
    /// function is absent, its body or that of the helper it calls lacks some
    /// of the code, or no `criterion_group!` that `criterion_main!` names
    /// registers it. Comments and string literals do not count.
    fn missing_benchmark_cases(
        cases: &[BenchmarkCase],
        read: impl Fn(&str) -> String,
    ) -> Vec<&'static str> {
        cases
            .iter()
            .filter(|case| {
                assert!(!case.code.is_empty(), "{} names no code", case.name);
                let source = rust_code(&read(case.file)).expect("a benchmark file parses");
                let holds = |function: &str, code: &[&str]| {
                    named_fn_body(&source, function)
                        .is_some_and(|body| code.iter().all(|code| has_code(body, code)))
                };
                let in_body = holds(case.function, case.code)
                    && (!holds(case.function, &[ONESHOT_HELPER])
                        || holds(ONESHOT_HELPER, &ONESHOT_HELPER_CODE));
                let arguments = |call: &str| -> Vec<&str> {
                    source
                        .split(call)
                        .skip(1)
                        .filter_map(|rest| rest.split(')').next())
                        .collect()
                };
                let run = arguments("criterion_main!(");
                let registered = arguments("criterion_group!(")
                    .iter()
                    .filter_map(|group| group.split_once(','))
                    .any(|(group, functions)| {
                        run.iter().any(|groups| has_code(groups, group))
                            && has_code(functions, case.function)
                    });
                !(in_body && registered)
            })
            .map(|case| case.name)
            .collect()
    }

    #[test]
    fn hash_benchmark_cases_exist() {
        let missing = missing_benchmark_cases(&HASH_BENCHMARK_CASES, read_doc);
        assert!(
            missing.is_empty(),
            "the benchmark suite has no case for: {}",
            missing.join(", ")
        );
    }

    const BENCH_LIB: &str = "benches/src/lib.rs";

    /// The call that initializes the module with the setting of the run.
    const BENCH_INIT: &str = "oxicrypt_bench::init_module();";

    /// The cases of ISC-520, which can be run under either setting.
    const SETTING_CASES: [BenchmarkCase; 4] = [
        benchmark_case(
            "SHA-256",
            HASH_BENCH,
            "bench_sha256_oneshot",
            &[BENCH_INIT, "oxicrypt_sha::sha256("],
        ),
        benchmark_case(
            "HMAC-SHA-256",
            HMAC_BENCH,
            "bench_hmac_sha256",
            &[BENCH_INIT, "HmacSha256::new("],
        ),
        benchmark_case(
            "AES",
            "benches/benches/aes.rs",
            "bench_aes256_ecb_block",
            &[BENCH_INIT, "oxicrypt_aes::ecb_encrypt("],
        ),
        benchmark_case(
            "GCM",
            "benches/benches/aes.rs",
            "bench_aes256_gcm_encrypt",
            &[BENCH_INIT, "gcm_encrypt("],
        ),
    ];

    /// What `init_module` in the text of `BENCH_LIB` lacks to run a benchmark
    /// under either setting, as the environment of the run chooses.
    fn missing_settings(bench_lib: &str) -> Vec<&'static str> {
        let code = code_only(bench_lib);
        let body = named_fn_body(&code, "init_module").unwrap_or_default();
        [
            "match std::env::var(\"OXI_BENCH_ACCEL\").as_deref()",
            "Ok(\"1\") => oxicrypt_module::Acceleration::On,",
            "Ok(\"0\") | Err(std::env::VarError::NotPresent) => oxicrypt_module::Acceleration::Off,",
            "other => panic!(",
            "oxicrypt_module::AlgorithmProfile::Unrestricted, acceleration,",
            "assert!( matches!( outcome, Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) ),",
            "assert_eq!(oxicrypt_module::acceleration(), acceleration);",
        ]
        .into_iter()
        .filter(|code| !has_code(body, code))
        .collect()
    }

    /// Whether the benchmark file `source` initializes the module in any way
    /// but by `BENCH_INIT`.
    fn initializes_otherwise(source: &str) -> bool {
        code_only(source).contains("initialize")
    }

    /// The SHA-256, HMAC-SHA-256, AES and GCM benchmarks can be run under
    /// either setting: each initializes the module through the one function
    /// that takes the setting from the environment, and its file initializes
    /// it in no other way. This does not show that both runs were made.
    #[test]
    fn benchmarks_can_run_under_both_settings() {
        assert!(missing_benchmark_cases(&SETTING_CASES, read_doc).is_empty());
        let bench_lib = read_doc(BENCH_LIB);
        assert_eq!(missing_settings(&bench_lib), [""; 0]);

        for line in [
            "        Ok(\"1\") => oxicrypt_module::Acceleration::On,\n",
            "        Ok(\"0\") | Err(std::env::VarError::NotPresent) => oxicrypt_module::Acceleration::Off,\n",
            "std::env::var(\"OXI_BENCH_ACCEL\").as_deref()",
            "        other => panic!(",
            "        acceleration,\n",
            "            Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized)\n",
            "    assert_eq!(oxicrypt_module::acceleration(), acceleration);\n",
        ] {
            let copy = bench_lib.replace(line, "");
            assert_ne!(copy, bench_lib, "{line:?} is not in {BENCH_LIB}");
            assert_eq!(missing_settings(&copy).len(), 1, "without {line:?}");
        }
        for case in &SETTING_CASES {
            let source = read_doc(case.file);
            assert!(!initializes_otherwise(&source), "{}", case.file);
            let first = format!("oxicrypt_module::initialize(&[]);\n{BENCH_INIT}");
            assert!(initializes_otherwise(&source.replace(BENCH_INIT, &first)));
        }
        for (file, cases) in [
            (HASH_BENCH, vec!["SHA-256"]),
            (HMAC_BENCH, vec!["HMAC-SHA-256"]),
            ("benches/benches/aes.rs", vec!["AES", "GCM"]),
        ] {
            let read = |rel: &str| {
                let text = read_doc(rel);
                if rel == file {
                    text.replace(BENCH_INIT, "")
                } else {
                    text
                }
            };
            assert_eq!(missing_benchmark_cases(&SETTING_CASES, read), cases);
        }
    }

    /// Whether `bench` and `drbg` each declare `RESEED_OUTPUT_BITS`, with the
    /// same value as written.
    fn reseed_limits_agree(bench: &str, drbg: &str) -> bool {
        let limit = |src: &str| {
            let code = code_only(src);
            let (_, rest) = code.split_once("const RESEED_OUTPUT_BITS: u64 =")?;
            let (value, _) = rest.split_once(';')?;
            Some(value.trim().to_owned())
        };
        limit(bench).is_some_and(|value| limit(drbg) == Some(value))
    }

    #[test]
    fn hash_drbg_benchmark_reseed_limit_matches_the_crate() {
        const CRATE_FILE: &str = "crates/oxicrypt-drbg/src/ctr.rs";
        assert!(
            reseed_limits_agree(&read_doc(DRBG_BENCH), &read_doc(CRATE_FILE)),
            "`RESEED_OUTPUT_BITS` differs between {DRBG_BENCH} and {CRATE_FILE}, or one lacks it"
        );
    }

    #[test]
    fn changed_reseed_limit_is_reported() {
        let bench = "const RESEED_OUTPUT_BITS: u64 = 1 << 17;\n";
        let drbg = "pub(crate) const RESEED_OUTPUT_BITS: u64 = 1 << 17;\n";
        let changed = |src: &str| src.replace("17", "16");
        assert!(reseed_limits_agree(bench, drbg));
        assert!(!reseed_limits_agree(&changed(bench), drbg));
        assert!(!reseed_limits_agree(bench, &changed(drbg)));
        assert!(!reseed_limits_agree("", ""));
    }

    #[test]
    fn missing_benchmark_case_is_reported() {
        const FIXTURE: &str = "
fn bench_a(c: &mut Criterion) {
    for size in [55, 64] {
        run(c, \"sha224\", sha224, size);
    }
}
fn bench_c(c: &mut Criterion) {
    let chunk = [0xCDu8; 16];
    let chunks: usize = 64;
    let mut h = Sha256::new();
    for _ in 0..chunks {
        h.update(black_box(&chunk));
    }
}
fn bench_oneshot(c: &mut Criterion, hash: impl Fn(&[u8])) {
    for size in [64, 1024, 16384] {
        b.iter(|| hash(black_box(d)));
    }
}
fn bench_d(c: &mut Criterion) {
    bench_oneshot(c, sha384);
}
criterion_group!(benches, bench_a, bench_c, bench_d);
criterion_main!(benches);
";
        let cases = [
            benchmark_case("digest", "a.rs", "bench_a", &["sha224"]),
            benchmark_case("length", "a.rs", "bench_a", &["55"]),
            benchmark_case(
                "updates",
                "a.rs",
                "bench_c",
                &[
                    "Sha256::new()",
                    "chunk = [0xCDu8; 16];",
                    "chunks: usize = 64;",
                    UPDATE_LOOP,
                ],
            ),
            benchmark_case("helper", "a.rs", "bench_d", &["sha384"]),
        ];
        let missing = |src: &str| missing_benchmark_cases(&cases, |_| src.to_owned());

        assert!(missing(FIXTURE).is_empty());
        for (from, to, expected) in [
            ("sha224, size", "sha256, size", vec!["digest"]),
            ("[55, 64]", "[64]", vec!["length"]),
            ("[55, 64]", "[155, 64]", vec!["length"]),
            ("[55, 64]", "[/* 55, */ 64]", vec!["length"]),
            ("        run(", "        // run(", vec!["digest"]),
            ("fn bench_a(", "fn bench_b(", vec!["digest", "length"]),
            ("benches, bench_a", "benches", vec!["digest", "length"]),
            ("0xCDu8; 16", "0xCDu8; 4096", vec!["updates"]),
            ("usize = 64", "usize = 1", vec!["updates"]),
            ("for _ in 0..chunks {", "{", vec!["updates"]),
            ("h.update(", "// h.update(", vec!["updates"]),
            ("Sha256::new", "Sha512::new", vec!["updates"]),
            ("hash(black_box(d))", "black_box(d)", vec!["helper"]),
            ("[64, 1024, 16384]", "[0usize; 0]", vec!["helper"]),
            (
                "bench_c, bench_d);",
                "bench_d);\ncriterion_group!(idle, bench_c);",
                vec!["updates"],
            ),
        ] {
            let changed = FIXTURE.replace(from, to);
            assert_ne!(changed, FIXTURE, "`{from}` is not in the fixture");
            assert_eq!(missing(&changed), expected, "`{from}` made `{to}`");
        }
    }

    // ----- SLH-DSA buffers under FIPS 205 §3.1 -----

    /// The source check of FIPS 205 §3.1 over the SLH-DSA implementation,
    /// and the Rust source text readers the TLS checks above also use.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "byte offsets into a source file held in memory, which cannot overflow usize"
    )]
    mod slh_dsa_buffers {
        use super::{BTreeMap, read_doc};

        /// The file that generates every SLH-DSA parameter set: key generation,
        /// signing and verification all run through the functions it defines.
        const SLH_DSA_IMPL: &str = "crates/oxicrypt-slh-dsa/src/slh_dsa_impl.rs";

        /// The crate's own aggregates on those paths. Each field must be
        /// `Zeroizing` or zeroized by the aggregate's `Drop` impl.
        const SLH_DSA_AGGREGATES: [&str; 3] = ["HMsgOutput", "Adrs", "ExternalPrefix"];

        /// The helpers that return values derived from `SK.seed` or `SK.prf`.
        /// Every definition of each must declare a `Zeroizing` return type.
        const SLH_DSA_SECRET_HELPERS: [&str; 6] =
            ["prf", "prf_msg", "chain", "f", "fors_sk_gen", "wots_secret"];

        /// A buffer allowed to stay plain: the function or aggregate it is in,
        /// its binding or field name, and one sentence saying why.
        pub(super) type Reviewed = (&'static str, &'static str, &'static str);

        /// The reviewed list for `slh_dsa_impl.rs`. Empty: every array local and
        /// aggregate field on the key generation, signing and verification paths
        /// is zeroizing. An entry is added only with its reason, and an entry
        /// that matches no plain buffer fails the check.
        const SLH_DSA_REVIEWED_PLAIN: [Reviewed; 0] = [];

        /// Floor on the number of zeroizing `let` bindings the scan must find in
        /// `slh_dsa_impl.rs`, so that a scan which skips a large part of the
        /// file fails even when every witness function is still reached.
        const SLH_DSA_MIN_ZEROIZING_LOCALS: usize = 65;

        /// Functions spread through `slh_dsa_impl.rs`, from FORS through the
        /// hyper-tree, key generation and signing to `verify_from_digest`,
        /// each of which must
        /// hold a zeroizing binding the scan finds, so a scan that stops
        /// part way through the file fails by name.
        const SLH_DSA_ZEROIZING_WITNESSES: [&str; 5] = [
            "fors_pk_from_sig",
            "ht_sign",
            "keygen_checked",
            "sign",
            "verify_from_digest",
        ];

        /// Whether a `let` binding holds an owned array, and of which kind.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum BufferKind {
            Zeroizing,
            Plain,
        }

        /// One owned array the scan found.
        #[derive(Debug)]
        struct Buffer {
            owner: String,
            name: String,
            kind: BufferKind,
            line: usize,
        }

        /// `src` with comments and the contents of string and char literals
        /// replaced by spaces, newlines kept, so byte offsets and line
        /// numbers are those of `src`. Handles nested block comments,
        /// escapes, byte strings and `r` raw strings. A raw byte string
        /// (`br"…"`) is read as an ordinary string, so one containing `"`
        /// is not blanked correctly. A char literal is recognised when it is
        /// an escape or one byte long; any other `'`, a multi-byte
        /// character literal included, is taken as a lifetime.
        pub(super) fn blank_comments_and_literals(src: &str) -> String {
            let b = src.as_bytes();
            let mut out = b.to_vec();
            let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
                for c in &mut out[from..to.min(b.len())] {
                    if *c != b'\n' {
                        *c = b' ';
                    }
                }
            };
            let mut i = 0usize;
            while i < b.len() {
                let rest = &b[i..];
                let prev_ident = i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
                if rest.starts_with(b"//") {
                    let end = rest
                        .iter()
                        .position(|&c| c == b'\n')
                        .map_or(b.len(), |p| i + p);
                    blank(&mut out, i, end);
                    i = end;
                } else if rest.starts_with(b"/*") {
                    let (mut depth, mut j) = (0usize, i);
                    while j < b.len() {
                        if b[j..].starts_with(b"/*") {
                            depth = depth.saturating_add(1);
                            j = j.saturating_add(2);
                        } else if b[j..].starts_with(b"*/") {
                            depth = depth.saturating_sub(1);
                            j = j.saturating_add(2);
                            if depth == 0 {
                                break;
                            }
                        } else {
                            j = j.saturating_add(1);
                        }
                    }
                    blank(&mut out, i, j);
                    i = j;
                } else if !prev_ident && (rest.starts_with(b"r\"") || rest.starts_with(b"r#")) {
                    let hashes = rest[1..].iter().take_while(|&&c| c == b'#').count();
                    let open = i.saturating_add(1).saturating_add(hashes);
                    if b.get(open) == Some(&b'"') {
                        let mut close = b"\"".to_vec();
                        close.extend(std::iter::repeat_n(b'#', hashes));
                        let body = open.saturating_add(1);
                        let end = b[body..]
                            .windows(close.len())
                            .position(|w| w == close.as_slice())
                            .map_or(b.len(), |p| body + p + close.len());
                        blank(&mut out, open, end);
                        i = end;
                    } else {
                        i = i.saturating_add(1);
                    }
                } else if rest[0] == b'"' {
                    let mut j = i.saturating_add(1);
                    while j < b.len() && b[j] != b'"' {
                        j = j.saturating_add(if b[j] == b'\\' { 2 } else { 1 });
                    }
                    let end = j.saturating_add(1).min(b.len());
                    blank(&mut out, i, end);
                    i = end;
                } else if rest[0] == b'\'' {
                    let close = if rest.get(1) == Some(&b'\\') {
                        rest.iter().skip(2).position(|&c| c == b'\'').map(|p| p + 2)
                    } else if rest.get(2) == Some(&b'\'') {
                        Some(2)
                    } else {
                        None
                    };
                    if let Some(c) = close {
                        blank(&mut out, i, i + c + 1);
                        i += c + 1;
                    } else {
                        i = i.saturating_add(1);
                    }
                } else {
                    i = i.saturating_add(1);
                }
            }
            String::from_utf8_lossy(&out).into_owned()
        }

        /// Byte offset of the bracket closing the one opening at `open`, for
        /// `(`, `[`, `{` and `<`; `<` nests only with `<` and `>`.
        pub(super) fn matching_close(text: &str, open: usize) -> Option<usize> {
            let b = text.as_bytes();
            let (o, c) = match b.get(open)? {
                b'(' => (b'(', b')'),
                b'[' => (b'[', b']'),
                b'{' => (b'{', b'}'),
                b'<' => (b'<', b'>'),
                _ => return None,
            };
            let mut depth = 0usize;
            for (j, &ch) in b.iter().enumerate().skip(open) {
                if ch == o {
                    depth = depth.saturating_add(1);
                } else if ch == c {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(j);
                    }
                }
            }
            None
        }

        /// Offset of the first byte of `targets` at or after `from` that is
        /// outside parentheses and square brackets, so the `;` of `[u8; N]`
        /// is not taken for the end of a statement or item.
        pub(super) fn first_top_level(text: &str, from: usize, targets: &[u8]) -> Option<usize> {
            let mut depth = 0usize;
            for (j, &c) in text.as_bytes().iter().enumerate().skip(from) {
                match c {
                    b'(' | b'[' => depth = depth.saturating_add(1),
                    b')' | b']' => depth = depth.saturating_sub(1),
                    _ if depth == 0 && targets.contains(&c) => return Some(j),
                    _ => {}
                }
            }
            None
        }

        /// Whether `text[at..]` starts with the keyword `word` standing alone.
        pub(super) fn keyword_at(text: &str, at: usize, word: &str) -> bool {
            let b = text.as_bytes();
            let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
            text[at..].starts_with(word)
                && (at == 0 || !is_ident(b[at - 1]))
                && b.get(at + word.len()).is_none_or(|&c| !is_ident(c))
        }

        /// The identifier starting at `at`, or empty.
        pub(super) fn ident_at(text: &str, at: usize) -> &str {
            let len = text[at..]
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                .count();
            &text[at..at + len]
        }

        /// [`test_items_blanked`], failing the calling check on an attribute
        /// that does not stand on an item.
        pub(super) fn without_test_items(blanked: &str) -> String {
            test_items_blanked(blanked).unwrap_or_else(|e| panic!("{e}"))
        }

        /// The first token after the attribute that ends just before `from`,
        /// any further attributes and a visibility: an item keyword, or a
        /// macro name followed by `!`; `unsafe` and `async` count as item
        /// keywords, so an `unsafe { … }` or `async { … }` block is taken as
        /// an item. `None` when any other word follows, such as a field
        /// name or a `let`.
        pub(super) fn item_after(text: &str, from: usize) -> Option<&str> {
            let b = text.as_bytes();
            let skip_ws = |mut at: usize| {
                while b.get(at).is_some_and(u8::is_ascii_whitespace) {
                    at = at.saturating_add(1);
                }
                at
            };
            let mut at = skip_ws(from);
            while b.get(at) == Some(&b'#') {
                let open = skip_ws(at.saturating_add(1));
                at = skip_ws(matching_close(text, open)?.saturating_add(1));
            }
            if keyword_at(text, at, "pub") {
                at = skip_ws(at.saturating_add(3));
                if b.get(at) == Some(&b'(') {
                    at = skip_ws(matching_close(text, at)?.saturating_add(1));
                }
            }
            let word = ident_at(text, at);
            let is_macro = !word.is_empty() && b.get(at.saturating_add(word.len())) == Some(&b'!');
            let is_item = matches!(
                word,
                "mod"
                    | "fn"
                    | "impl"
                    | "struct"
                    | "enum"
                    | "union"
                    | "trait"
                    | "const"
                    | "static"
                    | "use"
                    | "type"
                    | "unsafe"
                    | "extern"
                    | "async"
            );
            (is_item || is_macro).then_some(word)
        }

        /// `blanked` with every item under `#[cfg(test)]` or `#[cfg(all(test`
        /// blanked too: test code is not on a key generation, signing or
        /// verification path. An item ends at its first `;` or at the brace
        /// closing its first `{`, whichever comes first.
        ///
        /// `Err` names the line of such an attribute standing on anything but
        /// an item (a field, a statement, an expression): its extent is not
        /// an item's, and blanking to the next `{ … }` would hide whatever
        /// follows it.
        pub(super) fn test_items_blanked(blanked: &str) -> Result<String, String> {
            let mut text = blanked.to_string();
            for marker in ["#[cfg(test)]", "#[cfg(all(test"] {
                while let Some(at) = text.find(marker) {
                    let last = text.len().saturating_sub(1);
                    let attr_end = text[at..].find(']').map_or(last, |p| at.saturating_add(p));
                    let attr_close = matching_close(&text, at.saturating_add(1)).unwrap_or(last);
                    if item_after(&text, attr_close.saturating_add(1)).is_none() {
                        let line = text[..at].matches('\n').count().saturating_add(1);
                        return Err(format!(
                            "line {line}: `{marker}` does not stand on an item, so the test \
                             code it marks cannot be told apart from what follows it"
                        ));
                    }
                    let end = match first_top_level(&text, attr_end, b"{;") {
                        Some(b) if text.as_bytes()[b] == b'{' => {
                            matching_close(&text, b).unwrap_or(last)
                        }
                        Some(s) => s,
                        None => last,
                    };
                    let blanked_item: String = text[at..=end]
                        .chars()
                        .map(|c| if c == '\n' { '\n' } else { ' ' })
                        .collect();
                    text.replace_range(at..=end, &blanked_item);
                }
            }
            Ok(text)
        }

        /// Every `fn` in `text` with its declared return type (empty for none),
        /// and the byte range of its body.
        pub(super) fn functions(text: &str) -> Vec<(String, String, usize, usize)> {
            let mut out = Vec::new();
            let mut from = 0usize;
            while let Some(p) = text[from..].find("fn ") {
                let at = from + p;
                from = at + 3;
                if !keyword_at(text, at, "fn") {
                    continue;
                }
                let name = ident_at(text, at + 3).to_string();
                let Some(paren) = text[at..].find('(').map(|q| at + q) else {
                    continue;
                };
                let Some(close) = matching_close(text, paren) else {
                    continue;
                };
                let Some(body) = first_top_level(text, close.saturating_add(1), b"{;") else {
                    continue;
                };
                if text.as_bytes()[body] == b';' {
                    continue;
                }
                let sig = text[close + 1..body].trim();
                let ret = sig
                    .strip_prefix("->")
                    .map(|r| r.split(" where ").next().unwrap_or(r).trim().to_string())
                    .unwrap_or_default();
                let end = matching_close(text, body).unwrap_or(text.len());
                out.push((name, ret, body, end));
            }
            out
        }

        /// The kind of owned array a `let` binding holds, from its type
        /// annotation or else its initializer; `None` when it holds none.
        fn classify_let(
            annotation: Option<&str>,
            init: &str,
            returns: &BTreeMap<String, Vec<String>>,
        ) -> Option<BufferKind> {
            if let Some(ty) = annotation {
                return classify_annotation(ty);
            }
            let init = init.trim_start();
            if init.is_empty() {
                return Some(BufferKind::Plain);
            }
            let mut depth = 0usize;
            let end = init
                .bytes()
                .position(|c| {
                    match c {
                        b'(' | b'[' | b'{' => depth = depth.saturating_add(1),
                        b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                    c == b';' && depth == 0
                })
                .unwrap_or(init.len());
            let stmt = init[..end].trim_end();
            // A block, parenthesized, `if` or `match` value, a dereference or
            // an array expression: the scan cannot name it, so it needs an
            // annotation.
            let opaque = ["{", "(", "if ", "match ", "*", "["]
                .iter()
                .any(|s| stmt.starts_with(s));
            if opaque {
                return Some(BufferKind::Plain);
            }
            // A struct literal is an aggregate, which `unwiped_fields` checks.
            let head = stmt
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                .next()
                .unwrap_or("");
            let after_head = stmt[head.len()..].trim_start();
            if head.starts_with(|c: char| c.is_ascii_uppercase()) && after_head.starts_with('{') {
                return None;
            }
            let calls = chain_calls(stmt);
            if calls.is_empty() {
                return no_call_kind(stmt);
            }
            let wraps = stmt.starts_with("Zeroizing::new(")
                || stmt.starts_with("oxicrypt_zeroize::Zeroizing::new(");
            if wraps && calls.len() == 1 {
                return Some(BufferKind::Zeroizing);
            }
            if calls
                .iter()
                .any(|c| call_kind(c, returns) == Some(BufferKind::Plain))
            {
                return Some(BufferKind::Plain);
            }
            calls.last().and_then(|c| call_kind(c, returns))
        }

        /// Calls known to return a plain array though defined outside the
        /// file: the SHA-2 digests and integer byte conversions.
        const ARRAY_RETURNING: [&str; 4] =
            ["finalize", "finalize_with", "to_be_bytes", "to_le_bytes"];

        /// What one call of a chain yields: `Zeroizing` for a function of the
        /// file returning a `Zeroizing` type, plain for one returning an array
        /// or for an external call outside [`NON_ARRAY_EXTERNAL`], and `None`
        /// for a non-array result.
        fn call_kind(callee: &str, returns: &BTreeMap<String, Vec<String>>) -> Option<BufferKind> {
            if ARRAY_RETURNING.contains(&callee) {
                return Some(BufferKind::Plain);
            }
            // The value a function yields, inside a `Result` if it has one.
            let value_kind = |ret: &str| {
                let inner = ret
                    .strip_prefix("Result<")
                    .and_then(|r| r.strip_suffix('>'))
                    .and_then(|r| split_top_level(r).first().copied())
                    .unwrap_or(ret);
                classify_annotation(inner)
            };
            match returns.get(callee) {
                Some(rets)
                    if rets
                        .iter()
                        .any(|r| value_kind(r) == Some(BufferKind::Plain)) =>
                {
                    Some(BufferKind::Plain)
                }
                Some(rets) if rets.iter().any(|r| value_kind(r).is_some()) => {
                    Some(BufferKind::Zeroizing)
                }
                Some(_) => None,
                None if NON_ARRAY_EXTERNAL.contains(&callee) => None,
                // A callee defined elsewhere may return an array: the binding
                // needs a type annotation that names what it holds.
                None => Some(BufferKind::Plain),
            }
        }

        /// The names of the calls of `stmt` outside its brackets, in order:
        /// the method chain and the call it starts from. A turbofish
        /// (`name::<..>(`) is dropped before the name is read.
        fn chain_calls(stmt: &str) -> Vec<&str> {
            let b = stmt.as_bytes();
            let mut out = Vec::new();
            let mut depth = 0usize;
            for (j, &c) in b.iter().enumerate() {
                match c {
                    b'(' if depth == 0 => {
                        let mut pre = stmt[..j].trim_end();
                        if pre.ends_with('>')
                            && let Some(open) = pre.rfind("::<")
                        {
                            pre = &pre[..open];
                        }
                        let name = pre
                            .rsplit(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                            .next()
                            .unwrap_or("");
                        if !name.is_empty() {
                            out.push(name);
                        }
                        depth += 1;
                    }
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            out
        }

        /// An initializer with no call passes only as a literal, a cast, an
        /// arithmetic or an index expression; a bare path or field could be
        /// an array, so it needs an annotation.
        fn no_call_kind(stmt: &str) -> Option<BufferKind> {
            let s = stmt.trim_end_matches('?').trim();
            // A string or char literal is blanked to spaces before the scan.
            let literal = s.is_empty()
                || s.starts_with(|c: char| c.is_ascii_digit())
                || s.starts_with(['\'', '"', '-'])
                || s.starts_with("b'")
                || s == "true"
                || s == "false";
            let cast = s.contains(" as ");
            let arithmetic = [
                " + ", " - ", " * ", " / ", " % ", " << ", " >> ", " & ", " | ", " ^ ",
            ]
            .iter()
            .any(|op| s.contains(op));
            let index = s.ends_with(']');
            if literal || cast || arithmetic || index {
                None
            } else {
                Some(BufferKind::Plain)
            }
        }

        /// The kind a type annotation gives a binding: `Zeroizing` when it
        /// begins with `Zeroizing<`, plain when it is `_` or contains an
        /// array type `[T; N]` that is not behind `&`, `None` otherwise.
        fn classify_annotation(ty: &str) -> Option<BufferKind> {
            let ty = ty.trim();
            if ty.starts_with("Zeroizing<") || ty.starts_with("oxicrypt_zeroize::Zeroizing<") {
                return Some(BufferKind::Zeroizing);
            }
            if ty == "_" {
                return Some(BufferKind::Plain);
            }
            let owned_array = ty.match_indices('[').any(|(p, _)| {
                let is_array = ty[p..].split(']').next().is_some_and(|i| i.contains(';'));
                let before = ty[..p].trim_end();
                let before = before.strip_suffix("mut").unwrap_or(before).trim_end();
                let referenced = before.ends_with('&')
                    || before
                        .rsplit_once('&')
                        .is_some_and(|(_, life)| life.starts_with('\'') && !life.contains(' '));
                is_array && !referenced
            });
            owned_array.then_some(BufferKind::Plain)
        }

        /// Calls defined outside `slh_dsa_impl.rs` whose results on these
        /// paths are not arrays: the hash constructors, the self-test token,
        /// and `split_at_mut`, which yields two borrowed slices. Any other
        /// external call bound by `let` needs a type annotation.
        const NON_ARRAY_EXTERNAL: [&str; 4] = [
            "new_with",
            "new_internal",
            "require_self_test_started_token",
            "split_at_mut",
        ];

        /// Every `let` binding of an owned array in `src` outside test items,
        /// with the innermost function it is in. `non_array` names further
        /// calls defined outside `src` whose results are not arrays.
        fn array_locals(src: &str, non_array: &[&str]) -> Vec<Buffer> {
            let text = without_test_items(&blank_comments_and_literals(src));
            let fns = functions(&text);
            let mut returns: BTreeMap<String, Vec<String>> = non_array
                .iter()
                .map(|name| ((*name).to_string(), vec![String::new()]))
                .collect();
            for (name, ret, _, _) in &fns {
                returns.entry(name.clone()).or_default().push(ret.clone());
            }
            let mut out = Vec::new();
            let mut from = 0usize;
            while let Some(p) = text[from..].find("let ") {
                let at = from + p;
                from = at + 4;
                if !keyword_at(&text, at, "let") {
                    continue;
                }
                // `if let` and `while let` bind by pattern, which the scan does
                // not follow.
                let before = text[..at].trim_end();
                if before.ends_with("if") || before.ends_with("while") {
                    continue;
                }
                let mut rest = text[at + 4..].trim_start();
                rest = rest.strip_prefix("mut ").unwrap_or(rest).trim_start();
                let (eq, init) = match top_level_eq(rest) {
                    Some(eq) => (eq, &rest[eq + 1..]),
                    None => (first_top_level(rest, 0, b";").unwrap_or(rest.len()), ""),
                };
                let (pattern, annotation) = match rest[..eq].split_once(':') {
                    Some((pat, ty)) => (pat.trim(), Some(ty.trim())),
                    None => (rest[..eq].trim(), None),
                };
                let Some(kind) = classify_let(annotation, init, &returns) else {
                    continue;
                };
                let owner = fns
                    .iter()
                    .filter(|(_, _, s, e)| *s < at && at < *e)
                    .min_by_key(|(_, _, s, e)| e - s)
                    .map_or_else(|| "<item>".to_string(), |f| f.0.clone());
                out.push(Buffer {
                    owner,
                    name: pattern.to_string(),
                    kind,
                    line: text[..at].matches('\n').count() + 1,
                });
            }
            out
        }

        /// Offset of the `=` that ends a `let` pattern and annotation: the first
        /// lone `=` outside brackets.
        fn top_level_eq(s: &str) -> Option<usize> {
            let b = s.as_bytes();
            let mut depth = 0i32;
            for (j, &c) in b.iter().enumerate() {
                match c {
                    b'(' | b'[' | b'<' | b'{' => depth = depth.saturating_add(1),
                    b')' | b']' | b'>' | b'}' => depth = depth.saturating_sub(1),
                    b'=' if depth == 0 && b.get(j + 1) != Some(&b'=') => return Some(j),
                    b';' if depth == 0 => return None,
                    _ => {}
                }
            }
            None
        }

        /// Whether a `cfg` attribute stands on the item or statement of `text`
        /// that `at` is in.
        fn under_cfg(text: &str, at: usize) -> bool {
            let start = text[..at].rfind([';', '{', '}']).map_or(0, |p| p + 1);
            text[start..at].contains("cfg")
        }

        /// Fields of `struct name { .. }` in `text` that are neither `Zeroizing`
        /// nor zeroized whole by `impl Drop for name`, as `(name, field)`. A
        /// wipe that a `cfg` attribute can remove, or inside a block of its
        /// own, does not count.
        pub(super) fn unwiped_fields(text: &str, name: &str) -> Vec<(String, String)> {
            let missing = || vec![(name.to_string(), "<missing>".to_string())];
            let Some(at) = text.find(&format!("struct {name} {{")) else {
                return missing();
            };
            let open = at + text[at..].find('{').unwrap_or(0);
            let Some(close) = matching_close(text, open) else {
                return missing();
            };
            let drop_body = text
                .find(&format!("impl Drop for {name} {{"))
                .filter(|&d| !under_cfg(text, d))
                .and_then(|d| {
                    let o = d + text[d..].find('{')?;
                    Some(&text[o..=matching_close(text, o)?])
                })
                .unwrap_or("");
            let mut out = Vec::new();
            let mut fields = 0usize;
            for field in split_top_level(&text[open + 1..close]) {
                let Some((lhs, ty)) = field.split_once(':') else {
                    continue;
                };
                let fname = lhs.split_whitespace().last().unwrap_or("").to_string();
                fields = fields.saturating_add(1);
                // The whole field is the call's one argument: as it is, an
                // integer as a slice of one, or an array of arrays flattened.
                // A part of it, such as `&mut self.bytes[..4]`, does not
                // count, and neither does what any other call makes of it.
                let whole = [
                    format!("(&mut self.{fname});"),
                    format!("(core::slice::from_mut(&mut self.{fname}));"),
                    format!("(self.{fname}.as_flattened_mut());"),
                ];
                let wiped = whole.iter().any(|whole| {
                    drop_body.match_indices(whole).any(|(at, _)| {
                        let before = &drop_body[..at];
                        let line = before.rfind('\n').map_or(before, |p| &before[p..]);
                        let callee = line.trim();
                        let is_path = callee
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'));
                        let wipes = callee
                            .rsplit("::")
                            .next()
                            .is_some_and(|function| function.starts_with("zeroize"));
                        // The braces of the `impl` and of `drop`.
                        let direct = before.matches('{').count() == before.matches('}').count() + 2;
                        is_path && wipes && direct && !under_cfg(drop_body, at)
                    })
                });
                let zeroizing = ty.trim_start().starts_with("Zeroizing<");
                if !zeroizing && !wiped {
                    out.push((name.to_string(), fname));
                }
            }
            if fields == 0 {
                return missing();
            }
            out
        }

        /// `body` split at commas outside brackets, empty pieces dropped.
        pub(super) fn split_top_level(body: &str) -> Vec<&str> {
            let mut out = Vec::new();
            let (mut depth, mut start) = (0i32, 0usize);
            for (j, c) in body.char_indices() {
                match c {
                    '(' | '[' | '<' | '{' => depth = depth.saturating_add(1),
                    ')' | ']' | '>' | '}' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => {
                        out.push(&body[start..j]);
                        start = j + 1;
                    }
                    _ => {}
                }
            }
            out.push(&body[start..]);
            out.into_iter().filter(|s| !s.trim().is_empty()).collect()
        }

        /// Everything the FIPS 205 §3.1 rule finds wrong in `src`.
        fn buffer_violations(
            src: &str,
            aggregates: &[&str],
            helpers: &[&str],
            reviewed: &[Reviewed],
        ) -> Vec<String> {
            plain_buffers(src, &[], aggregates, helpers, reviewed)
        }

        /// Every owned array of `src` that is neither zeroizing nor in
        /// `reviewed`, every field of `aggregates` that is not zeroized, every
        /// entry of `reviewed` that matches nothing or lacks its reason, and
        /// every function of `helpers` whose return type is not zeroizing.
        /// `non_array` is that of [`array_locals`].
        pub(super) fn plain_buffers(
            src: &str,
            non_array: &[&str],
            aggregates: &[&str],
            helpers: &[&str],
            reviewed: &[Reviewed],
        ) -> Vec<String> {
            let text = without_test_items(&blank_comments_and_literals(src));
            let mut plain: Vec<(String, String, String)> = array_locals(src, non_array)
                .into_iter()
                .filter(|b| b.kind == BufferKind::Plain)
                .map(|b| (b.owner, b.name, format!("line {}", b.line)))
                .collect();
            for agg in aggregates {
                for (owner, field) in unwiped_fields(&text, agg) {
                    plain.push((owner, field, "aggregate field".to_string()));
                }
            }
            let mut faults = Vec::new();
            for (owner, name, at) in &plain {
                if !reviewed.iter().any(|(o, n, _)| o == owner && n == name) {
                    faults.push(format!(
                        "{owner}: `{name}` ({at}) is neither zeroizing nor reviewed"
                    ));
                }
            }
            for (o, n, why) in reviewed {
                if !plain.iter().any(|(owner, name, _)| owner == o && name == n) {
                    faults.push(format!("reviewed entry {o}: `{n}` matches no plain buffer"));
                }
                if why.trim().is_empty() || why.trim_end_matches('.').contains(". ") {
                    faults.push(format!(
                        "reviewed entry {o}: `{n}` needs one sentence of reason"
                    ));
                }
            }
            let fns = functions(&text);
            for helper in helpers {
                let rets: Vec<&String> = fns
                    .iter()
                    .filter(|f| f.0 == *helper)
                    .map(|f| &f.1)
                    .collect();
                if rets.is_empty() {
                    faults.push(format!("helper `{helper}` is not defined"));
                }
                for ret in rets {
                    if !ret.contains("Zeroizing") {
                        faults.push(format!(
                            "helper `{helper}` returns `{ret}`, not a zeroizing type"
                        ));
                    }
                }
            }
            faults
        }

        /// FIPS 205 §3.1: local copies of inputs and sensitive intermediate data
        /// are destroyed as soon as they are no longer needed, in key
        /// generation, signing and verification.
        ///
        /// This is a source-text check: it does not prove that every copy of a
        /// secret is zeroized, nor that it is zeroized as soon as it is no
        /// longer needed. A reviewed-list entry is keyed by function and binding
        /// name, and the same names repeat across the SHA2 and SHAKE arms of a
        /// helper, so one entry covers both.
        #[test]
        fn slh_dsa_has_no_plain_intermediate_buffers() {
            let src = read_doc(SLH_DSA_IMPL);
            let faults = buffer_violations(
                &src,
                &SLH_DSA_AGGREGATES,
                &SLH_DSA_SECRET_HELPERS,
                &SLH_DSA_REVIEWED_PLAIN,
            );
            assert!(
                faults.is_empty(),
                "SLH-DSA buffers outside the FIPS 205 §3.1 rule:\n  {}",
                faults.join("\n  ")
            );
            let (missing, count) = scan_coverage(&src);
            assert!(
                missing.is_empty(),
                "the scan found no zeroizing binding in {missing:?}: it has stopped \
                 reading {SLH_DSA_IMPL} before those functions"
            );
            assert!(
                count >= SLH_DSA_MIN_ZEROIZING_LOCALS,
                "the scan found {count} zeroizing locals in {SLH_DSA_IMPL}, fewer than \
                 {SLH_DSA_MIN_ZEROIZING_LOCALS}: it has stopped reading the file"
            );
        }

        /// The functions of [`SLH_DSA_ZEROIZING_WITNESSES`] in which the scan
        /// of `src` finds no zeroizing binding, and the number of zeroizing
        /// bindings it finds.
        fn scan_coverage(src: &str) -> (Vec<&'static str>, usize) {
            let zeroizing: Vec<Buffer> = array_locals(src, &[])
                .into_iter()
                .filter(|b| b.kind == BufferKind::Zeroizing)
                .collect();
            let missing = SLH_DSA_ZEROIZING_WITNESSES
                .into_iter()
                .filter(|w| !zeroizing.iter().any(|b| b.owner == *w))
                .collect();
            (missing, zeroizing.len())
        }

        #[test]
        fn buffer_check_coverage_fails_on_a_scan_cut_short() {
            let src = read_doc(SLH_DSA_IMPL);
            let cut = src.find("fn fors_pk_from_sig").unwrap();
            let (missing, count) = scan_coverage(&src[..cut]);
            assert_eq!(missing, SLH_DSA_ZEROIZING_WITNESSES, "{count}");
            assert!(count < SLH_DSA_MIN_ZEROIZING_LOCALS, "{count}");
        }

        /// The fixture every control below starts from: one helper, one
        /// aggregate zeroized on drop, one zeroizing local, and text that only
        /// looks like code.
        const BUFFER_FIXTURE: &str = r#"
        struct Agg { bytes: [u8; 4], idx: u32 }
        impl Drop for Agg {
            fn drop(&mut self) {
                oxicrypt_zeroize::zeroize(&mut self.bytes);
                oxicrypt_zeroize::zeroize_u32(core::slice::from_mut(&mut self.idx));
            }
        }
        fn prf(k: &[u8; 4]) -> Result<Zeroizing<[u8; 4]>, Error> {
            let mut out = Zeroizing::new([0u8; 4]);
            let note = "let leaked = [0u8; 4]; }";
            // let leaked = [0u8; 4];
            out.copy_from_slice(k);
            Ok(out)
        }
        #[cfg(test)]
        mod tests {
            fn fixture() { let plain = [0u8; 4]; }
        }
    "#;

        #[test]
        fn buffer_check_passes_its_clean_fixture() {
            let faults = buffer_violations(BUFFER_FIXTURE, &["Agg"], &["prf"], &[]);
            assert!(faults.is_empty(), "{faults:?}");
            let locals = array_locals(BUFFER_FIXTURE, &[]);
            assert_eq!(locals.len(), 1, "{locals:?}");
            assert_eq!(
                (locals[0].owner.as_str(), locals[0].name.as_str()),
                ("prf", "out")
            );
            assert_eq!(locals[0].kind, BufferKind::Zeroizing);
        }

        #[test]
        fn buffer_check_reports_a_plain_secret_local() {
            let src = BUFFER_FIXTURE.replace(
                "let mut out = Zeroizing::new([0u8; 4]);",
                "let mut out = Zeroizing::new([0u8; 4]);\n let mut sk_i = [0u8; 4];",
            );
            let faults = buffer_violations(&src, &["Agg"], &["prf"], &[]);
            assert_eq!(faults.len(), 1, "{faults:?}");
            assert!(faults[0].starts_with("prf: `sk_i`"), "{faults:?}");
            let reviewed: [Reviewed; 1] = [("prf", "sk_i", "It is a fixture.")];
            assert!(buffer_violations(&src, &["Agg"], &["prf"], &reviewed).is_empty());
        }

        #[test]
        fn buffer_check_reports_plain_values_it_cannot_name() {
            for init in ["*k", "{ [0u8; 4] }", "h.finalize()", "other(k)"] {
                let src = BUFFER_FIXTURE
                    .replace("Ok(out)", &format!("let copy = {init};\n Ok(out)"))
                    .replace(
                        "#[cfg(test)]",
                        "fn other(k: &[u8; 4]) -> [u8; 4] { *k }\n #[cfg(test)]",
                    );
                let faults = buffer_violations(&src, &["Agg"], &["prf"], &[]);
                assert!(
                    faults.iter().any(|f| f.starts_with("prf: `copy`")),
                    "{init}: {faults:?}"
                );
            }
            let annotated = BUFFER_FIXTURE
                .replace("Ok(out)", "let copy: Zeroizing<[u8; 4]> = { x };\n Ok(out)");
            assert!(buffer_violations(&annotated, &["Agg"], &["prf"], &[]).is_empty());
        }

        #[test]
        fn buffer_check_reports_an_annotated_let_without_initializer() {
            let src =
                BUFFER_FIXTURE.replace("Ok(out)", "let mut tmp: [u8; 4];\n tmp = *k;\n Ok(out)");
            let faults = buffer_violations(&src, &["Agg"], &["prf"], &[]);
            assert!(
                faults.iter().any(|f| f.starts_with("prf: `tmp`")),
                "{faults:?}"
            );
            let zeroizing = BUFFER_FIXTURE.replace(
                "Ok(out)",
                "let mut tmp: Zeroizing<[u8; 4]>;\n tmp = Zeroizing::new(*k);\n Ok(out)",
            );
            assert!(buffer_violations(&zeroizing, &["Agg"], &["prf"], &[]).is_empty());
        }

        #[test]
        fn buffer_check_reports_a_value_from_an_external_call() {
            for init in [
                "<[u8; 4]>::try_from(&k[..]).unwrap()",
                "k.clone()",
                "core::array::from_fn(|i| k[i])",
                "oxicrypt_sha::sha256::Sha256::digest(k)",
            ] {
                let src =
                    BUFFER_FIXTURE.replace("Ok(out)", &format!("let copy = {init};\n Ok(out)"));
                let faults = buffer_violations(&src, &["Agg"], &["prf"], &[]);
                assert!(
                    faults.iter().any(|f| f.starts_with("prf: `copy`")),
                    "{init}: {faults:?}"
                );
            }
            for allowed in [
                "let copy: Zeroizing<[u8; 4]> = core::array::from_fn(|i| k[i]).into();",
                "let a: Adrs = a.clone();",
                "let h = Sha256::new_internal()?;",
            ] {
                let src = BUFFER_FIXTURE.replace("Ok(out)", &format!("{allowed}\n Ok(out)"));
                let faults = buffer_violations(&src, &["Agg"], &["prf"], &[]);
                assert!(faults.is_empty(), "{allowed}: {faults:?}");
            }
        }

        /// Whether the fixture with `stmt` added to `prf` reports a binding of
        /// `prf` named `name`.
        fn fixture_flags(stmt: &str, name: &str) -> bool {
            let src = BUFFER_FIXTURE
                .replace("Ok(out)", &format!("{stmt}\n Ok(out)"))
                .replace(
                    "#[cfg(test)]",
                    "fn other(k: &[u8; 4]) -> [u8; 4] { *k }\n #[cfg(test)]",
                );
            buffer_violations(&src, &["Agg"], &["prf"], &[])
                .iter()
                .any(|f| f.starts_with(&format!("prf: `{name}`")))
        }

        #[test]
        fn buffer_check_classifies_a_call_chain_by_every_call() {
            for stmt in [
                "let d = Sha256::new_with(s).finalize_with(s);",
                "let s = seed.split_at_mut(N).0.try_into().unwrap();",
                "let s = other(k).len();",
                "let a = core::array::from_fn::<u8, 4, _>(|i| k[i]);",
            ] {
                assert!(
                    fixture_flags(stmt, stmt.split(' ').nth(1).unwrap()),
                    "{stmt}"
                );
            }
            for stmt in ["let h = Sha256::new_internal()?;", "let z = prf(k)?;"] {
                assert!(
                    !fixture_flags(stmt, stmt.split(' ').nth(1).unwrap()),
                    "{stmt}"
                );
            }
        }

        #[test]
        fn buffer_check_reports_a_bare_path_or_field() {
            for stmt in ["let b = self.bytes;", "let c = arr;", "let m = h_out.md;"] {
                assert!(
                    fixture_flags(stmt, stmt.split(' ').nth(1).unwrap()),
                    "{stmt}"
                );
            }
            for stmt in [
                "let n = 4usize;",
                "let n = k[0] as u32;",
                "let n = a + b;",
                "let n = k[0];",
                "let n: &[u8; 4] = k;",
            ] {
                assert!(!fixture_flags(stmt, "n"), "{stmt}");
            }
        }

        #[test]
        fn buffer_check_reports_a_value_it_cannot_name() {
            for stmt in [
                "let c = { *k };",
                "let c = (*k).clone();",
                "let c = { k.clone() };",
            ] {
                assert!(fixture_flags(stmt, "c"), "{stmt}");
            }
            assert!(!fixture_flags("let c: usize = { k.len() };", "c"));
        }

        #[test]
        fn buffer_check_reads_the_annotation() {
            for ty in [
                "_",
                "Option<[u8; 4]>",
                "Result<[u8; 4], Error>",
                "core::mem::ManuallyDrop<[u8; 4]>",
                "(u32, [u8; 4])",
                "Vec<Zeroizing<[u8; 4]>>",
            ] {
                assert!(fixture_flags(&format!("let x: {ty} = y;"), "x"), "{ty}");
            }
            assert!(fixture_flags("let x;", "x"));
            for ty in [
                "Zeroizing<[u8; 4]>",
                "&[u8; 4]",
                "&mut [u8; 4]",
                "&'a [u8; 4]",
                "u32",
            ] {
                assert!(!fixture_flags(&format!("let x: {ty} = y;"), "x"), "{ty}");
            }
        }

        #[test]
        fn buffer_check_reports_a_partly_wiped_or_tuple_field() {
            let partial = BUFFER_FIXTURE.replace(
                "oxicrypt_zeroize::zeroize(&mut self.bytes);",
                "oxicrypt_zeroize::zeroize(&mut self.bytes[..4]);",
            );
            assert_eq!(
                buffer_violations(&partial, &["Agg"], &["prf"], &[]),
                ["Agg: `bytes` (aggregate field) is neither zeroizing nor reviewed"]
            );
            let tuple = BUFFER_FIXTURE.replace(
                "struct Agg { bytes: [u8; 4], idx: u32 }",
                "struct Agg { bytes: [u8; 4], idx: u32, pair: (Zeroizing<[u8; 4]>, [u8; 64]) }",
            );
            assert_eq!(
                buffer_violations(&tuple, &["Agg"], &["prf"], &[]),
                ["Agg: `pair` (aggregate field) is neither zeroizing nor reviewed"]
            );
        }

        #[test]
        fn buffer_check_reports_an_unwiped_aggregate_field() {
            let src = BUFFER_FIXTURE.replace("oxicrypt_zeroize::zeroize(&mut self.bytes);", "");
            let faults = buffer_violations(&src, &["Agg"], &["prf"], &[]);
            assert_eq!(
                faults,
                ["Agg: `bytes` (aggregate field) is neither zeroizing nor reviewed"]
            );
            let faults = buffer_violations(BUFFER_FIXTURE, &["Missing"], &["prf"], &[]);
            assert_eq!(faults.len(), 1, "{faults:?}");
        }

        #[test]
        fn buffer_check_reports_a_helper_with_a_plain_return() {
            let src = BUFFER_FIXTURE.replace(
                "-> Result<Zeroizing<[u8; 4]>, Error>",
                "-> Result<[u8; 4], Error>",
            );
            let faults = buffer_violations(&src, &["Agg"], &["prf"], &[]);
            assert!(
                faults.iter().any(|f| f.starts_with("helper `prf` returns")),
                "{faults:?}"
            );
            let faults = buffer_violations(BUFFER_FIXTURE, &["Agg"], &["prf", "chain"], &[]);
            assert_eq!(faults, ["helper `chain` is not defined"]);
        }

        #[test]
        fn buffer_check_reports_a_stale_reviewed_entry() {
            let reviewed: [Reviewed; 1] = [("prf", "gone", "It was removed.")];
            let faults = buffer_violations(BUFFER_FIXTURE, &["Agg"], &["prf"], &reviewed);
            assert_eq!(
                faults,
                ["reviewed entry prf: `gone` matches no plain buffer"]
            );
        }
    }
}
