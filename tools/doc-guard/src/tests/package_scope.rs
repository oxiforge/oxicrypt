//! The packages that `scripts/gate-scope.sh` selects for a change: that its list
//! of what each is built from is that of the manifests, that every file a package
//! reads outside itself is listed, and that the files it counts as built for
//! tests alone are.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use super::byte_comparisons::shipped_sources;
use super::hash_sources::{changed, production_code};
use super::slh_dsa_buffers::blank_comments_and_literals;
use super::{is_outside_the_tree, read_source, repo_root};

const SCOPE: &str = "scripts/gate-scope.sh";

/// The package of this file, which `package_scope` leaves out: its job always
/// runs all of its tests.
const OWN: &str = "doc-guard";

type Names = BTreeSet<String>;

/// The name as the lists of [`SCOPE`] write it after the first word of a line.
fn short(package: &str) -> String {
    package
        .strip_prefix("oxicrypt-")
        .unwrap_or(package)
        .to_owned()
}

fn strings<const N: usize>(words: [&str; N]) -> Names {
    words.map(str::to_owned).into()
}

// ----- what the packages are built from -----

/// A package's directory, the packages it is built from, and those that only
/// its own tests, examples and benches are built from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Package {
    directory: String,
    built: Names,
    dev: Names,
}

type Packages = BTreeMap<String, Package>;

/// The lines of the list `name` of the script `scope`, without comments.
fn list<'a>(scope: &'a str, name: &str) -> Vec<&'a str> {
    scope
        .split_once(&format!("\n{name}='\n"))
        .and_then(|(_, rest)| rest.split_once("\n'\n"))
        .map(|(list, _)| {
            list.lines()
                .map(|line| line.split('#').next().unwrap_or_default().trim())
                .collect()
        })
        .unwrap_or_default()
}

/// The list `package_scope`.
fn listed(scope: &str) -> Packages {
    list(scope, "package_scope")
        .into_iter()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (name, directory) = (words.next()?, words.next()?);
            let words: Vec<&str> = words.collect();
            let mut halves = words.split(|word| *word == "+");
            let mut half = || -> Names {
                let words = halves.next().unwrap_or_default();
                words.iter().map(|word| (*word).to_owned()).collect()
            };
            let package = Package {
                directory: directory.to_owned(),
                built: half(),
                dev: half(),
            };
            Some((name.to_owned(), package))
        })
        .collect()
}

/// Each package of the workspace with those it names as dependencies of the
/// kinds `edges`, for every feature and target.
///
/// `$CARGO` is the Cargo that runs this test.
fn dependencies(edges: &str) -> BTreeMap<String, (String, Names)> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .current_dir(repo_root())
        .args(["tree", "--locked", "--workspace", "--all-features"])
        .args(["--target", "all", "--edges", edges, "--depth", "1"])
        .args(["--prefix", "depth", "--no-dedupe"])
        .output()
        .expect("cargo runs");
    assert!(
        output.status.success(),
        "cargo tree failed; one cause is a registry cache without the locked packages on a \
         machine that is offline:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let inside = format!("({}/", repo_root().display());
    let mut found = BTreeMap::new();
    let mut last = String::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        // `1oxicrypt-aes v0.1.0 (/the/directory)`: a package of the workspace
        // has a directory inside it.
        let Some((name, rest)) = line.split_once(" v") else {
            continue;
        };
        let Some((_, directory)) = rest.split_once(&inside) else {
            continue;
        };
        let directory = directory.split(')').next().unwrap_or_default();
        if let Some(root) = name.strip_prefix('0') {
            root.clone_into(&mut last);
            found.insert(last.clone(), (directory.to_owned(), Names::new()));
        } else if let Some(name) = name.strip_prefix('1')
            && let Some((_, names)) = found.get_mut(&last)
        {
            names.insert(short(name));
        }
    }
    found
}

/// Every package of the workspace but [`OWN`], from the manifests.
fn declared() -> Packages {
    let built = dependencies("normal,build");
    let all = dependencies("normal,build,dev");
    assert_eq!(
        built.keys().collect::<Vec<_>>(),
        all.keys().collect::<Vec<_>>()
    );
    built
        .into_iter()
        .filter(|(name, _)| name != OWN)
        .map(|(name, (directory, built))| {
            let every = all.get(&name).map(|(_, names)| names);
            let dev = every
                .into_iter()
                .flatten()
                .filter(|package| !built.contains(*package))
                .cloned()
                .collect();
            let package = Package {
                directory,
                built,
                dev,
            };
            (name, package)
        })
        .collect()
}

/// Where the list differs from the manifests, by package.
fn differences(list: &Packages, manifests: &Packages) -> Names {
    let names: BTreeSet<&String> = list.keys().chain(manifests.keys()).collect();
    names
        .into_iter()
        .filter(|name| list.get(*name) != manifests.get(*name))
        .cloned()
        .collect()
}

// ----- what a change selects -----

/// A line of the list `package_readers` gives one of these for each path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Listed {
    reader: String,
    path: String,
    /// Whether the path is compiled into what the package builds.
    compiled: bool,
}

/// The list `package_readers`.
fn readers(scope: &str) -> BTreeSet<Listed> {
    list(scope, "package_readers")
        .into_iter()
        .flat_map(|line| {
            let mut words = line.split_whitespace();
            let reader = words.next().unwrap_or_default();
            words.map(move |word| Listed {
                reader: reader.to_owned(),
                path: word.trim_start_matches('=').to_owned(),
                compiled: word.starts_with('='),
            })
        })
        .collect()
}

/// Whether `path` is a Rust source.
pub(super) fn is_rust(path: &str) -> bool {
    Path::new(path).extension().is_some_and(|e| e == "rs")
}

/// Whether `path` is `folder` or is in it.
fn inside(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether the file `path` of the package in `directory` is one that only the
/// package's tests, benches and examples are built from.
fn is_test_file(path: &str, directory: &str) -> bool {
    let within = path
        .strip_prefix(directory)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or_default();
    let name = within.rsplit('/').next().unwrap_or_default();
    ["tests/", "benches/", "examples/"]
        .iter()
        .any(|folder| within.starts_with(folder))
        || within.starts_with("src/") && (name == "tests.rs" || name.ends_with("_tests.rs"))
}

/// The packages whose tests a change to `path` can affect, and whether it
/// reaches what a package builds.
fn affected(packages: &Packages, readers: &BTreeSet<Listed>, path: &str) -> (Names, bool) {
    let reading = |compiled: bool| -> Names {
        readers
            .iter()
            .filter(|entry| inside(path, &entry.path) && (entry.compiled || !compiled))
            .map(|entry| entry.reader.clone())
            .collect()
    };
    let mut reached = reading(true);
    let mut alone = reading(false);
    if let Some((name, package)) = packages
        .iter()
        .find(|(_, package)| inside(path, &package.directory))
    {
        let of = if is_test_file(path, &package.directory) {
            &mut alone
        } else {
            &mut reached
        };
        of.insert(short(name));
    }
    loop {
        let more: Names = packages
            .iter()
            .filter(|(name, package)| {
                !reached.contains(&short(name)) && !package.built.is_disjoint(&reached)
            })
            .map(|(name, _)| short(name))
            .collect();
        if more.is_empty() {
            break;
        }
        reached.extend(more);
    }
    let tested = packages
        .iter()
        .filter(|(name, package)| {
            reached.contains(&short(name))
                || alone.contains(&short(name))
                || !package.dev.is_disjoint(&reached)
        })
        .map(|(name, _)| name.clone())
        .collect();
    (tested, !reached.is_empty())
}

/// What the script `scope` prints for a change to `paths`.
fn decision(scope: &str, paths: &str) -> BTreeMap<String, String> {
    let mut child = Command::new("bash")
        .current_dir(repo_root())
        .args(["-c", scope, SCOPE, "--paths"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("bash runs");
    child
        .stdin
        .take()
        .expect("the input is a pipe")
        .write_all(paths.as_bytes())
        .expect("the script reads its input");
    let output = child.wait_with_output().expect("the script ends");
    assert!(output.status.success(), "{SCOPE} failed for {paths}");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

/// A source and tests of each package, and each path of the list of readers.
fn sample(scope: &str, packages: &Packages) -> Names {
    let files = [
        "src/lib.rs",
        "src/new_tests.rs",
        "src/deep/tests.rs",
        "tests/new.rs",
    ];
    packages
        .values()
        .flat_map(|package| files.map(|file| format!("{}/{file}", package.directory)))
        .chain(readers(scope).into_iter().map(|entry| entry.path))
        .collect()
}

/// Those of `paths` for which the script does not select what the manifests and
/// the list of readers say.
fn selection_faults(scope: &str, packages: &Packages, paths: Names) -> Names {
    let readers = readers(scope);
    let outside: Names = scope
        .lines()
        .find_map(|line| {
            line.strip_prefix("outside_the_slices='")?
                .strip_suffix('\'')
        })
        .expect("the packages without a slice are listed")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let mut faults = Names::new();
    for path in paths {
        let (expected, builds) = affected(packages, &readers, &path);
        let found = decision(scope, &format!("{path}\n"));
        let value = |key: &str| found.get(key).map(String::as_str).unwrap_or_default();
        let selected: Names = value("packages").split(' ').map(str::to_owned).collect();
        let tests: Vec<String> = expected
            .difference(&outside)
            .map(|name| format!("package(={name})"))
            .collect();
        let tested: BTreeSet<&str> = value("tests").split(" or ").collect();
        let tests: BTreeSet<&str> = if tests.is_empty() {
            ["none"].into()
        } else {
            tests.iter().map(String::as_str).collect()
        };
        let maxwell = expected.contains("oxicrypt-maxwell").to_string();
        if selected != expected
            || tested != tests
            || value("maxwell") != maxwell
            || value("jobs").contains(",build,") != builds
        {
            faults.insert(path);
        }
    }
    faults
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table entry per kind of fault")]
fn package_scope_matches_the_manifests() {
    let scope = read_source(SCOPE);
    let manifests = declared();
    assert!(manifests.len() > 40, "{manifests:?}");
    assert_eq!(differences(&listed(&scope), &manifests), Names::new());
    for (from, to, package) in [
        // An edge left out, one too many, one that is only for tests moved to
        // the others, another directory, and a line left out.
        (
            " drbg ecdsa module zeroize\n",
            " drbg module zeroize\n",
            "oxicrypt-ecdh",
        ),
        (
            " module sha xof\noxicrypt-maxwell",
            " module sha xof aes\noxicrypt-maxwell",
            "oxicrypt-lms",
        ),
        (
            "imageread zeroize + sha\n",
            "imageread zeroize sha\n",
            "oxicrypt-module",
        ),
        (
            " crates/oxicrypt-dh ",
            " crates/oxicrypt-ecdh ",
            "oxicrypt-dh",
        ),
        ("\nxtask                    xtask\n", "\n", "xtask"),
    ] {
        let list = listed(&changed(&scope, from, to));
        assert_eq!(
            differences(&list, &manifests),
            strings([package]),
            "{from} -> {to}"
        );
    }

    let paths = sample(&scope, &manifests);
    assert_eq!(selection_faults(&scope, &manifests, paths), Names::new());
    for (from, to, path) in [
        (
            " drbg ecdsa module zeroize\n",
            " drbg module zeroize\n",
            "crates/oxicrypt-ecdsa/src/lib.rs",
        ),
        (
            "imageread zeroize + sha\n",
            "imageread zeroize sha\n",
            "crates/oxicrypt-sha-accel/src/lib.rs",
        ),
        (
            "word[i] != \"+\"",
            "word[i] != \"-\"",
            "crates/oxicrypt-sha-accel/src/lib.rs",
        ),
        (
            "for (i = 3; i <= NF; i++) if ($i in is) hit = 1",
            "",
            "crates/oxicrypt-sha/src/lib.rs",
        ),
        // A test file is the package's alone, and those that read one are
        // reached, but not what is built from them.
        (
            "^(tests|benches|examples)/|",
            "",
            "crates/oxicrypt-sha/tests/new.rs",
        ),
        (
            "|^src/(.+/)?",
            "|^src/",
            "crates/oxicrypt-sha/src/deep/tests.rs",
        ),
        (
            "([a-z0-9_]+_)?tests",
            "tests",
            "crates/oxicrypt-sha/src/new_tests.rs",
        ),
        (
            "\"$changed_tests $readers\")\" || exit 1\n    if",
            "\"$changed_tests\")\" || exit 1\n    if",
            "crates/oxicrypt-sha/tests/common",
        ),
        (
            "$changed_packages $embedding\"",
            "$changed_packages $(naming \"$changed\" \"$package_readers\")\"",
            "crates/oxicrypt-sha/tests/common",
        ),
        (
            "$changed_packages $embedding\"",
            "$changed_packages\"",
            "docs/llm-api-manifest/llm-api.yaml",
        ),
        (
            "}package(=$package)\"",
            "}package($package)\"",
            "crates/oxicrypt-rsa/src/lib.rs",
        ),
        (
            "*\" oxicrypt-maxwell \"*",
            "*\" oxicrypt-none \"*",
            "crates/oxicrypt-maxwell/src/lib.rs",
        ),
    ] {
        let path = strings([path]);
        let faults = selection_faults(&changed(&scope, from, to), &manifests, path.clone());
        assert_eq!(faults, path, "{from} -> {to}");
    }

    // A package left out of the slices holds no test, but oxicrypt-maxwell.
    for name in ["oxicrypt-bench", "oxicrypt-test-vectors"] {
        let directory = &manifests.get(name).expect("the package exists").directory;
        for (file, text) in sources(directory) {
            assert!(!text.contains("#[test]"), "{file} of {name} holds a test");
        }
    }
    let with_tests = sources("crates/oxicrypt-rsa");
    assert!(with_tests.iter().any(|(_, text)| text.contains("#[test]")));

    // A target whose source is in another package is not found by the scan of
    // the sources below.
    for package in manifests.values() {
        let manifest = read_source(&format!("{}/Cargo.toml", package.directory));
        assert_eq!(foreign_targets(&manifest), 0, "{}", package.directory);
    }
    assert_eq!(foreign_targets("[[test]]\npath = \"../other/t.rs\"\n"), 1);
}

/// How many targets of a manifest have a source outside its package. The path
/// of a dependency is inside braces.
fn foreign_targets(manifest: &str) -> usize {
    manifest
        .lines()
        .map(str::trim)
        .filter(|line| {
            (line.starts_with("path") || line.starts_with("build")) && line.contains("..")
        })
        .count()
}

/// The files of the package in `directory` that the script counts as built for
/// its tests alone and that something else is built from, and the others that
/// the script counts so.
fn test_file_faults(scope: &str, directory: &str) -> Vec<String> {
    let files: BTreeMap<String, String> = sources(directory)
        .into_iter()
        .filter(|(file, _)| file.starts_with(&format!("{directory}/src/")))
        .filter(|(file, _)| is_rust(file))
        .collect();
    let all = files.iter().map(|(f, text)| (f.as_str(), text.as_str()));
    let shipped = shipped_sources(all.collect());
    let mut faults = Vec::new();
    // Any other file selects the job that builds everything, so only names like
    // those of the tests are asked for.
    for file in files.keys().filter(|file| file.contains("test")) {
        let jobs = decision(scope, &format!("{file}\n")).remove("jobs");
        let for_tests = !jobs.unwrap_or_default().contains(",build,");
        if for_tests != is_test_file(file, directory) {
            faults.push(format!("{file} is counted otherwise"));
        }
        if for_tests && shipped.contains_key(file.as_str()) {
            faults.push(format!("{file} is no test"));
        }
    }
    faults
}

#[test]
fn test_files_are_built_for_tests_alone() {
    let scope = read_source(SCOPE);
    let packages = listed(&scope);
    let mut found = 0;
    for package in packages.values() {
        let directory = &package.directory;
        assert_eq!(test_file_faults(&scope, directory), Vec::<String>::new());
        found += sources(directory)
            .iter()
            .filter(|(file, _)| file.contains("/src/") && is_test_file(file, directory))
            .count();
    }
    assert!(found > 20, "{found} test files below src/");

    // A module for doctests, and one that a feature compiles, are not tests.
    for (to, directory, file) in [
        ("[a-z0-9_]*tests", "crates/oxicrypt-sha", "doctests.rs"),
        (
            "([a-z0-9_]+_)?test(s|ing)",
            "crates/oxicrypt-platform",
            "testing.rs",
        ),
    ] {
        let scope = changed(&scope, "([a-z0-9_]+_)?tests", to);
        assert!(
            test_file_faults(&scope, directory)
                .contains(&format!("{directory}/src/{file} is no test")),
            "{to}"
        );
    }
}

// ----- what the packages read -----

/// The files of `directory` that hold code, with their text, and the links, with
/// their targets as the text. A directory with a manifest of its own is another
/// package.
fn sources(directory: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut open = vec![directory.to_owned()];
    while let Some(folder) = open.pop() {
        for entry in std::fs::read_dir(repo_root().join(&folder)).expect("the folder is read") {
            let entry = entry.expect("the entry is read");
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = format!("{folder}/{name}");
            let kind = entry.file_type().expect("the kind is read");
            if kind.is_symlink() {
                let target = std::fs::read_link(entry.path()).expect("the link is read");
                found.push((path, format!("\"{}\"", target.display())));
            } else if kind.is_dir() {
                if name != "target" && !entry.path().join("Cargo.toml").exists() {
                    open.push(path);
                }
            } else if matches!(
                Path::new(&name).extension().and_then(|e| e.to_str()),
                Some("rs" | "c" | "h" | "inc" | "in")
            ) {
                found.push((path.clone(), read_source(&path)));
            }
        }
    }
    found
}

/// The path that `token` names from the folder `base`, both relative to the
/// repository, when a file is there.
fn at(base: &str, token: &str) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    for part in token.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    // Build output is no file of the repository, and may be there or not.
    if parts.first().is_some_and(|part| is_outside_the_tree(part)) {
        return None;
    }
    let path = parts.join("/");
    repo_root().join(&path).exists().then_some(path)
}

/// What a source names outside its package.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Reads {
    /// A package, and a path outside it that it names, or that a file of another
    /// package names which it is built from.
    paths: BTreeSet<(String, String)>,
    /// Those of them that are compiled into what the package builds.
    compiled: BTreeSet<(String, String)>,
    /// The files that reach a folder that holds packages, from which any file
    /// can be named.
    climbs: Names,
    /// The files that start a program other than their own and the tools of
    /// [`TOOLS`].
    starts: Names,
    /// A file, and a path with `..` in it that leads nowhere.
    unknown: BTreeSet<(String, String)>,
    /// A file, and a name that [`NAMES`] excuses in it.
    names: BTreeSet<(String, String)>,
}

/// Programs that read what they are told to, so that the arguments beside them
/// show it.
const TOOLS: [&str; 8] = [
    "cc", "codesign", "curl", "git", "nm", "objcopy", "openssl", "readelf",
];

/// The longest runs of characters that a path is made of, each with whether
/// quotation marks enclose it.
fn tokens(text: &str) -> Vec<(bool, &str)> {
    let is_part = |c: char| c.is_ascii_alphanumeric() || "_.-/".contains(c);
    let mut found = Vec::new();
    let mut before = None;
    let mut rest = text;
    while let Some(start) = rest.find(is_part) {
        let (skipped, from) = rest.split_at(start);
        before = skipped.chars().next_back().or(before);
        let end = from.find(|c| !is_part(c)).unwrap_or(from.len());
        let (token, after) = from.split_at(end);
        let quoted = before == Some('"') && after.starts_with('"');
        // The full stop of a sentence is no part of a path.
        let path = token
            .strip_suffix('.')
            .filter(|path| !path.ends_with(['.', '/']));
        found.push((quoted, path.unwrap_or(token)));
        before = None;
        rest = after;
    }
    found
}

/// `text`, a Rust source, with its test items blanked.
fn shipped_text(text: &str) -> String {
    let all = blank_comments_and_literals(text);
    let shipped = production_code(text);
    let mut kept = true;
    let bytes: Vec<u8> = text
        .bytes()
        .zip(all.bytes().zip(shipped.bytes()))
        .map(|(byte, (all, shipped))| {
            // A literal is blank in both, so it goes with the code before it.
            if !all.is_ascii_whitespace() {
                kept = all == shipped;
            }
            if kept || byte == b'\n' { byte } else { b' ' }
        })
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Whether `path` is a folder that holds packages.
fn holds_packages(packages: &Packages, path: &str) -> bool {
    path.is_empty()
        || packages
            .values()
            .any(|p| p.directory != path && inside(&p.directory, path))
}

/// What one source names.
#[derive(Default)]
struct Named {
    paths: Names,
    /// Whether it reaches a folder that holds packages.
    climbs: bool,
    unknown: BTreeSet<(String, String)>,
    names: BTreeSet<(String, String)>,
}

/// The paths of `named` that are in no folder of packages and not in `own`,
/// added to `found` with what those that are sources name in turn: a package
/// that is built from a file of another reads what that file does. A module
/// declared without a body is in another file of its folder, so the folder then
/// stands for the file.
fn follow(packages: &Packages, own: &str, named: Names, found: &mut Names) {
    for path in named {
        if holds_packages(packages, &path) || inside(&path, own) || found.contains(&path) {
            continue;
        }
        if !is_rust(&path) {
            found.insert(path);
            continue;
        }
        let text = read_source(&path);
        let is_module = |line: &str| {
            line.split_once("mod ")
                .is_some_and(|(before, name)| ["", "pub "].contains(&before) && name.ends_with(';'))
        };
        let mut files = vec![(path.clone(), text)];
        let mut path = path;
        if files.iter().any(|(_, text)| text.lines().any(is_module)) {
            path.truncate(path.rfind('/').unwrap_or_default());
            files = sources(&path);
        }
        if !found.insert(path) {
            continue;
        }
        for (file, text) in files {
            follow(
                packages,
                own,
                named_by(packages, own, &file, &text).paths,
                found,
            );
        }
    }
}

/// Adds to `reads` what `text`, the source `file` of `package`, names.
fn scan(reads: &mut Reads, packages: &Packages, package: &str, file: &str, text: &str) {
    let own = packages.get(package).map(|p| p.directory.as_str());
    let own = own.unwrap_or_default();
    let named = named_by(packages, own, file, text);
    if named.climbs {
        reads.climbs.insert(file.to_owned());
    }
    reads.unknown.extend(named.unknown);
    reads.names.extend(named.names);
    let mut paths = Names::new();
    follow(packages, own, named.paths, &mut paths);
    let pair = |path| (short(package), path);
    reads.paths.extend(paths.into_iter().map(pair));

    let within = file.strip_prefix(&format!("{own}/")).unwrap_or(file);
    let is_built = within.starts_with("src/") || !within.contains('/');
    if is_built && !is_test_file(file, own) {
        let text = if is_rust(file) {
            shipped_text(text)
        } else {
            text.to_owned()
        };
        let mut paths = Names::new();
        let named = named_by(packages, own, file, &text).paths;
        follow(packages, own, named, &mut paths);
        reads.compiled.extend(paths.into_iter().map(pair));
    }

    let starts = text.split("Command::new(").skip(1).any(|rest| {
        let rest = rest.trim_start();
        let own = ["std::env::current_exe()", "env!(\"CARGO_BIN_EXE_"];
        !own.iter().any(|program| rest.starts_with(program))
            && !TOOLS
                .iter()
                .any(|tool| rest.starts_with(&format!("\"{tool}\"")))
    });
    if starts || text.contains("Command as ") {
        reads.starts.insert(file.to_owned());
    }
}

/// What `text`, the source `file` of the package in `own`, names.
///
/// A path is found when it is written in one piece, from the folder of the file,
/// of the package or of the repository, wherever it stands: no literal is
/// parsed, so none can be missed for its form. A path that code puts together
/// needs the repository's root, or a folder that holds packages, to leave its
/// package, and `climbs` tells that the file reaches one.
fn named_by(packages: &Packages, own: &str, file: &str, text: &str) -> Named {
    // A line that is all comment. In C it can also be one of a block, or a
    // block of its own.
    let in_c = [".c", ".h"].iter().any(|end| file.ends_with(end));
    let is_comment = |line: &str| {
        let line = line.trim();
        line.starts_with("//")
            || in_c && (line.starts_with('*') || line.starts_with("/*") && line.ends_with("*/"))
    };
    let text: String = text
        .lines()
        .filter(|line| !is_comment(line))
        .flat_map(|line| [line, "\n"])
        .collect();
    let folder = file.rsplit_once('/').map_or("", |(folder, _)| folder);

    let mut named = Named::default();
    let ways_up = [
        ".parent()",
        ".ancestors()",
        ".with_file_name(",
        "CARGO_MANIFEST_DIR\").strip_suffix(",
    ];
    named.climbs = (text.contains("CARGO_MANIFEST_DIR") || text.contains("file!()"))
        && (ways_up.iter().any(|way| text.contains(way))
            || text.contains(".pop();") && text.contains(".push(\""));
    let mut tokens = tokens(&text);
    tokens.retain(|(_, token)| {
        let excused = NAMES.contains(&(file, token));
        if excused {
            let name = (file.to_owned(), (*token).to_owned());
            named.names.insert(name);
        }
        !excused
    });
    for (quoted, token) in tokens {
        if token.split('/').any(|part| part == "..") {
            if token == ".." {
                named.climbs |= quoted;
                continue;
            }
            let found: Vec<String> = [folder, own].iter().filter_map(|b| at(b, token)).collect();
            if found.is_empty() {
                let name = (file.to_owned(), token.to_owned());
                named.unknown.insert(name);
            }
            named.paths.extend(found);
        } else if token != "." && (quoted || token.contains('/')) {
            // From the root, which a function of another file can hold. The
            // package may have a file of the same name, and that is no excuse.
            // A word alone is a path only when it is a file: a program or a
            // package can have the name of a folder.
            let is_path = token.contains('/') || repo_root().join(token).is_file();
            let path = at("", token).filter(|path| is_path && !path.is_empty());
            named.paths.extend(path);
        }
    }
    named.climbs |= named
        .paths
        .iter()
        .any(|path| holds_packages(packages, path));
    named
}

/// What every package but [`OWN`] names outside itself.
fn every_read(packages: &Packages) -> Reads {
    let mut reads = Reads::default();
    for (name, package) in packages {
        let files = sources(&package.directory);
        assert!(!files.is_empty(), "{name} has no source");
        for (file, text) in files {
            scan(&mut reads, packages, name, &file, &text);
        }
    }
    reads
}

/// Files that reach a folder that holds packages, or start with one of these
/// names, and what they do from there. The names each file gives are read by
/// [`scan`], so what an entry vouches for is that the file puts no other
/// package's name together from parts, and lists no folder that holds one.
const CLIMBS: [(&str, &str); 16] = [
    (
        "acvp-harness/src/main.rs",
        "tells the packages of the workspace from others in the output of `cargo tree`",
    ),
    ("acvp-harness/tests/gen_", "writes a slice under vendor/"),
    ("crates/oxicrypt-ffi/src/lib.rs", "as the harness's main.rs"),
    (
        "crates/oxicrypt-kdf/tests/common/mod.rs",
        "reads the file its caller names",
    ),
    (
        "crates/oxicrypt-kdf/tests/kbkdf_counter_multiblock_kat.rs",
        "reads a slice under vendor/",
    ),
    (
        "crates/oxicrypt-lms/tests/acvp_sigver_all_pairs.rs",
        "reads a file under vendor/",
    ),
    (
        "crates/oxicrypt-sha/tests/common/accel.rs",
        "reads the validated configuration",
    ),
    (
        "crates/oxicrypt-tls-kdf/src/lib.rs",
        "reads a slice under vendor/",
    ),
    ("esv-harness/src/session.rs", "refuses `..` as a name"),
    ("oxi/src/main.rs", "as the harness's main.rs"),
    ("oxi/tests/cli.rs", "takes the folder of a built program"),
    (
        "oxicrypt/src/tests.rs",
        "reads the files it names, one name each",
    ),
    (
        "oxicrypt/tests/common/mod.rs",
        "takes the folder of the signed library",
    ),
    (
        "oxicrypt/tests/controls.rs",
        "takes the folder of a built program",
    ),
    (
        "tools/quickstarts/tests/manifest_matches_examples.rs",
        "reads lama.yaml and its own examples",
    ),
    (
        "xtask/src/main.rs",
        "works from the root; no test of it reads another package",
    ),
];

/// Files that start a program that is neither named as their own nor one of
/// [`TOOLS`], and what it is.
const STARTS: [(&str, &str); 16] = [
    (
        "acvp-harness/src/main.rs",
        "`cargo tree` of its own package, which reads manifests",
    ),
    (
        "benches/benches/drbg_first_instantiate.rs",
        "a binary of its own package",
    ),
    (
        "crates/oxicrypt-drbg/tests/output_recheck_public.rs",
        "itself",
    ),
    (
        "crates/oxicrypt-ffi/src/lib.rs",
        "`cargo tree` of its own package",
    ),
    ("crates/oxicrypt-ffi/src/test_process.rs", "itself"),
    ("oxi/src/main.rs", "`cargo tree` of its own package"),
    (
        "oxi/tests/cli.rs",
        "copies of its own binary, and a shell that runs one",
    ),
    (
        "oxicrypt/tests/common/mod.rs",
        "the signer, in the `bindings` job, which reads every package that builds it",
    ),
    (
        "oxicrypt/tests/controls.rs",
        "an example of its own package",
    ),
    (
        "oxicrypt/tests/link.rs",
        "`cargo` on a consumer of its own package, and the signer, in the `bindings` job",
    ),
    (
        "oxicrypt/tests/tls_records.rs",
        "a helper it compiles from its own source",
    ),
    (
        "tools/integrity-probe-so/tests/self_verification.rs",
        "`cargo build` of its own package",
    ),
    (
        "tools/integrity-probe/tests/build_time_key.rs",
        "`cargo build` of its own package",
    ),
    (
        "tools/integrity-probe/tests/signed_artifact.rs",
        "copies of a binary of its own package",
    ),
    (
        "tools/oxicrypt-integrity-sign/tests/cli.rs",
        "a binary of its own package",
    ),
    (
        "xtask/src/main.rs",
        "what the release needs, which no test of it starts",
    ),
];

/// Names that a file holds in a message, or as something other than a path of
/// the repository, so that it reads nothing there. The entry excuses the name
/// as it is written here and no other path to the same place.
const NAMES: [(&str, &str); 3] = [
    ("oxi/src/main.rs", "docs/integrity-signing.md"),
    ("oxicrypt/src/tests.rs", "scripts/bindings-fixture.sh"),
    (
        "tools/oxicrypt-integrity-sign/src/lib.rs",
        "docs/integrity-signing.md",
    ),
];

/// Paths with `..` in them that lead nowhere: names that tests give to code
/// that must refuse or rewrite them.
const NOWHERE: [(&str, &str); 7] = [
    ("esv-harness/src/session.rs", "../escape"),
    ("esv-harness/src/session.rs", "../escape.json"),
    ("esv-harness/src/session.rs", "../evil"),
    ("oxicrypt/src/tests.rs", "../bundle"),
    ("oxicrypt/src/tests.rs", "../llm-api.yaml"),
    ("tools/oxicrypt-integrity-sign/src/elf.rs", "../libx.debug"),
    ("tools/oxicrypt-integrity-sign/tests/cli.rs", "/../keys"),
];

/// Files that packages read and a change to which selects every package.
const EVERYTHING: [&str; 2] = [".cargo/config.toml", "Cargo.toml"];

/// Where `reads` and the lists differ: a read that no list holds, and an entry
/// that nothing needs.
fn reader_faults(scope: &str, reads: &Reads) -> Vec<String> {
    let mut faults = Vec::new();
    let listed = readers(scope);
    for (found, compiled, how) in [
        (&reads.paths, false, "reads"),
        (&reads.compiled, true, "compiles in"),
    ] {
        let covers = |entry: &Listed, (reader, path): &(String, String)| {
            entry.reader == *reader && inside(path, &entry.path)
        };
        let counted = |entry: &&Listed| entry.compiled || !compiled;
        for read in found {
            // A path that selects everything needs no list.
            let is_known = listed
                .iter()
                .filter(counted)
                .any(|entry| covers(entry, read));
            if !is_known && !EVERYTHING.contains(&read.1.as_str()) {
                faults.push(format!("not listed: {} {how} {}", read.0, read.1));
            }
        }
        for entry in listed.iter().filter(counted) {
            if !found.iter().any(|read| covers(entry, read)) {
                let Listed { reader, path, .. } = entry;
                faults.push(format!("listed and not found: {reader} {how} {path}"));
            }
        }
    }
    let mut compare = |found: &BTreeSet<(String, String)>, listed: &BTreeSet<(String, String)>| {
        for (reader, read) in found.difference(listed) {
            faults.push(format!("not listed: {reader} reads {read}"));
        }
        for (reader, read) in listed.difference(found) {
            faults.push(format!("listed and not found: {reader} reads {read}"));
        }
    };
    let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    compare(
        &reads.names,
        &NAMES.iter().map(|(a, b)| pair(a, b)).collect(),
    );
    compare(
        &reads.unknown,
        &NOWHERE.iter().map(|(a, b)| pair(a, b)).collect(),
    );

    for (files, table, what) in [
        (&reads.climbs, CLIMBS, "reaches a folder of packages"),
        (&reads.starts, STARTS, "starts a program"),
    ] {
        for file in files {
            if !table.iter().any(|(start, _)| file.starts_with(start)) {
                faults.push(format!("not listed: {file} {what}"));
            }
        }
        for (start, _) in table {
            if !files.iter().any(|file| file.starts_with(start)) {
                faults.push(format!("listed and not found: {start} {what}"));
            }
        }
    }

    faults
}

#[test]
fn package_readers_are_listed() {
    let scope = read_source(SCOPE);
    let packages = listed(&scope);
    let reads = every_read(&packages);
    assert_eq!(reader_faults(&scope, &reads), Vec::<String>::new());
    for path in EVERYTHING {
        let decision = decision(&scope, path);
        assert_eq!(decision.get("packages").map(String::as_str), Some("all"));
    }

    // An entry left out, one too narrow, one too many, and one that is compiled
    // in and does not say so, or the reverse.
    for (from, to, fault) in [
        (
            " README.md docs/",
            " docs/",
            "not listed: oxicrypt reads README.md",
        ),
        (
            "\nxof              vendor/nist crates/oxicrypt-sha/tests/common ",
            "\nxof              vendor/nist ",
            "not listed: xof reads crates/oxicrypt-sha/tests/common",
        ),
        (
            "\nxof              vendor/nist ",
            "\nxof              vendor/nist/fips202-examples ",
            "not listed: xof reads vendor/nist, \
             listed and not found: xof reads vendor/nist/fips202-examples",
        ),
        (
            "\nct-validation    =",
            "\nct-validation    crates/oxicrypt-rsa =",
            "listed and not found: ct-validation reads crates/oxicrypt-rsa",
        ),
        (
            "\nffi              =docs",
            "\nffi              docs",
            "not listed: ffi compiles in docs/llm-api-manifest/llm-api.yaml",
        ),
        (
            "\nquickstarts      lama",
            "\nquickstarts      =lama",
            "listed and not found: quickstarts compiles in lama.yaml",
        ),
    ] {
        let faults = reader_faults(&changed(&scope, from, to), &reads);
        assert_eq!(faults.join(", "), fault, "{from} -> {to}");
    }
}

/// A new source that reads outside its package, in each form.
#[test]
#[allow(clippy::too_many_lines, reason = "one table entry per form")]
fn package_readers_that_are_new_are_found() {
    let scope = read_source(SCOPE);
    let packages = listed(&scope);
    let reads = every_read(&packages);
    let file = "crates/oxicrypt-rsa/tests/new.rs";
    let root = "Path::new(env!(\"CARGO_MANIFEST_DIR\"))";
    let aes = "not listed: rsa reads crates/oxicrypt-aes/src/wipe.rs";
    let folder = "not listed: rsa reads crates/oxicrypt-aes/src";
    let climb = format!("not listed: {file} reaches a folder of packages");
    let start = format!("not listed: {file} starts a program");
    for (text, expected) in [
        (
            "include_str!(\"../../oxicrypt-aes/src/wipe.rs\")",
            vec![aes],
        ),
        ("include!(r#\"../../oxicrypt-aes/src/wipe.rs\"#)", vec![aes]),
        (
            "#[path = \"../../oxicrypt-aes/src/wipe.rs\"]\nmod a;",
            vec![aes],
        ),
        // What that file reads and the modules it declares count as well.
        (
            "#[path = \"../../oxicrypt-sha/tests/common/mod.rs\"]\nmod a;",
            vec![
                "not listed: rsa reads crates/oxicrypt-sha/tests/common",
                "not listed: rsa reads docs/validation/validated-configuration.toml",
            ],
        ),
        (
            "concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../oxicrypt-aes/Cargo.toml\")",
            vec!["not listed: rsa reads crates/oxicrypt-aes/Cargo.toml"],
        ),
        (
            &format!("{root}.join(\"../oxicrypt-aes/src\").join(name)"),
            vec![folder],
        ),
        ("'\"'; read(\"crates/oxicrypt-aes/src/wipe.rs\")", vec![aes]),
        ("format!(\"../oxicrypt-aes/src/{name}\")", vec![folder]),
        (&format!("{root}.parent()"), vec![climb.as_str()]),
        (&format!("{root}.join(\"../..\")"), vec![climb.as_str()]),
        (
            &format!("{root}.join(\"..\").join(\"oxicrypt-aes\")"),
            vec![climb.as_str()],
        ),
        ("Path::new(file!()).ancestors()", vec![climb.as_str()]),
        (
            &format!("{root}.with_file_name(\"oxicrypt-aes\")"),
            vec![climb.as_str()],
        ),
        (
            "env!(\"CARGO_MANIFEST_DIR\").strip_suffix(\"oxicrypt-rsa\")",
            vec![climb.as_str()],
        ),
        (
            &format!("let mut p = {root}.to_path_buf(); p.pop(); p.push(\"oxicrypt-aes\");"),
            vec![climb.as_str()],
        ),
        (
            "read_workspace_file(\"README.md\")",
            vec!["not listed: rsa reads README.md"],
        ),
        (
            "read_workspace_file(\"xtask/\")",
            vec!["not listed: rsa reads xtask"],
        ),
        (
            "read(\"../../../CONTRIBUTING.md\")",
            vec!["not listed: rsa reads CONTRIBUTING.md"],
        ),
        (
            "read(\"../../oxicrypt-nothing/a.rs\")",
            vec!["not listed: crates/oxicrypt-rsa/tests/new.rs reads ../../oxicrypt-nothing/a.rs"],
        ),
        ("Command::new(cargo)", vec![start.as_str()]),
        ("Command::new(\n    env!(\"CARGO\"))", vec![start.as_str()]),
        (
            "Command::new(\"scripts/gate-scope.sh\")",
            vec![
                "not listed: rsa reads scripts/gate-scope.sh",
                start.as_str(),
            ],
        ),
        ("use std::process::Command as Run;", vec![start.as_str()]),
        // These read nothing outside the package.
        ("// include_str!(\"../../oxicrypt-aes/src/lib.rs\")", vec![]),
        (
            "include_str!(\"../src/lib.rs\"); &a[..n]; (a, ..); \"Cargo.toml\"",
            vec![],
        ),
        ("assert_eq!(name, \"oxi\"); a.pop(); a.push(\"b\")", vec![]),
        (
            "Command::new(std::env::current_exe().unwrap()); Command::new(\"nm\")",
            vec![],
        ),
    ] {
        let mut reads = reads.clone();
        scan(&mut reads, &packages, "oxicrypt-rsa", file, text);
        assert_eq!(reader_faults(&scope, &reads), expected, "{text}");
    }
    // In a source of the package it is compiled in, unless a test holds it.
    let built = "not listed: rsa compiles in crates/oxicrypt-aes/src/wipe.rs";
    for (file, text, expected) in [
        ("lib.rs", "", vec![aes, built]),
        ("lib.rs", "#[cfg(test)]\n", vec![aes]),
        ("new_tests.rs", "", vec![aes]),
    ] {
        let mut reads = reads.clone();
        let file = format!("crates/oxicrypt-rsa/src/{file}");
        let text = format!("{text}#[path = \"../../oxicrypt-aes/src/wipe.rs\"]\nmod a;\n");
        scan(&mut reads, &packages, "oxicrypt-rsa", &file, &text);
        assert_eq!(reader_faults(&scope, &reads), expected, "{file}: {text}");
    }
    // A comment in C, and a link, whose target stands for its text.
    let mut found = reads.clone();
    scan(
        &mut found,
        &packages,
        "oxicrypt-rsa",
        "crates/oxicrypt-rsa/a.h",
        " * crates/oxicrypt-aes/src/lib.rs",
    );
    assert_eq!(found, reads);
    assert_eq!(at("", "scripts"), Some("scripts".to_owned()));
    assert_eq!(at("oxi", "../target"), None);
    let links = sources("acvp-harness");
    assert!(
        links
            .iter()
            .any(|(_, text)| text.starts_with("\"../") && text.ends_with("llm-api.yaml\""))
    );
}
