#!/usr/bin/env python3
"""Tests of `scripts/run-gates.py`: what it chooses for a change, and that a
gate that failed, ran nothing or was left out never reads as a pass.

Run by the `doc-guard` job: `python3 scripts/test_run_gates.py`.
"""

import contextlib
import functools
import importlib.util
import io
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def script_module(name):
    """The script of this folder, as a module."""
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(HERE, f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rg = script_module("run-gates")
comments = script_module("comments-only")

WORKFLOW, GATES = rg.load()
# The function itself, which the class `Memory` replaces in the module.
rg_toolchain = rg.toolchain
ALWAYS = {"fmt", "lama", "doc-guard", "acvp-evidence", "cast-vectors"}


def choose(scope, *options, **named):
    """The gates to run for a change of this scope, and those left out."""
    need = {name for name, gate in GATES.items() if rg.needed(name, *gate, scope)}
    return rg.select(GATES, need, *options, **named)


def chosen(*paths):
    return set(choose(rg.scope_of(list(paths)))[0])


def parts(gates, family):
    return {g.partition(":")[2] for g in gates if g.startswith(family + ":")}


def quietly(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call(*args)
    return result, out.getvalue()


def git_in(root, *args):
    """Run git in a scratch repository, without the caller's identity and hooks."""
    settings = ["user.name=t", "user.email=t@example.com", "commit.gpgsign=false"]
    settings += ["tag.gpgsign=false", "core.hooksPath=/dev/null"]
    options = [word for setting in settings for word in ("-c", setting)]
    done = subprocess.run(
        ["git", *options, *args], cwd=root, check=True, capture_output=True, text=True
    )
    return done.stdout.strip()


def script_scope(*args, cwd=None, **options):
    """What `scripts/gate-scope.sh` prints, by key."""
    done = subprocess.run(
        ["bash", os.path.join(HERE, "gate-scope.sh"), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        **options,
    )
    assert done.returncode == 0, done.stderr
    return dict(line.split("=", 1) for line in done.stdout.splitlines())


def scope_table(name):
    """A list of `scripts/gate-scope.sh`: the first word of each line, with the
    others."""
    with open(os.path.join(HERE, "gate-scope.sh"), encoding="utf-8") as f:
        table = re.search(rf"^{name}='\n(.*?)^'", f.read(), re.M | re.S).group(1)
    return {line.split()[0]: line.split()[1:] for line in table.splitlines()}


def listed_packages():
    return set(scope_table("package_scope"))


def listed_jobs():
    return list(scope_table("job_scope"))


def guard_faults(run, packages):
    """What is wrong with the `--unaffected` guards of a step: one inside a loop
    asks for the package of that turn, and one before a loop asks for every
    package the loop goes through."""
    faults = []
    text = run.replace("\\\n", " ")
    guards = re.findall(r"^( *)if scripts/gate-scope\.sh --unaffected (.+); then (.+); fi$", text, re.M)
    if len(guards) != text.count("--unaffected"):
        faults.append("a guard of another form")
    inner = [names for _, names, then in guards if then == "continue"]
    outer = [names for _, names, then in guards if then == "exit 0"]
    faults += [f"a loop asks for {names}" for names in inner if names != '"$pkg"']
    looped = {
        word.partition(":")[0]
        for words in re.findall(r"\bfor \w+ in (.*?); do", text)
        for word in words.split()
    } & packages
    for names in outer:
        left = looped - set(names.split())
        faults += [f"a loop goes through {name}, which its guard leaves out" for name in sorted(left)]
    if '-p "$pkg"' in text and not inner and not outer:
        faults.append("a loop without a guard")
    return faults


class Scope(unittest.TestCase):
    """`scripts/gate-scope.sh` itself: with real commits, and with input that
    it cannot read as an answer."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = temporary.name
        git_in(self.root, "init", "-b", "main")
        self.commit("crates/oxicrypt-aes/src/lib.rs", "one\ntwo\nthree\n")
        self.commit("ISA.md", "one")

    def write(self, name, text):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def commit(self, name, text):
        self.write(name, text)
        git_in(self.root, "add", name)
        git_in(self.root, "commit", "-m", name)

    def scope(self, *refs):
        return script_scope(*refs, cwd=self.root)

    LOCK = """# comment
version = 4

[[package]]
name = "outside"
version = "1.0.0"
source = "registry"
checksum = "aa"

[[package]]
name = "oxicrypt-rsa"
version = "0.1.0"
dependencies = [
 "outside",
]

[[package]]
name = "oxicrypt-timer"
version = "0.1.0"
"""

    def lock_scopes(self, text):
        """The decision for a change of `Cargo.lock`: when it is committed, and
        when it is in the working tree."""
        git_in(self.root, "checkout", "main")
        path = os.path.join(self.root, "Cargo.lock")
        if not os.path.exists(path):
            self.commit("Cargo.lock", self.LOCK)
        git_in(self.root, "checkout", "-B", "change")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        beside = script_scope("--paths", "main", cwd=self.root, input="Cargo.lock\n")
        git_in(self.root, "commit", "-a", "-m", "lock")
        return self.scope("main"), beside

    def test_the_entry_of_a_package_in_the_lock_file_selects_that_package(self):
        entry = 'name = "oxicrypt-timer"\nversion = "0.1.0"\n'
        more = self.LOCK.replace(entry, entry + 'dependencies = [\n "oxicrypt-rsa",\n]\n')
        source = rg.scope_of(["crates/oxicrypt-timer/src/lib.rs"])
        self.assertNotEqual(source["packages"], "all")
        for scope in self.lock_scopes(more):
            self.assertEqual({**scope, "reason": ""}, {**source, "reason": ""})

    def test_any_other_change_of_the_lock_file_selects_everything(self):
        text = self.LOCK
        rsa = text[text.index('[[package]]\nname = "oxicrypt-rsa"') :]
        for name, change in {
            "a version of another's package": text.replace("1.0.0", "1.0.1"),
            "its checksum": text.replace('"aa"', '"ab"'),
            "one added": text + '\n[[package]]\nname = "new"\nversion = "1.0.0"\nsource = "registry"\n',
            "one removed": text[: text.index("[[package]]")] + rsa,
            "the format": text.replace("version = 4", "version = 5"),
            "a table of another kind": text + "\n[metadata]\na = 1\n",
            "a package no list holds": text + '\n[[package]]\nname = "oxicrypt-new"\nversion = "0.1.0"\n',
            "nothing left": "",
        }.items():
            for scope in self.lock_scopes(change):
                self.assert_everything(scope, "no list says what reads Cargo.lock")

    def test_entries_with_no_blank_line_between_them_are_read_apart(self):
        joined = self.LOCK.replace('version = "0.1.0"\n\n', 'version = "0.1.0"\n').replace("]\n\n", "]\n")
        self.assertIn(']\n[[package]]\nname = "oxicrypt-timer"', joined)
        path = os.path.join(self.root, "Cargo.lock")
        self.commit("Cargo.lock", joined)
        rsa = rg.scope_of(["crates/oxicrypt-rsa/src/lib.rs"])["packages"]
        for old, new, want in (
            # A change to the second of the two, which the first does not hold.
            ('[[package]]\nname = "oxicrypt-timer"', '[[package]]\nname = "timer"', "all"),
            ('name = "oxicrypt-timer"\n', 'name = "oxicrypt-timer"\nsource = "registry"\n', "all"),
            (' "outside",\n', ' "outside",\n "oxicrypt-timer",\n', rsa),
        ):
            self.assertEqual(joined.count(old), 1, old)
            with open(path, "w", encoding="utf-8") as f:
                f.write(joined.replace(old, new))
            scope = script_scope("--paths", "main", cwd=self.root, input="Cargo.lock\n")
            self.assertEqual(scope["packages"], want, new)

    def test_two_commits_are_compared_by_their_own_lock_files(self):
        entry = 'name = "oxicrypt-timer"\nversion = "0.1.0"\n'
        more = self.LOCK.replace(entry, entry + 'dependencies = [\n "oxicrypt-rsa",\n]\n')
        source = rg.scope_of(["crates/oxicrypt-timer/src/lib.rs"])["packages"]
        self.commit("Cargo.lock", self.LOCK)
        self.commit("Cargo.lock", more)
        git_in(self.root, "tag", "change")
        self.assertEqual(self.scope("main~1", "main")["packages"], source)
        # The working file holds something else, and then so does HEAD.
        self.write("Cargo.lock", self.LOCK.replace("1.0.0", "1.0.1"))
        self.assertEqual(self.scope("main~1", "main")["packages"], source)
        git_in(self.root, "commit", "-a", "-m", "another")
        self.assertEqual(self.scope("change~1", "change")["packages"], source)
        self.assertEqual(self.scope("change~1", "main")["packages"], "all")

    def test_a_lock_file_that_cannot_be_compared_selects_everything(self):
        self.commit("Cargo.lock", self.LOCK)
        for base in ((), ("",), ("no-such-commit",), ("main~1",)):
            scope = script_scope("--paths", *base, cwd=self.root, input="Cargo.lock\n")
            self.assertEqual(scope["packages"], "all", base)
        os.remove(os.path.join(self.root, "Cargo.lock"))
        scope = script_scope("--paths", "main", cwd=self.root, input="Cargo.lock\n")
        self.assertEqual(scope["packages"], "all")

    def assert_everything(self, scope, reason):
        jobs = ",".join(["", *listed_jobs(), "miri", ""])
        whole = {**rg.WHOLE, "jobs": jobs}
        self.assertEqual({k: scope[k] for k in whole}, whole)
        for family in ("miri", "kani", "fuzz"):
            self.assertEqual(set(scope[family].split()), parts(GATES, family))
        self.assertIn(reason, scope["reason"])

    def test_a_change_between_two_commits_is_what_differs(self):
        # The control of the tests below: this repository can be narrowed.
        scope = self.scope("HEAD~1", "HEAD")
        self.assertEqual((scope["packages"], scope["jobs"]), ("none", ","))

    def test_a_base_that_is_no_commit_selects_everything(self):
        self.assert_everything(self.scope("no-such-ref", "HEAD"), "does not resolve")
        self.assert_everything(self.scope("", "HEAD"), "no base ref")

    def test_histories_that_share_no_commit_select_everything(self):
        git_in(self.root, "checkout", "--orphan", "other")
        self.commit("ISA.md", "two")
        self.assert_everything(self.scope("main", "other"), "no merge base")

    def test_a_diff_that_fails_selects_everything(self):
        tree = git_in(self.root, "rev-parse", "HEAD^{tree}")
        os.remove(os.path.join(self.root, ".git/objects", tree[:2], tree[2:]))
        self.assert_everything(self.scope("HEAD~1", "HEAD"), "could not compute the diff")

    def test_a_file_moved_to_a_documents_path_still_counts_as_code(self):
        os.mkdir(os.path.join(self.root, "docs"))
        git_in(self.root, "mv", "crates/oxicrypt-aes/src/lib.rs", "docs/x.md")
        git_in(self.root, "commit", "-m", "move")
        scope = self.scope("HEAD~1", "HEAD")
        self.assertIn(",clippy,", scope["jobs"])
        self.assertIn("oxicrypt-aes", scope["packages"].split())

    def test_paths_that_cannot_be_read_select_everything(self):
        folder = os.open(self.root, os.O_RDONLY)
        self.addCleanup(os.close, folder)
        self.assert_everything(script_scope("--paths", stdin=folder), "could not read")
        closed = {"preexec_fn": lambda: os.close(0), "timeout": 30}
        self.assert_everything(script_scope("--paths", **closed), "could not read")
        empty = script_scope("--paths", stdin=subprocess.DEVNULL)
        self.assertEqual(empty["packages"], "none")

    def test_a_list_that_bash_cannot_hold_selects_everything(self):
        """Bash writes a here-string longer than a pipe holds to a temporary file,
        which a limit on the size of files stops."""
        def no_files():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))

        paths = "".join(f"docs/{n:060}.md\n" for n in range(1500))
        self.assertGreater(len(paths), 1 << 16)
        self.assertEqual(script_scope("--paths", input=paths)["packages"], "none", "the control")
        short = script_scope("--paths", input="docs/x.md\n", preexec_fn=no_files)
        self.assertEqual(short["packages"], "none", "the control")
        limited = script_scope("--paths", input=paths, preexec_fn=no_files)
        self.assert_everything(limited, "could not read every changed path")

    # A string and a raw string that hold what starts a comment, documentation
    # with an example and with one that an attribute opens, and a comment of each
    # other kind.
    SOURCE = '''//! Header.
//!
#![cfg_attr(not(feature = "x"), doc = "```compile_fail")]
#![cfg_attr(feature = "x", doc = "```")]
//! let of_the_header = 1;
//! ```
//!
//! After the header.

/// Says a thing.
///
/// ```
/// let fenced = 2;
/// ```
#[inline]
/// Says more.
fn f<'a>(s: &'a str) -> char { // trailing
    let _u = "http://a/* b */"; /* block /* nested */ end */
    let _r = r#"// raw "quoted"

"#;
    let _c = ('"', b'/', '\\'', "\\"// in");
    // inline
    g(1, /* second */ 2);
    'x'
}
'''
    # What a change of comments alone does not select.
    CODE_ALONE = {"miri": "", "kani": "", "fuzz": "", "maxwell": "false"}

    def changed_scopes(self, path, before, after):
        """The decision for a change of the file from one text to another: between
        two commits, and between a commit and the working tree."""
        self.commit(path, before)
        self.write(path, after)
        beside = script_scope("--paths", "HEAD", cwd=self.root, input=path + "\n")
        self.commit(path, after)
        return self.scope("HEAD~1", "HEAD"), beside

    def assert_code(self, scope, path, why):
        """The decision is the one for a change of the file's code."""
        whole = rg.scope_of([path])
        self.assertEqual({**scope, "reason": ""}, {**whole, "reason": ""}, why)
        self.assertNotEqual({k: scope[k] for k in self.CODE_ALONE}, self.CODE_ALONE, why)

    def test_a_change_of_comments_selects_only_what_reads_them(self):
        commented = self.SOURCE.replace("// inline", "// Another.")
        for path in (
            "crates/oxicrypt-ecdsa/src/lib.rs",
            "crates/oxicrypt-aes/src/ccm.rs",
            "crates/oxicrypt-aes/tests/new.rs",
            "crates/oxicrypt-sha/tests/common/mod.rs",
            "crates/oxicrypt-ffi/fuzz/fuzz_targets/aes_handles.rs",
            "crates/oxicrypt-maxwell/src/lib.rs",
        ):
            whole = rg.scope_of([path])
            want = {**whole, **self.CODE_ALONE, "jobs": whole["jobs"].replace(",miri,", ","), "reason": ""}
            for scope in self.changed_scopes(path, self.SOURCE, commented):
                self.assertEqual({**scope, "reason": ""}, want, path)
                gates = {"clippy", "test", "doctests", "build", "bindings"}
                self.assertEqual(gates & set(choose(scope)[0]), gates & set(choose(whole)[0]), path)
                if path in ("crates/oxicrypt-ecdsa/src/lib.rs", "crates/oxicrypt-aes/src/ccm.rs"):
                    self.assertLessEqual(gates, set(choose(scope)[0]), path)
            # The control: the same file with a change of its code.
            for scope in self.changed_scopes(path, self.SOURCE, commented.replace("'x'", "'y'")):
                self.assert_code(scope, path, path)

    def test_a_changed_line_of_an_example_selects_the_job_that_runs_it(self):
        changed = self.SOURCE.replace("let fenced = 2;", "let fenced = 4;")
        self.assertNotEqual(changed, self.SOURCE)
        for scope in self.changed_scopes("crates/oxicrypt-ecdsa/src/lib.rs", self.SOURCE, changed):
            self.assertEqual({k: scope[k] for k in self.CODE_ALONE}, self.CODE_ALONE)
            self.assertIn("doctests", choose(scope)[0])

    def test_the_other_files_of_a_change_of_comments_select_what_they_select(self):
        source, document = "crates/oxicrypt-ecdsa/src/lib.rs", "crates/oxicrypt-ecdsa/README.md"
        other = "crates/oxicrypt-rsa/src/lib.rs"
        self.commit(source, self.SOURCE)
        self.write(source, self.SOURCE.replace("// inline", ""))
        vectors = "vendor/nist/acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5/a.json"
        for path, miri in ((document, "ecc_p256 ecc_p384 ecc_ecdh"), (other, "rsa"), (vectors, "rsa")):
            self.write(path, "one\n")
            both = script_scope("--paths", "HEAD", cwd=self.root, input=f"{source}\n{path}\n")
            self.assertEqual(both["miri"], miri, path)
            alone, whole = rg.scope_of([path]), rg.scope_of([source, path])
            for key in both.keys() - {"jobs", "reason"}:
                want = alone if key in self.CODE_ALONE else whole
                self.assertEqual(both[key], want[key], (path, key))

    def test_a_change_of_more_than_comments_is_one_of_code(self):
        path = "crates/oxicrypt-ecdsa/src/lib.rs"
        for why, old, new in (
            ("a string that holds `//`", "http://a", "http://b"),
            ("the string of a `doc` attribute", "```compile_fail", "```no_run"),
            ("a comment and a line of code", "    // inline\n", "    // Another.\n    h();\n"),
            ("a text without an end", "// inline", "/* inline"),
        ):
            self.assertEqual(self.SOURCE.count(old), 1, old)
            for scope in self.changed_scopes(path, self.SOURCE, self.SOURCE.replace(old, new)):
                self.assert_code(scope, path, why)

    def test_a_documentation_comment_that_appears_is_code(self):
        path = "crates/oxicrypt-ffi/fuzz/fuzz_targets/hash_handles.rs"
        for old, new, fuzz in (
            ("    'x'\n}\n", "    'x'\n}\n/// The end.\n", "hash_handles"),
            ("// inline", "/// inline", "hash_handles"),
            ("/// Says more.", "/// Says less.", ""),
            ("/// Says more.", "/// Says more.\n/// And this.", ""),
        ):
            self.assertEqual(self.SOURCE.count(old), 1, old)
            for scope in self.changed_scopes(path, self.SOURCE, self.SOURCE.replace(old, new)):
                self.assertEqual(scope["fuzz"], fuzz, new)

    def test_the_merge_base_is_compared_with_the_head(self):
        path = "crates/oxicrypt-ecdsa/src/lib.rs"
        code = self.SOURCE.replace("'x'", "'y'")
        self.commit(path, self.SOURCE)
        git_in(self.root, "checkout", "-b", "topic")
        self.commit(path, code)
        self.write(path, self.SOURCE.replace("// inline", "// In the working tree."))
        self.assert_code(self.scope("main", "topic"), path, "another working tree")
        git_in(self.root, "checkout", "-f", "main")
        self.commit(path, code.replace("// inline", "// On main."))
        git_in(self.root, "checkout", "topic")
        self.assert_code(self.scope("main", "topic"), path, "the same change on main")

    def test_a_file_that_cannot_be_compared_is_one_of_code(self):
        path = "crates/oxicrypt-ecdsa/src/lib.rs"
        commented = self.SOURCE.replace("// inline", "// Another.")

        def beside(*base):
            return script_scope("--paths", *base, cwd=self.root, input=path + "\n")

        self.write(path, commented)
        self.assert_code(beside("HEAD"), path, "a new file")
        self.commit(path, commented)
        self.assert_code(self.scope("HEAD~1", "HEAD"), path, "a new file")
        self.assert_code(beside("HEAD"), path, "a file with no change")
        self.commit(path, self.SOURCE)
        self.assertEqual(beside("HEAD~1")["miri"], "", "the control")
        for base in ((), ("",), ("no-such-commit",)):
            self.assert_code(beside(*base), path, base)
        full = os.path.join(self.root, path)
        os.chmod(full, 0o755)
        self.assert_code(beside("HEAD~1"), path, "another mode")
        git_in(self.root, "commit", "-a", "-m", "mode")
        self.assert_code(self.scope("HEAD~2", "HEAD"), path, "another mode")
        os.chmod(full, 0o644)
        with open(full, "ab") as f:
            f.write(b"// \xff\n")
        self.assert_code(beside("HEAD~2"), path, "no text")
        self.write(path, self.SOURCE)
        if os.geteuid() != 0:
            os.chmod(full, 0)
            self.assert_code(beside("HEAD~2"), path, "a file made unreadable")
            os.chmod(full, 0o644)
        os.rename(full, os.path.join(self.root, "crates/oxicrypt-ecdsa/src/moved.rs"))
        self.assert_code(beside("HEAD~2"), path, "a file removed")
        self.write("crates/oxicrypt-ecdsa/src/moved.rs", commented)
        os.symlink("moved.rs", full)
        # The file in HEAD is executable, and a link has the execute bit too, so
        # the mode alone does not tell them apart.
        self.assert_code(beside("HEAD"), path, "a link in its place")
        git_in(self.root, "add", "-A")
        git_in(self.root, "commit", "-m", "move")
        self.assert_code(self.scope("HEAD~2", "HEAD"), path, "a file moved")

    def test_without_an_interpreter_every_change_is_one_of_code(self):
        path = "crates/oxicrypt-ecdsa/src/lib.rs"
        self.commit(path, self.SOURCE)
        self.write(path, self.SOURCE.replace("// inline", "// Another."))
        tools = os.path.join(self.root, "tools")
        os.mkdir(tools)
        for tool in ("bash", "awk", "cat", "dirname", "git", "grep", "wc"):
            os.symlink(shutil.which(tool), os.path.join(tools, tool))

        def scope():
            environment = {**os.environ, "PATH": tools}
            return script_scope("--paths", "HEAD", cwd=self.root, input=path + "\n", env=environment)

        self.assertIsNone(shutil.which("python3", path=tools))
        self.assert_code(scope(), path, "no interpreter")
        self.assertIn("could not be told apart", scope()["reason"])
        python = os.path.join(tools, "python3")
        self.write("tools/python3", f"#!/bin/sh\necho {path}\nexit 1\n")
        os.chmod(python, 0o755)
        self.assert_code(scope(), path, "an answer before a failure")
        os.remove(python)
        os.symlink(sys.executable, python)
        self.assertEqual(scope()["miri"], "", "the control")

    def test_only_an_exact_answer_skips_a_package(self):
        def skipped(selected, *packages):
            return subprocess.run(
                [os.path.join(HERE, "gate-scope.sh"), "--unaffected", *packages],
                env={**os.environ, "PACKAGES": selected},
                capture_output=True,
            ).returncode == 0

        for selected in ("none", "oxicrypt-rsa", "oxicrypt-rsa oxicrypt-ecdh"):
            self.assertTrue(skipped(selected, "oxicrypt-aes"), selected)
        for selected in (
            "",
            " ",
            "all",
            "oxicrypt-aes",
            "oxicrypt-rsa oxicrypt-aes",
            "oxicrypt-aes\t",
            "oxicrypt-rsa\toxicrypt-aes",
            "oxicrypt-rsa\noxicrypt-aes",
            "oxicrypt-.*",
            "oxicrypt-a.s",
            "oxicrypt-nothing",
            "none oxicrypt-rsa",
            "none ",
            "*",
        ):
            self.assertFalse(skipped(selected, "oxicrypt-aes"), repr(selected))
        self.assertFalse(skipped("none", "oxicrypt-.*"))
        self.assertFalse(skipped("oxicrypt-rsa", "oxicrypt-ecdh", "oxicrypt-rsa"))
        self.assertFalse(skipped("none"))
        self.assertFalse(skipped("none", ""))
        self.assertFalse(skipped("oxicrypt-rsa", "oxicrypt-aes", ""))


class Comments(unittest.TestCase):
    """What `scripts/comments-only.py` takes for a comment."""

    def same(self, old, new):
        self.assertEqual(Scope.SOURCE.count(old), 1, old)
        return comments.same_code(Scope.SOURCE, Scope.SOURCE.replace(old, new))

    def test_a_comment_may_change_come_and_go(self):
        for old, new in (
            ("Header.", "Another header."),
            ("//! After the header.\n", ""),
            ("Says a thing.", "States a thing.\n///\n/// In two paragraphs."),
            ("Says more.", "Says less."),
            ("let of_the_header = 1;", "let of_the_header = 2;"),
            ("/// ```\n/// let fenced = 2;\n/// ```\n", ""),
            (" // trailing", ""),
            ("nested */ end", "deeper /* and deeper */ */ end"),
            (" /* block /* nested */ end */", ""),
            ("    // inline\n", "\n"),
            ("    // inline\n", "    // inline\n    // and more\n"),
            ("/* second */ ", ""),
            ("    'x'", "    /* last */ 'x'"),
        ):
            self.assertTrue(self.same(old, new), (old, new))

    def test_what_is_no_comment_is_code(self):
        for old, new in (
            ("'x'", "'y'"),
            ("    'x'", "     'x'"),
            ("'\"', b'/'", "'\"', b'*'"),
            ("a/* b */", "a/* c */"),
            ("// raw", "// row"),
            ('"quoted"\n\n"#', '"quoted"\n"#'),
            ("// in\")", "// on\")"),
            ("    g(1", "    // g(1"),
            ("    // inline", "    inline();"),
            ("```compile_fail", "```no_run"),
        ):
            self.assertFalse(self.same(old, new), (old, new))
        self.assertFalse(comments.same_code("a b\n", "ab\n"))
        self.assertFalse(comments.same_code("a/**/b\n", "ab\n"))
        self.assertTrue(comments.same_code("a/**/b\n", "a b\n"))
        for c in "&|<>=:.-+*!%^#$?@~":
            self.assertFalse(comments.same_code(f"a {c} /**/{c} b\n", f"a {c}{c} b\n"), c)
            self.assertFalse(comments.same_code(f"a {c}/* */{c} b\n", f"a {c}{c} b\n"), c)

    def test_a_raw_string_starts_where_a_token_does(self):
        for text in (
            r'm!(r#r"\"// old");',
            r"""m!('r"\"// old");""",
            r'm!("a"r"\"// old");',
            r'm!("a"r#b"\"// old");',
            r"m!('a'r" + r'"\"// old");',
            r'm!(0xr"\"// old");',
        ):
            self.assertFalse(comments.same_code(text, text.replace("old", "new")), text)
        for prefix in ("r", "br", "cr"):
            for hashes in ("", "#"):
                text = f'f({prefix}{hashes}"\\"{hashes}, "x // old");\n'
                self.assertFalse(comments.same_code(text, text.replace("old", "new")), text)
                after = f'f({prefix}{hashes}"\\"{hashes}); // old\n'
                self.assertTrue(comments.same_code(after, after.replace("old", "new")), after)
        for text in ("f('a, 'abc'); // old\n", "f(é); // old\n"):
            with self.assertRaises(comments.Unreadable, msg=text):
                comments.same_code(text, text.replace("old", "new"))

    def test_documentation_comments_keep_their_place(self):
        for old, new, same in (
            ("fn f() {}\n", "fn f() {}\n/// d\n", False),
            ("fn f() {}\n", "/** d */ fn f() {}\n", False),
            ("//! d\nfn f() {}\n", "/// d\nfn f() {}\n", False),
            ("//! d\nfn f() {}\n", "//! d\n/// e\nfn f() {}\n", False),
            ("/*! d */\nfn f() {}\n", "/** d */\nfn f() {}\n", False),
            ("// d\nfn f() {}\n", "/// d\nfn f() {}\n", False),
            ("/// d\nfn f() {}\n", "fn f() {}\n", False),
            ("f(/** d */ a, b)\n", "f(a, /** d */ b)\n", False),
            ("/// d\n#[a]\nfn f() {}\n", "/// d\n#[a]\n/// e\nfn f() {}\n", False),
            ("/// d\nfn f() {}\n", "/// e\n// plain\n\n/// g\nfn f() {}\n", True),
            ("//! d\n/// e\nfn f() {}\n", "//! d\n//! g\n/// h\n/// i\nfn f() {}\n", True),
            ("fn f() {}\n", "//// d\nfn f() {}\n", True),
            ("fn f() {}\n", "/*** d */\nfn f() {}\n", True),
            ("fn f() {}\n", "/**/\nfn f() {}\n", True),
        ):
            self.assertEqual(comments.same_code(old, new), same, (old, new))


class Choice(unittest.TestCase):
    def test_every_job_is_a_gate(self):
        jobs = set(WORKFLOW["jobs"]) - {"scope"}
        self.assertEqual({g.partition(":")[0] for g in GATES}, jobs | {"kani", "fuzz"})
        for family in ("miri", "kani", "fuzz"):
            self.assertEqual(parts(GATES, family), set(scope_table(f"{family}_scope")))
            self.assertGreater(len(parts(GATES, family)), 1)

    def test_every_gate_is_a_commit_gate_or_a_final_one(self):
        families = [g.partition(":")[0] for g in GATES]
        self.assertEqual(sorted({*families}), sorted([*rg.COMMIT, *rg.FINAL]))
        self.assertEqual({g for g in GATES if not rg.is_final(g)}, ALWAYS | {"clippy", "test"})

    def test_the_slices_are_one_gate_that_runs_every_test(self):
        job = WORKFLOW["jobs"]["test"]
        self.assertEqual(job["strategy"]["matrix"], {"slice": [1, 2, 3, 4]})
        self.assertIn("run-test-slice.sh ${{ matrix.slice }} ${{ strategy.job-total }}", rg.steps_text(job))
        # Each slice of a run is given the one filter that the scope job printed.
        filters = [s["env"]["TESTS"] for s in job["steps"] if "TESTS" in s.get("env", {})]
        self.assertEqual(filters, ["${{ needs.scope.outputs.tests }}"])

    def test_the_base_is_given_to_the_script_that_chooses(self):
        with mock.patch.object(rg.subprocess, "run", wraps=subprocess.run) as run:
            rg.scope_of(["ISA.md"], "HEAD")
        self.assertEqual(run.call_args.args[0][1:], ["--paths", "HEAD"])

    def test_no_base_chooses_every_gate(self):
        self.assertEqual(choose(rg.scope_of(None)), (list(GATES), []))
        self.assertIsNone(rg.merge_base_of("refs/heads/no-such-branch"))

    def test_a_document_chooses_the_jobs_that_always_run(self):
        self.assertEqual(chosen("prd/aes.md"), ALWAYS)

    def test_a_source_of_doc_guard_adds_clippy(self):
        source = "tools/doc-guard/src/tests/gate_scope.rs"
        self.assertEqual(chosen(source), ALWAYS | {"clippy"})
        self.assertEqual(chosen("ISA.md", source), ALWAYS | {"clippy"})
        crate = "crates/oxicrypt-rsa/src/lib.rs"
        self.assertEqual(chosen(source, crate), chosen(crate))
        self.assertLessEqual({"clippy", "test", "build"}, chosen("tools/ct-validation/src/main.rs"))

    def test_a_document_that_a_job_reads_adds_that_job(self):
        self.assertEqual(rg.scope_of(["README.md"])["tests"], "package(=oxicrypt)")
        self.assertEqual(chosen("README.md"), ALWAYS | {"release-scripts", "bindings", "test"})
        self.assertEqual(chosen("CHANGELOG.md"), ALWAYS | {"release-scripts"})

    def test_a_test_file_reaches_its_own_package_and_what_reads_it(self):
        def reached(path):
            return rg.scope_of([path])["packages"].split()

        for path in (
            "crates/oxicrypt-rsa/tests/new.rs",
            "crates/oxicrypt-rsa/tests/data/new.json",
            "crates/oxicrypt-rsa/benches/new.rs",
            "crates/oxicrypt-rsa/examples/new.rs",
            "crates/oxicrypt-rsa/src/tests.rs",
            "crates/oxicrypt-rsa/src/pss/new_tests.rs",
        ):
            self.assertEqual(reached(path), ["oxicrypt-rsa"], path)
        for path in (
            "crates/oxicrypt-rsa/src/lib.rs",
            "crates/oxicrypt-rsa/src/contests.rs",
            "crates/oxicrypt-rsa/src/tests/data.rs",
            "crates/oxicrypt-rsa/Cargo.toml",
            "crates/oxicrypt-rsa/build.rs",
        ):
            self.assertIn("oxicrypt-dh", reached(path), path)
        self.assertEqual(
            reached("crates/oxicrypt-lms/tests/data/new.json"),
            ["acvp-harness", "oxicrypt-bench", "oxicrypt-lms"],
        )
        # No library, proof or fuzz target is built from it, and two Miri parts are.
        gates = chosen("crates/oxicrypt-aes/tests/new.rs")
        self.assertEqual(parts(gates, "miri"), {"aes", "records"})
        self.assertEqual(parts(gates, "kani") | parts(gates, "fuzz"), set())
        self.assertEqual(gates & {"build", "bindings", "doctests", "clippy"}, {"clippy"})

    def test_a_fuzz_crate_selects_its_targets_and_no_test(self):
        ffi = {
            "aes_handles", "drbg_handles", "ecc_handles", "hash_handles", "module_settings", "rsa_handles",
        }
        folder = "crates/oxicrypt-ffi/fuzz/"
        for path, targets in (
            (folder + "fuzz_targets/aes_handles.rs", {"aes_handles"}),
            (folder + "run-aes-handles.sh", {"aes_handles"}),
            (folder + "run-handles.sh", ffi),
            (folder + "fuzz_targets/shared.rs", ffi),
            (folder + "Cargo.lock", ffi),
            (folder + "README.md", set()),
            ("crates/oxicrypt-maxwell/fuzz/seeds/estimators/new", {"estimators"}),
            ("scripts/run-fuzz.sh", ffi | {"estimators"}),
        ):
            self.assertEqual(chosen(path), ALWAYS | {f"fuzz:{t}" for t in targets}, path)
        self.assertEqual(parts(chosen("crates/oxicrypt-cmac/src/lib.rs"), "fuzz"), {"aes_handles", "hash_handles"})
        self.assertEqual(parts(chosen("crates/oxicrypt-rsa/src/lib.rs"), "fuzz"), {"rsa_handles"})
        self.assertEqual(parts(chosen("crates/oxicrypt-dh/src/lib.rs"), "fuzz"), set())

    def test_a_miri_part_is_chosen_by_the_crates_it_tests_and_no_other(self):
        tested = {
            "aes": {"aes", "records"},
            "aes-accel": {"base"},
            "cmac": {"cmac"},
            "ecdh": {"ecc_ecdh"},
            "ecdsa": {"ecc_p256", "ecc_p384", "ecc_ecdh"},
            "ffi": {"ffi", "ecc_c", "rsa"},
            "hmac": {"hmac"},
            "keccak-accel": {"base"},
            "module": {"base"},
            "platform": {"base"},
            "rsa": {"rsa"},
            "sha": {"sha"},
            "sha-accel": {"base"},
            "xof": {"xof"},
            "zeroize": {"base"},
        }
        self.assertEqual(set().union(*tested.values()), parts(GATES, "miri"))
        packages = scope_table("package_scope")
        self.assertIn("oxicrypt-imageread", packages)
        for package, (folder, *_) in packages.items():
            for name in ("src/new.rs", "tests/new.rs"):
                want = tested.get(package.removeprefix("oxicrypt-"), set())
                scope = rg.scope_of([f"{folder}/{name}"])
                self.assertEqual(set(scope["miri"].split()), want, (package, name))
        self.assertEqual(set(rg.scope_of(None)["miri"].split()), parts(GATES, "miri"))

    def test_a_crate_chooses_what_is_built_from_it(self):
        gates = chosen("crates/oxicrypt-aes/src/ccm.rs")
        self.assertEqual(
            parts(gates, "kani"), {"oxicrypt-aes", "oxicrypt-cmac", "oxicrypt-ffi"}
        )
        self.assertLessEqual({"clippy", "test", "bindings"}, gates)
        self.assertNotIn("maxwell", gates)
        # The two that build the C library, and name no package it is built from.
        self.assertLessEqual({"bindings", "release-scripts"}, chosen("crates/oxicrypt-cmac/src/lib.rs"))

        gates = chosen("crates/oxicrypt-rsa/src/lib.rs")
        self.assertEqual(parts(gates, "kani"), {"oxicrypt-ffi"})
        self.assertIn("test", gates)

        gates = chosen("crates/oxicrypt-dh/src/lib.rs")
        self.assertEqual(parts(gates, "miri") | parts(gates, "kani"), set())
        self.assertIn("test", gates)

        self.assertIn("maxwell", chosen("crates/oxicrypt-maxwell/src/lib.rs"))

    def test_a_vendored_file_selects_the_miri_part_that_opens_it(self):
        folder = "vendor/nist/acvp-server/gen-val/json-files/"
        vectors = folder + "RSA-sigVer-FIPS186-5/new.json"
        for paths, miri in (
            ([vectors], {"rsa"}),
            ([vectors, "crates/oxicrypt-dh/src/lib.rs"], {"rsa"}),
            ([vectors, "crates/oxicrypt-xof/tests/new.rs"], {"rsa", "xof"}),
            ([folder + "RSA-sigVer-FIPS186-5-new/new.json"], set()),
            ([folder + "LMS-sigVer-1.0/new.json"], set()),
        ):
            gates = chosen(*paths)
            self.assertEqual(parts(gates, "miri"), miri, paths)
            self.assertEqual(parts(gates, "kani") | parts(gates, "fuzz"), set(), paths)
            self.assertEqual(",miri," in rg.scope_of(paths)["jobs"], bool(miri), paths)
        # A part that the package selects too is listed once.
        listed = rg.scope_of([vectors, "crates/oxicrypt-rsa/src/lib.rs"])["miri"].split()
        self.assertEqual(listed, ["rsa"])

    def test_the_slices_leave_out_what_another_job_tests(self):
        for path, package in (
            ("crates/oxicrypt-maxwell/src/lib.rs", "oxicrypt-maxwell"),
            ("benches/benches/new.rs", "oxicrypt-bench"),
            ("crates/oxicrypt-test-vectors/src/lib.rs", "oxicrypt-test-vectors"),
        ):
            scope = rg.scope_of([path])
            self.assertIn(package, scope["packages"].split())
            self.assertNotIn(f"(={package})", scope["tests"])
        self.assertEqual(rg.scope_of(["crates/oxicrypt-maxwell/tests/new.rs"])["maxwell"], "true")

    def test_a_folder_of_a_list_is_no_start_of_another_name(self):
        """A list names `crates/oxicrypt-sha/tests/common`."""
        for path, reads in (("common/new.rs", True), ("common_new.rs", False)):
            scope = rg.scope_of([f"crates/oxicrypt-sha/tests/{path}"])
            self.assertEqual("oxicrypt-xof" in scope["packages"].split(), reads, path)
            self.assertEqual("xof" in scope["miri"].split(), reads, path)

    def test_a_job_that_tests_named_packages_runs_when_one_is_reached(self):
        matrix = {g: entry["crate"] for g, (_, entry) in GATES.items() if "crate" in entry}
        self.assertEqual({g.partition(":")[0] for g in matrix}, {"features"})
        for crate, families in (
            ("oxicrypt-rsa", {"fault-injection", "testing-interfaces"}),
            ("oxicrypt-ml-kem", {"fault-injection", "testing-interfaces"}),
            ("oxicrypt-entropy", {"fault-injection", "testing-interfaces", "release-guard"}),
            ("oxicrypt-aes", {"fault-injection", "testing-interfaces", "release-guard", "i686"}),
        ):
            path = f"crates/{crate}/src/lib.rs"
            reached = rg.scope_of([path])["packages"].split()
            self.assertIn(crate, reached)
            gates = chosen(path)
            for family in ("fault-injection", "testing-interfaces", "release-guard", "i686"):
                step = [s for s in GATES[family][0]["steps"] if "--unaffected" in s.get("run", "")]
                named = set(re.findall(r"--unaffected (.+); then exit", str(step)))
                want = any(set(names.split()) & set(reached) for names in named)
                self.assertEqual(family in gates, want, f"{crate} {family}")
            self.assertLessEqual({f for f in families if f != "release-guard"}, gates, crate)
            for gate, tested in matrix.items():
                self.assertEqual(gate in gates, tested in reached, f"{crate} {gate}")
        self.assertNotIn("i686", chosen("crates/oxicrypt-rsa/src/lib.rs"))

    def test_a_guard_names_every_package_its_step_tests(self):
        """A step that tests a package and has no guard is in one of the jobs
        that another output scopes, or that run on every such change."""
        elsewhere = {"clippy", "maxwell", "bindings", "doc-guard"}
        guarded = 0
        for name, job in WORKFLOW["jobs"].items():
            for step in job["steps"]:
                run = str(step.get("run") or "")
                guard = re.search(r"--unaffected (.+); then", run)
                if not guard:
                    tested = re.search(r"cargo\b.* (nextest run|test|clippy)\b.* -p ", run)
                    self.assertFalse(tested and name not in elsewhere, f"{name}: {run}")
                    continue
                guarded += 1
                environment = job.get("env", {})
                self.assertEqual(
                    environment.get("PACKAGES"), "${{ needs.scope.outputs.packages }}", name
                )
                self.assertEqual(job["needs"], "scope")
                if '"$5"' in guard.group(1):
                    # `ran` runs its arguments, and `$5` is what follows `-p`.
                    for line in re.findall(r"^\s*ran (.*)$", run, re.M):
                        words = line.split()
                        self.assertEqual((words[3], words[4][:1]), ("-p", words[4][:1]), line)
                        self.assertRegex(words[4], r"^[a-z]")
                    continue
                tested = set(re.findall(r" -p ([a-z$][^ )]*(?: matrix\.crate \}\})?)", run))
                self.assertLessEqual(tested, set(re.split(r" (?!matrix|\}\})", guard.group(1))) | (
                    {"$pkg"} if '"$pkg"' in run else set()
                ), f"{name}: {run}")
        self.assertGreater(guarded, 30)

    def test_a_guard_and_its_loop_ask_for_the_same_packages(self):
        packages = listed_packages()
        self.assertLessEqual({"oxicrypt-aes", "acvp-harness", "xtask"}, packages)
        loops = 0
        for name, job in WORKFLOW["jobs"].items():
            for step in job["steps"]:
                run = str(step.get("run") or "")
                if '"$5"' in run or "--unaffected" not in run:
                    continue
                self.assertEqual(guard_faults(run, packages), [], f"{name}: {run}")
                loops += run.count("then continue; fi")
        self.assertEqual(loops, 4)
        # Each fault, in a step that has none.
        guard = "if scripts/gate-scope.sh --unaffected %s; then %s; fi\n"
        outer = guard % ("oxicrypt-aes oxicrypt-rsa", "exit 0")
        inner = guard % ('"$pkg"', "continue")
        step = (
            outer
            + "for want in oxicrypt-aes:1 \\\n  oxicrypt-rsa:2; do\n  "
            + inner
            + '  cargo test -p "$pkg"\ndone'
        )
        self.assertEqual(guard_faults(step, packages), [])
        for old, new, fault in (
            ('"$pkg"; then', "oxicrypt-aes; then", "a loop asks for oxicrypt-aes"),
            (" oxicrypt-rsa;", ";", "a loop goes through oxicrypt-rsa, which its guard leaves out"),
            ("--unaffected oxi", "  --unaffected oxi", "a guard of another form"),
        ):
            self.assertEqual(step.count(old), 1, old)
            self.assertEqual(guard_faults(step.replace(old, new), packages), [fault])
        unguarded = step.replace(outer, "").replace(inner, "")
        self.assertEqual(guard_faults(unguarded, packages), ["a loop without a guard"])

    def test_a_scope_job_that_failed_leaves_every_job_to_run(self):
        """GitHub skips a job whose `needs` failed, unless its condition has a
        status function, and every output of the failed job is empty."""
        empty = {key: "" for key in WORKFLOW["jobs"]["scope"]["outputs"]}
        self.assertLessEqual(rg.WHOLE.keys(), empty.keys())
        needing = 0
        for name, job in WORKFLOW["jobs"].items():
            if "scope" not in str(job.get("needs", "")):
                continue
            needing += 1
            for _, matrix in rg.matrices(job):
                context = {**rg.context_of(empty, matrix), "needs.scope.result": "failure"}
                self.assertIn("!cancelled()", str(job.get("if")), name)
                self.assertTrue(rg.holds(job.get("if"), context, True), name)
                for step in job["steps"]:
                    run = str(step.get("run") or "")
                    self.assertFalse(rg.passes_early(run, context), f"{name}: {run}")
        self.assertGreater(needing, 12)

    def test_a_miri_part_is_left_out_only_by_a_scope_job_that_succeeded(self):
        (step,) = [s for s in WORKFLOW["jobs"]["miri"]["steps"] if "scope.result" in s.get("run", "")]
        for result, parts, left_out in (
            ("success", "", True),
            ("success", "sha", True),
            ("success", "sha aes", False),
            ("failure", "", False),
        ):
            context = {**rg.context_of(rg.WHOLE, {"part": "aes"}), "needs.scope.result": result}
            with tempfile.NamedTemporaryFile("r", encoding="utf-8") as output:
                subprocess.run(
                    ["bash", "-ec", rg.substitute(step["run"], context)],
                    env={**os.environ, "PARTS": parts, "GITHUB_OUTPUT": output.name},
                    capture_output=True,
                    check=True,
                )
                self.assertEqual("run=false" in output.read(), left_out, (result, parts))

    def test_the_condition_at_the_start_of_a_step_is_read_both_ways(self):
        context = rg.context_of({**rg.WHOLE, "bindings": "false", "packages": "none"}, {})
        test = 'if [ "${{ needs.scope.outputs.bindings }}" %s "%s" ]; then\n  exit 0\nfi\nfalse'
        for sign, word, ends in (
            ("=", "false", True),
            ("=", "true", False),
            ("!=", "true", True),
            ("!=", "false", False),
        ):
            self.assertEqual(rg.passes_early(test % (sign, word), context), ends, (sign, word))
            commented = "# Why.\n" + test % (sign, word)
            self.assertEqual(rg.passes_early(commented, context), ends)
        skips = test % ("=", "false")
        self.assertFalse(rg.passes_early(skips.replace("exit 0", "echo 0"), context))
        self.assertFalse(rg.passes_early("true\n" + skips, context))
        guard = "if scripts/gate-scope.sh --unaffected oxicrypt-aes; then exit 0; fi\nfalse"
        self.assertTrue(rg.passes_early(guard, context))
        for packages in ("all", "", "oxicrypt-aes", "oxicrypt-aes oxicrypt-rsa", "nonsense"):
            context["needs.scope.outputs.packages"] = packages
            self.assertEqual(rg.passes_early(guard, context), False, packages)

    def test_a_run_replaces_only_an_earlier_run_of_its_pull_request(self):
        """The two expressions of `concurrency`, for each event that starts a run."""
        concurrency = WORKFLOW["concurrency"]
        self.assertEqual(set(concurrency), {"group", "cancel-in-progress"})

        def value(text, github):
            def one(expression):
                parts = [part.strip() for part in expression.split("||")]
                for part in parts:
                    left, equal, right = part.partition(" == ")
                    found = github.get(left.removeprefix("github."))
                    if equal:
                        found = found == right.strip("'")
                    if found:
                        return str(found)
                return str(found)

            return re.sub(r"\$\{\{ (.*?) \}\}", lambda m: one(m.group(1)), text)

        def run(event, run_id, number=None):
            github = {
                "event_name": event,
                "run_id": run_id,
                "event.pull_request.number": number,
            }
            return (
                value(concurrency["group"], github),
                value(concurrency["cancel-in-progress"], github),
            )

        self.assertEqual(run("pull_request", 1, 7), run("pull_request", 2, 7))
        self.assertEqual(run("pull_request", 1, 7)[1], "True")
        groups = [
            run("pull_request", 1, 7)[0],
            run("pull_request", 2, 8)[0],
            run("schedule", 7)[0],
            run("schedule", 8)[0],
            run("workflow_dispatch", 7)[0],
            run("workflow_dispatch", 8)[0],
        ]
        self.assertEqual(len(set(groups)), len(groups), groups)
        self.assertEqual(run("schedule", 1)[1], "False")
        self.assertEqual(run("workflow_dispatch", 1)[1], "False")
        # A job of its own could still cancel a run.
        for name, job in WORKFLOW["jobs"].items():
            self.assertNotIn("concurrency", job, name)

    def test_what_every_part_reads_chooses_every_part(self):
        miri, kani, fuzz = (
            {g for g in GATES if g.startswith(family)} for family in ("miri:", "kani:", "fuzz:")
        )
        for path in (
            "Cargo.lock",
            "Cargo.toml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "crates/oxicrypt-new/src/lib.rs",
            '"crates/oxicrypt-aes/src/a\\"b.rs"',
        ):
            self.assertLessEqual(miri | kani | fuzz | {"clippy"}, chosen(path), path)
        for path, gates in (
            ("scripts/run-miri.sh", miri),
            ("scripts/check-kani-proofs.sh", kani),
            ("scripts/run-fuzz.sh", fuzz),
        ):
            self.assertEqual(chosen(path), ALWAYS | gates, path)
        self.assertLessEqual(miri | {"test", "maxwell", "fault-injection"}, chosen(".config/nextest.toml"))
        self.assertIn("miri:aes", chosen("crates/oxicrypt-aes/src/\u00e9.rs"))

    def test_what_is_in_no_known_crate_selects_every_test(self):
        def selected(*paths):
            scope = rg.scope_of(list(paths))
            return scope["packages"], scope["tests"]

        every = ("all", rg.WHOLE["tests"])
        source = "crates/oxicrypt-timer/src/lib.rs"
        self.assertIn("package(=oxicrypt-timer)", selected(source)[1])
        for path in (
            "Cargo.lock",
            "Cargo.toml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            ".config/nextest.toml",
            "docs/llm-api-manifest/any.yaml",
            "any",
            "crates/any.rs",
            "crates/oxicrypt-new/src/lib.rs",
            "crates/oxicrypt-timer/Cargo.lock",
            "crates/oxicrypt-timer/rust-toolchain.toml",
            "crates/oxicrypt-timer/.cargo/config.toml",
        ):
            self.assertEqual(selected(path), every, path)
            self.assertEqual(selected(source, path), every, path)
            self.assertEqual(selected("ISA.md", path, source), every, path)
        self.assertEqual(rg.scope_of(None)["packages"], "all")
        self.assertEqual(selected("ISA.md"), ("none", "none"))
        self.assertEqual(selected("ISA.md", source), selected(source))
        self.assertEqual(selected("crates/oxicrypt-timer/Cargo.toml"), selected(source))

    def test_a_file_outside_the_packages_selects_what_names_it(self):
        source = "crates/oxicrypt-timer/src/lib.rs"
        for path, packages, jobs in (
            (".github/workflows/ci.yml", "none", ()),
            (".github/workflows/release-artifacts.yml", "none", ()),
            ("scripts/any.sh", "none", ()),
            ("scripts/gate-scope.sh", "none", ()),
            ("scripts/run-gates.py", "none", ()),
            ("scripts/release-sign.sh", "none", ("bindings", "release-scripts")),
            ("scripts/check-ct-eq-codegen.sh", "none", ("build",)),
            ("rustfmt.toml", "none", ()),
            ("playground/src/main.rs", "none", ()),
            ("tools/acvp-gen/main.go", "none", ()),
            ("vendor/other/any.txt", "none", ()),
            ("vendor/nist/cavp-drbg/any.txt", "drbg", ("accelerated", "c-integration")),
            (".github/probes/any.c", "integrity-probe", ()),
            ("examples/go/main.go", "none", ("release-scripts",)),
            ("lama.yaml", "quickstarts", ("release-scripts",)),
        ):
            scope = rg.scope_of([path])
            self.assertTrue(set(jobs) <= set(scope["jobs"].split(",")), (path, scope["jobs"]))
            self.assertIn(packages.removeprefix("oxicrypt-"), scope["packages"], path)
            if packages == "none":
                found = [scope[k] for k in ("packages", "miri", "kani", "fuzz", "jobs")]
                self.assertEqual(found, ["none", "", "", "", ",".join(["", *jobs, ""])], path)
                self.assertEqual(rg.scope_of([path, source])["tests"], rg.scope_of([source])["tests"])

    def test_the_api_manifest_selects_the_tests_of_what_embeds_it(self):
        scope = rg.scope_of(["docs/llm-api-manifest/llm-api.yaml"])
        self.assertEqual(
            set(scope["packages"].split()),
            {"acvp-harness", "esv-harness", "oxicrypt", "oxicrypt-cli", "oxicrypt-ffi"},
        )
        found = [scope[k] for k in ("miri", "kani", "fuzz", "maxwell", "bindings")]
        self.assertEqual(found, ["", "", "", "false", "true"])
        # It is compiled into what these build, so what only builds them runs too.
        self.assertLessEqual({"build", "release-scripts", "doctests"}, set(scope["jobs"].split(",")))

    def test_the_change_is_what_differs_from_the_merge_base(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(rg, "ROOT", root):

            def git(*args):
                git_in(root, *args)

            def commit(name):
                with open(os.path.join(root, name), "w", encoding="utf-8") as f:
                    f.write(name)
                git("add", name)
                git("commit", "-m", name)

            git("init", "-b", "main")
            commit("first")
            git("checkout", "-b", "work")
            commit("second")
            git("tag", "passed")
            commit("third")
            git("checkout", "main")
            commit("on-main")
            git("checkout", "work")
            with open(os.path.join(root, "first"), "a", encoding="utf-8") as f:
                f.write("edited")
            open(os.path.join(root, "new"), "w", encoding="utf-8").close()
            now = rg.inputs().tree
            for base, paths in (
                ("main", ["first", "new", "second", "third"]),
                ("passed", ["first", "new", "third"]),
            ):
                self.assertEqual(rg.between(rg.merge_base_of(base), now), paths)

    def test_overrides_name_what_is_needed_and_left_out(self):
        scope = rg.scope_of(["prd/aes.md"])
        run, missing = choose(scope, only="fmt,miri:aes")
        self.assertEqual(run, ["fmt", "miri:aes"])
        self.assertEqual(set(missing), ALWAYS - {"fmt"})
        run, missing = choose(scope, skip="lama,kani")
        self.assertEqual((set(run), missing), (ALWAYS - {"lama"}, ["lama"]))
        run, missing = choose(scope, everything=True, skip="kani")
        self.assertEqual((len(run), missing), (len(GATES) - len(parts(GATES, "kani")), []))
        with self.assertRaises(rg.Unreadable):
            choose(scope, only="mir")

    def test_an_expression_that_is_not_known_stops_the_script(self):
        for condition in ("${{ github.actor == 'x' }}", "${{ startsWith('a', 'b') }}"):
            with self.assertRaises(rg.Unreadable):
                rg.holds(condition, {}, False)


TRACKED = rg.git("ls-files").splitlines()
FOLDERS = {name[:i] for name in TRACKED for i, letter in enumerate(name) if letter == "/"}
# What a script may name without its folder. A fixture is named by its path: one
# may be called `Cargo.toml`, which in a script means the file of the workspace.
SCRIPTS = {
    f.rpartition("/")[2]: f
    for f in TRACKED
    if f.startswith(("scripts/", ".github/probes/")) and not f.startswith("scripts/fixtures/")
}


def without_comments(text):
    lines = text.replace("\\\n", " ").splitlines()
    return "\n".join(line for line in lines if not re.match(r"\s*(#|//)", line))


def named_paths(text, folder=""):
    """The files and folders of the repository that `text`, of a file in
    `folder`, names: by the whole path, one that starts with `../`, or, for a
    script, its name alone."""
    found = set()
    for word in re.findall(r"[\w./-]+", re.sub(r"\$[{(]?\w+[})]?", "", without_comments(text))):
        if word.startswith("../"):
            word = os.path.normpath(os.path.join(folder, word))
        word = re.sub(r"^(\.\.?/|/)+", "", word).rstrip("/.")
        word = SCRIPTS.get(word, word)
        if word in TRACKED or word in FOLDERS and ("/" in word or word in ("keys", "examples")):
            found.add(word)
    return found


def read_by(job):
    """The text of a job's steps and of the scripts and Makefiles they run, and
    the files and folders these name."""
    text = "\n".join(str(step.get("run") or "") for step in job["steps"])
    todo, found = named_paths(text), set()
    while todo:
        path = todo.pop()
        # It decides for the job, and is no input of it.
        if path in found or path == "scripts/gate-scope.sh":
            continue
        found.add(path)
        if path + "/Makefile" in TRACKED:
            todo.add(path + "/Makefile")
        if path in SCRIPTS.values() or path.endswith("/Makefile"):
            with open(os.path.join(rg.ROOT, path), encoding="utf-8") as f:
                more = f.read()
            todo |= named_paths(more, os.path.dirname(path))
            text += "\n" + more
    return text, found


def holders(path):
    """The package that holds a path, without its prefix, in a set, or nothing."""
    return {
        name.removeprefix("oxicrypt-")
        for name, (folder, *_) in scope_table("package_scope").items()
        if (path + "/").startswith(folder + "/")
    }


def built_with(words):
    """Those of the words `built:<package>` whose package one of `words` is built
    from, tests aside."""
    table = {
        name.removeprefix("oxicrypt-"): " ".join(rest[1:]).split("+")[0].split()
        for name, rest in scope_table("package_scope").items()
    }
    todo, found = [word.removeprefix("built:") for word in words], set()
    while todo:
        name = todo.pop()
        if name in table and name not in found:
            found.add(name)
            todo += table[name]
    return {f"built:{name}" for name in found}


def packages_of(job):
    """The words of `job_scope` for the packages the steps of a job name."""
    text, _ = read_by(job)
    matrix = {str(entry.get("crate", "")) for _, entry in rg.matrices(job)}
    tested, built = set(), set()
    for line in without_comments(text).splitlines():
        names = re.findall(r"(?<= -p )[a-z][a-z0-9-]*", line)
        if re.search(r"cargo (\+nightly )?(test|nextest|clippy)\b", line):
            tested |= {*names, *(["*"] if "clippy --workspace" in line else [])}
        elif re.search(r"cargo (build|rustc)\b", line):
            built |= {*names, *(["*"] if " --workspace" in line else [])}
        # The packages of its loop are those Cargo lists, for their doctests.
        elif "cargo metadata" in line:
            built.add("*")
        for guard in re.findall(r"--unaffected (.+); then", line):
            tested |= {name for name in guard.split() if re.fullmatch(r"[a-z][a-z0-9-]*", name)}
    if "matrix.crate" in text:
        tested |= matrix
    built = {"*"} if "*" in built else built - tested
    tested = {"*"} if "*" in tested else tested
    short = lambda name: name.removeprefix("oxicrypt-")
    return {*map(short, tested), *(f"built:{short(name)}" for name in built)}


class Jobs(unittest.TestCase):
    """The list `job_scope` of `scripts/gate-scope.sh` against the steps."""

    LISTED = scope_table("job_scope")
    # Named by `bump-version.sh`, which the job runs on a repository of its own.
    UNREAD = {"release-scripts": {"ISA.md", "playground/Cargo.toml", "docs/llm-api-manifest"}}
    # What a job reads without a step or a script that names it: the drafts by a
    # pattern, and `doc-guard`, which `package_scope` leaves out, by `--workspace`.
    READ = {
        "acvp-harness/llm-api-draft.yaml",
        "esv-harness/llm-api-draft.yaml",
        "tools/doc-guard",
    }

    def faults(self, job, listed, steps):
        """What the words `listed` leave out of a job, or hold and it does not
        name."""
        listed = set(listed)
        packages = {word for word in listed if not re.search(r"[/.]|^(keys|examples|LICENSE.*)$", word)}
        faults = [f"package {word}" for word in packages ^ packages_of(steps)]
        if "examples" in listed:
            faults.remove("package built:oxicrypt")  # by examples/rust/run.sh, from its path
        read = read_by(steps)[1] - self.UNREAD.get(job, set())
        everything = listed & {"*", "built:*"}
        for path in read:
            held = {path[:i] for i, letter in enumerate(path) if letter == "/"} | {path}
            # A change to these selects every job.
            if held & listed or path in ("Cargo.toml", "Cargo.lock"):
                continue
            owners = holders(path)
            tests = re.search(r"/(tests|benches|examples)(/|$)", path)
            built = {f"built:{name}" for name in owners} & built_with(listed)
            if not (owners & listed or owners and everything or built and not tests):
                faults.append(f"not listed: {path}")
        for path in listed - packages - self.READ:
            if not any(name == path or name.startswith(path + "/") for name in read):
                faults.append(f"not read: {path}")
        return sorted(faults)

    def test_the_list_holds_what_each_job_reads(self):
        scoped = {name for name, job in WORKFLOW["jobs"].items() if "scope" in str(job.get("needs"))}
        # Each slice, `maxwell` and `miri` have an output of their own.
        self.assertEqual(scoped - {"test", "maxwell", "miri"}, set(self.LISTED))
        self.assertLessEqual(self.READ, {*TRACKED, *FOLDERS})
        for job, listed in self.LISTED.items():
            self.assertEqual(self.faults(job, listed, WORKFLOW["jobs"][job]), [], job)

    def test_each_kind_of_fault_is_found(self):
        for job, word, fault in (
            ("accelerated", "cmac", "package cmac"),
            ("features", "ml-kem", "package ml-kem"),
            ("clippy", "*", "package *"),
            ("build", "built:*", "package built:*"),
            ("release-scripts", "built:cli", "package built:cli"),
            ("build", "scripts/check-ct-eq-codegen.sh", "not listed: scripts/check-ct-eq-codegen.sh"),
            ("bindings", "scripts/release-sign.sh", "not listed: scripts/release-sign.sh"),
            ("c-integration", ".github/probes/flip-byte.py", "not listed: .github/probes/flip-byte.py"),
            ("c-integration", "crates/oxicrypt-ml-kem/tests/data", "not listed: crates/oxicrypt-ml-kem/tests/data"),
            ("release-scripts", "examples", "not listed: examples"),
        ):
            listed = self.LISTED[job]
            self.assertEqual(listed.count(word), 1, (job, word))
            without = [w for w in listed if w != word]
            self.assertIn(fault, self.faults(job, without, WORKFLOW["jobs"][job]), (job, word))
        job = WORKFLOW["jobs"]["i686"]
        for word, fault in (("rsa", "package rsa"), ("scripts/any.sh", "not read: scripts/any.sh")):
            self.assertEqual(self.faults("i686", [*self.LISTED["i686"], word], job), [fault])

    def test_a_job_that_can_be_left_out_asks_for_itself(self):
        asked = 0
        for name, job in WORKFLOW["jobs"].items():
            condition = str(job.get("if", ""))
            if "scope" not in condition:
                self.assertIn(name, ALWAYS | {"scope", "test", "maxwell", "bindings"})
                continue
            asked += 1
            for jobs, runs in (
                (f",{name},", True),
                (f",other,{name},more,", True),
                ("", True),
                (",", False),
                (",other,", False),
                (f",{name}-more,", False),
            ):
                context = rg.context_of({**rg.WHOLE, "jobs": jobs}, {})
                self.assertEqual(rg.holds(job["if"], context, False), runs, (name, jobs))
        self.assertGreater(asked, 10)


class Runs(unittest.TestCase):
    def run_steps(self, *steps):
        with tempfile.TemporaryDirectory() as logs:
            return quietly(rg.run_gate, "g", {}, {"steps": list(steps)}, {}, logs)

    def test_a_failed_step_fails_the_gate(self):
        passed, out = self.run_steps(
            {"name": "first", "run": "false\ntrue"},
            {"name": "second", "run": "true"},
            {"name": "third", "run": "true", "if": "${{ !cancelled() }}"},
        )
        self.assertFalse(passed)
        self.assertIn("FAILED (1)", out)
        self.assertNotIn("second", out)
        self.assertIn("third", out)

    def test_a_gate_that_runs_nothing_fails(self):
        self.assertFalse(self.run_steps({"uses": "actions/checkout@v4"})[0])
        self.assertFalse(self.run_steps({"run": "sudo true"})[0])

    def test_a_step_is_not_left_out_with_a_check_in_it(self):
        for step in (
            {"run": "git fetch origin main\nfalse"},
            {"run": "sudo true && false"},
            {"run": "false", "continue-on-error": "${{ false }}"},
        ):
            with self.assertRaises(rg.Unreadable):
                self.run_steps({"run": "true"}, step)

    def test_a_scope_value_that_is_only_printed_is_no_condition(self):
        step = {"run": 'echo "${{ needs.scope.outputs.maxwell }}"'}
        scope = rg.scope_of(["prd/aes.md"])
        self.assertTrue(rg.needed("g", {"steps": [step]}, {}, scope))
        self.assertTrue(rg.needed("g", {"steps": [{"uses": "a/b@v1"}]}, {}, scope))
        steps = GATES["maxwell"][0]["steps"]
        self.assertFalse(rg.needed("g", {"steps": steps}, {}, scope))
        self.assertTrue(rg.needed("g", {"steps": [*steps, {"run": "true"}]}, {}, scope))
        for name in ("test", "maxwell", "bindings", "testing-interfaces"):
            self.assertNotIn(name, chosen("prd/aes.md"))

    def test_a_file_the_caller_names_for_shells_is_not_run(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as f:
            f.write("exit 0\n")
            f.flush()
            with mock.patch.dict(os.environ, {"BASH_ENV": f.name, "ENV": f.name}):
                self.assertFalse(self.run_steps({"run": "false"})[0])
                self.assertFalse({"BASH_ENV", "ENV"} & rg.callers_environment().keys())
                self.assertIn("PATH", rg.callers_environment())

    def test_steps_pass_values_on(self):
        passed, out = self.run_steps(
            {"id": "a", "run": 'echo "k=v" >> "$GITHUB_OUTPUT"\necho "E=1" >> "$GITHUB_ENV"'},
            {"name": "named", "run": '[ "$E" = 1 ]', "if": "${{ steps.a.outputs.k == 'v' }}"},
        )
        self.assertTrue(passed, out)
        self.assertIn("named", out)

    def run_real(self, name, narrowed=None, **environment):
        """Run a real gate with programs that only record how they were called."""
        with tempfile.TemporaryDirectory() as temp:
            calls = os.path.join(temp, "calls")
            for program in ("cargo", "rustup"):
                path = os.path.join(temp, program)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(
                        "#!/bin/sh\n"
                        f'echo "{program} $* EA=$OXICRYPT_EA_DATA'
                        ' OPTIONAL=$OXICRYPT_EA_DATA_OPTIONAL PROFILE=$NEXTEST_PROFILE'
                        f' FLAGS=$RUSTFLAGS" >> "{calls}"\n'
                        "echo 'a::b'\necho 'test result: ok. 1 passed'\n"
                    )
                os.chmod(path, 0o755)
            environment["PATH"] = temp + os.pathsep + os.environ["PATH"]
            with mock.patch.dict(os.environ, environment):
                result, out = quietly(rg.run_gate, name, WORKFLOW, *GATES[name], temp, narrowed)
            open(calls, "a", encoding="utf-8").close()
            with open(calls, encoding="utf-8") as f:
                return result, out, f.read()

    def test_real_gates_run_their_commands(self):
        for name, *commands in (
            (
                "test",
                "cargo nextest run --workspace",
                "-E not package(oxicrypt-maxwell) --partition slice:1/1",
            ),
            ("maxwell", "cargo nextest run -p oxicrypt-maxwell"),
            ("features:2", "cargo test -p oxicrypt-ml-kem --release --features parallel "),
            ("miri:cmac", "cargo +nightly miri nextest run", "-p oxicrypt-cmac"),
        ):
            passed, out, calls = self.run_real(name)
            self.assertTrue(passed, f"{name}: {out}")
            for command in commands:
                self.assertIn(command, calls, name)
            self.assertIn("FLAGS=-D warnings", calls, name)
        # Two whose scripts read more of the output than the stand-ins give.
        _, _, calls = self.run_real("clippy")
        self.assertIn("cargo clippy --workspace --all-targets -- -D warnings", calls)
        passed, _, calls = self.run_real("kani:oxicrypt-cmac")
        self.assertIn("cargo kani -p oxicrypt-cmac", calls)
        self.assertFalse(passed, "no harness was verified")

    def test_a_narrowed_gate_runs_the_packages_the_change_reaches(self):
        scope = rg.scope_of(["crates/oxicrypt-rsa/src/lib.rs"])
        narrowed = {key: scope[key] for key in ("packages", "tests")}
        self.assertIn("package(=oxicrypt-rsa)", narrowed["tests"])
        self.assertNotIn("oxicrypt-aes", narrowed["tests"])
        passed, out, calls = self.run_real("test", narrowed)
        self.assertTrue(passed, out)
        self.assertIn(f"-E {narrowed['tests']} --partition slice:1/1", calls)

        _, out, calls = self.run_real("fault-injection", narrowed)
        self.assertIn("cargo nextest run -p oxicrypt-rsa --features fault-injection", calls)
        self.assertNotIn("-p oxicrypt-ecdsa", calls)
        self.assertIn("nothing oxicrypt-ecdsa is built from or reads changed — skipping", out)
        _, out, calls = self.run_real("fault-injection")
        self.assertIn("-p oxicrypt-ecdsa", calls)
        self.assertNotIn("skipping", out)

        _, _, calls = self.run_real("accelerated", {"packages": "oxicrypt-cmac"})
        self.assertIn("-p oxicrypt-cmac ", calls)
        self.assertNotIn("-p oxicrypt-aes ", calls)

        passed, out, calls = self.run_real("test", {"packages": "none", "tests": "none"})
        self.assertEqual((passed, calls.count("nextest")), (True, 0))
        self.assertIn("the change affects no test outside oxicrypt-maxwell — skipping", out)

    def test_a_setting_that_narrows_the_tests_is_dropped(self):
        _, _, calls = self.run_real(
            "maxwell",
            OXICRYPT_EA_DATA="/data",
            OXICRYPT_EA_DATA_OPTIONAL="1",
            NEXTEST_PROFILE="quick",
        )
        self.assertIn("EA=/data OPTIONAL= PROFILE= ", calls)

    def test_the_inputs_of_this_repository_can_be_told(self):
        told = rg.inputs()
        paths = rg.git("ls-tree", "-r", "--name-only", told.tree).splitlines()
        self.assertIn("scripts/run-gates.py", paths)
        self.assertLessEqual(set(paths), {mark[0] for mark in told.marks})
        self.assertIn("rustc 1.", str(told.programs))
        self.assertIn("nextest", str(told.programs))

    def test_a_pipe_hides_no_failure_where_the_job_asks_for_bash(self):
        self.assertFalse(self.run_steps({"run": "false | true", "shell": "bash"})[0])

    def test_a_steps_own_environment_wins(self):
        passed, out = self.run_steps(
            {"run": 'echo "K=job" >> "$GITHUB_ENV"'},
            {"run": '[ "$K" = step ]', "env": {"K": "step"}},
        )
        self.assertTrue(passed, out)

    def test_exit_codes(self):
        def job(command):
            return ({"steps": [{"run": command}]}, {})

        gates = {"fmt": job("true"), "lama": job("true"), "bad": job("false")}
        scope = rg.scope_of(["prd/aes.md"])
        with tempfile.TemporaryDirectory() as logs, mock.patch.object(
            rg, "load", return_value=({}, gates)
        ), mock.patch.object(rg, "scope_of", return_value=scope), mock.patch.object(
            rg, "store", return_value=os.path.join(logs, "good.json")
        ), mock.patch.object(rg, "remember"), mock.patch.object(rg, "record"):
            for arguments, code, text in (
                (["--skip", "bad"], 3, "NOT A PASS, needed and left out: bad"),
                (["--only", "fmt"], 3, "NOT A PASS, needed and left out: lama bad"),
                ([], 1, "FAILED: bad"),
                (["--only", "bad"], 1, "FAILED: bad"),
            ):
                result, out = quietly(rg.main, [*arguments, "--logs", logs])
                self.assertEqual(result, code, out)
                self.assertIn(text, out)
            del gates["bad"]
            result, out = quietly(rg.main, ["--logs", logs])
            self.assertEqual(result, 0, out)
            self.assertIn("2 of 2 gates run now passed", out)
            self.assertNotIn("passed before", out)


class Slices(unittest.TestCase):
    """`scripts/run-test-slice.sh`, with a `cargo` that holds a number of tests."""

    def slice(self, tests, number, *, listing=0, run=0, lost=0, filter_="package(=a)"):
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "cargo")
            with open(path, "w", encoding="utf-8") as f:
                f.write(
                    "#!/bin/bash\n"
                    f'echo "$*" >> "{temp}/calls"\n'
                    f'if [ "$2" = run ]; then exit {run}; fi\n'
                    'part="${*: -1}"\n'
                    f'if [[ "$part" == slice:{lost}/* ]]; then exit 0; fi\n'
                    f"for n in $(seq {tests}); do\n"
                    '  if [[ "$part" != slice:* ]]; then echo "a t::$n"; continue; fi\n'
                    '  part="${part#slice:}"; i="${part%/*}"; of="${part#*/}"; part="slice:$part"\n'
                    '  if (( (n - 1) % of == i - 1 )); then echo "a t::$n"; fi\n'
                    f"done\nexit {listing}\n"
                )
            os.chmod(path, 0o755)
            environment = {
                **os.environ,
                "PATH": temp + os.pathsep + os.environ["PATH"],
                "TESTS": filter_,
            }
            done = subprocess.run(
                [os.path.join(HERE, "run-test-slice.sh"), str(number), "4"],
                env=environment,
                capture_output=True,
                text=True,
            )
            with open(os.path.join(temp, "calls"), encoding="utf-8") as f:
                calls = f.read().splitlines()
            ran = [call for call in calls if call.startswith("nextest run")]
            return done.returncode, done.stdout + done.stderr, ran

    def test_a_slice_with_tests_runs_them(self):
        code, out, ran = self.slice(9, 1)
        self.assertEqual((code, len(ran)), (0, 1), out)
        self.assertIn("slice 1/4 holds 3 of the 9 tests", out)
        self.assertIn("-E package(=a) --partition slice:1/4", ran[0])
        self.assertIn("--workspace --no-tests=fail", ran[0])
        self.assertEqual(self.slice(9, 1, run=100)[0], 100)
        ran = self.slice(9, 1, filter_="")[2]
        self.assertIn("-E not package(oxicrypt-maxwell) ", ran[0])

    def test_a_slice_left_with_no_test_passes_and_says_so(self):
        code, out, ran = self.slice(2, 3)
        self.assertEqual((code, ran), (0, []))
        self.assertIn("slice 3/4 holds 0 of the 2 tests", out)
        self.assertIn("nothing to run — skipping", out)
        self.assertEqual(len(self.slice(2, 2)[2]), 1)

    def test_an_empty_slice_fails_when_there_are_tests_enough_for_it(self):
        for tests, number in ((9, 1), (3, 3), (4, 4)):
            code, out, ran = self.slice(tests, number, lost=number)
            self.assertEqual((code, ran), (1, []), out)
            self.assertIn(f"slice {number}/4 holds no test, and there are enough for it", out)

    def test_a_filter_that_matches_nothing_fails_in_every_slice(self):
        for number in (1, 2, 3, 4):
            code, out, ran = self.slice(0, number)
            self.assertEqual((code, ran), (1, []))
            self.assertIn("the filter matches no test: package(=a)", out)

    def test_a_listing_that_fails_is_no_empty_slice(self):
        for tests in (0, 9):
            code, _, ran = self.slice(tests, 1, listing=94)
            self.assertEqual((code, ran), (1, []))

    def test_what_a_slice_that_ran_nothing_says_is_reported(self):
        skip = " — skipping (scripts/gate-scope.sh)\n"
        slice_ = "counted\nnothing — skipping (scripts/run-test-slice.sh)\n"
        for text, said in (
            ("a" + skip, "a" + skip.strip("\n")),
            ("a" + skip + "b" + skip, "a" + skip.strip("\n") + ", and 1 more"),
            (slice_, "nothing — skipping (scripts/run-test-slice.sh)"),
            ("ran\na" + skip, None),
            ("a" + skip + "ran\n", None),
            ("", None),
        ):
            with tempfile.NamedTemporaryFile("w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                self.assertEqual(rg.nothing_to_run(f.name), said, text)


class Fuzz(unittest.TestCase):
    """`scripts/run-fuzz.sh`, with a target whose script does what `$RUN` says."""

    RUNNER = """#!/usr/bin/env bash
set -eu
case "$1 $2" in
    "--build "*) mkdir "$2/keys"; echo secret > "$2/keys/integrity-signing.key" ;;
    "--built --coverage") echo "coverage of $(ls "$3/corpus")"; ${COVERAGE:-true} ;;
    "--built "*)
        dir="$2"
        shift 2
        [ ! -e "$dir/keys" ] || echo "the key is still there"
        echo "arguments $*"
        echo input > "$dir/corpus/input"
        eval "$RUN" ;;
esac
"""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = os.path.join(temporary.name, "tree")
        self.runs = os.path.join(temporary.name, "runs")
        os.mkdir(self.runs)
        with open(os.path.join(HERE, "run-fuzz.sh"), encoding="utf-8") as f:
            script = f.read()
        for name, text in (
            ("scripts/run-fuzz.sh", script),
            ("crates/oxicrypt-ffi/fuzz/run-aes-handles.sh", self.RUNNER),
            ("bin/cargo", '#!/bin/sh\n[ "$*" != "${STALE:-}" ] || exit 1\n[ "$2" != fuzz ] || eval "$BUILD"\n'),
            ("bin/rustc", "#!/bin/sh\necho host: here\n"),
            ("crates/oxicrypt-maxwell/fuzz/Cargo.toml", ""),
        ):
            path = os.path.join(self.root, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, 0o755)

    def fuzz(self, run, *options, target="aes_handles", **settings):
        """The exit code, the output, and the files that are left."""
        environment = {
            **os.environ,
            "PATH": os.path.join(self.root, "bin") + ":" + os.environ["PATH"],
            "TMPDIR": self.runs,
            "RUN": run,
            **settings,
        }
        done = subprocess.run(
            [os.path.join(self.root, "scripts/run-fuzz.sh"), *options, target],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        left = [os.path.join(at, name) for at, _, names in os.walk(self.runs) for name in names]
        return done.returncode, done.stdout, left

    # What libFuzzer prints once it has run the seeds, and at the end.
    BEGUN = 'echo "#4\tINITED cov: 9 ft: 9 corp: 3/9b"; '
    DONE = BEGUN + 'echo "Done 5 runs in 3601 second(s)"'

    def test_the_binary_of_an_earlier_build_is_not_run(self):
        """The build starts in another folder than the script, which a relative
        `$CARGO_TARGET_DIR` must not lead to two places."""
        binary = "fuzz-oxicrypt-maxwell/here/release/estimators"
        old = os.path.join(self.root, "out", binary)
        for write, code, line in (
            (f'mkdir -p "$(dirname "$6/{binary[22:]}")"; cp "$NEW" "$6/{binary[22:]}"', 0, "the new one"),
            ("true", 1, "No such file"),
        ):
            for path, text in ((old, "the old one"), (os.path.join(self.root, "new"), "the new one")):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f'#!/bin/bash\necho "{text}"\n{self.DONE}\n')
                os.chmod(path, 0o755)
            settings = {"CARGO_TARGET_DIR": "out", "NEW": os.path.join(self.root, "new"), "BUILD": write}
            done, out, left = self.fuzz("", target="estimators", **settings)
            self.assertEqual((done, left), (code, []), out)
            self.assertIn(line, out)
            self.assertNotIn("the old one", out)

    def test_nothing_is_written_into_the_tree(self):
        inside = os.path.join(self.root, "scripts")
        for target in ("aes_handles", "estimators"):
            code, out, _ = self.fuzz(self.DONE, target=target, TMPDIR=inside, BUILD="true")
            self.assertEqual((code, os.listdir(inside)), (1, ["run-fuzz.sh"]), out)
            self.assertIn("$TMPDIR lies inside the source tree", out)

    def test_a_whole_run_passes_and_leaves_nothing(self):
        code, out, left = self.fuzz(self.DONE)
        self.assertEqual((code, left, os.listdir(self.runs)), (0, [], []), out)
        self.assertIn("built: aes_handles\n", out)
        self.assertIn("arguments -max_total_time=3600 -rss_limit_mb=2048", out)
        self.assertIn("coverage of input", out)
        self.assertNotIn("the key is still there", out)

    def test_a_run_of_another_length_is_not_the_gate(self):
        run = self.BEGUN + 'echo "Done 5 runs in 61 second(s)"'
        code, out, _ = self.fuzz(run, "--seconds", "60")
        self.assertEqual(code, 3, out)
        self.assertIn("-max_total_time=60 ", out)
        self.assertIn("SHORT RUN, not the gate", out)

    def test_a_run_that_did_not_pass_fails(self):
        done = self.DONE
        for run, fault, settings in (
            (f"{done}; exit 77", "ended with 77", {}),
            ("kill -9 $$", "ended with 137", {}),
            ("true", "did not say how many inputs it ran", {}),
            (done.replace("5 runs", "4 runs"), "ran 4 inputs, none beyond its seeds", {}),
            (done.removeprefix(self.BEGUN), "ran 5 inputs, none beyond its seeds", {}),
            (done.replace("3601", "3599"), "ended after 3599 of 3600 seconds", {}),
            (done, "coverage of input", {"COVERAGE": "false"}),
        ):
            code, out, left = self.fuzz(run, **settings)
            self.assertEqual((code, left), (1, []), (run, out))
            self.assertIn(fault, out)
        stale = f"metadata --locked --format-version 1 --manifest-path {self.root}/crates/oxicrypt-ffi/fuzz/Cargo.toml"
        code, out, _ = self.fuzz(done, STALE=stale)
        self.assertEqual(code, 1, out)
        self.assertIn("Cargo.lock is out of date", out)

    def test_an_artifact_fails_the_run_and_is_all_that_stays(self):
        code, out, left = self.fuzz('echo x > "$dir/artifacts/crash-1"; ' + self.DONE)
        self.assertEqual((code, [os.path.basename(f) for f in left]), (1, ["crash-1"]), out)
        self.assertIn(os.path.dirname(left[0]), out)

    def test_a_signal_ends_the_target_and_leaves_nothing(self):
        started = os.path.join(self.root, "pid")
        environment = {**os.environ, "TMPDIR": self.runs, "RUN": f'echo $$ > "{started}"; exec sleep 60'}
        environment["PATH"] = os.path.join(self.root, "bin") + ":" + environment["PATH"]
        script = os.path.join(self.root, "scripts/run-fuzz.sh")
        with subprocess.Popen(
            [script, "aes_handles"], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ) as process:
            for _ in range(100):
                if os.path.exists(started) and os.path.getsize(started):
                    break
                time.sleep(0.1)
            process.terminate()
            self.assertEqual(process.wait(10), 143)
        with open(started, encoding="utf-8") as f, self.assertRaises(ProcessLookupError):
            os.kill(int(f.read()), 0)
        self.assertEqual(os.listdir(self.runs), [])


class Memory(unittest.TestCase):
    """A repository of its own, with a gate `g` that appends to a file outside."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = os.path.join(temporary.name, "tree")
        self.out = temporary.name
        os.mkdir(self.root)
        self.write("tracked", "one")
        self.write(".gitignore", "ignored\nCargo.lock\n")
        for command in (["init", "-b", "main"], ["add", "."]):
            self.git(*command)
        self.git("commit", "-m", "first")
        self.write("../policy.md", "policy")
        self.write("../data/set.bin", "data")
        self.count = os.path.join(self.out, "count")
        self.gates = {"g": self.job()}
        self.scope = dict(rg.scope_of(["prd/aes.md"]))
        self.tools = ["compiler 1"]
        environment = {
            "OXICRYPT_SECURITY_POLICY": os.path.join(self.out, "policy.md"),
            "OXICRYPT_EA_DATA": os.path.join(self.out, "data"),
        }
        measured = functools.lru_cache(maxsize=None)(lambda: list(self.tools))
        for patch in (
            mock.patch.object(rg, "ROOT", self.root),
            mock.patch.object(rg, "load", side_effect=lambda: ({"env": self.env}, self.gates)),
            mock.patch.object(rg, "scope_of", side_effect=self.scope_of),
            mock.patch.object(rg, "toolchain", measured),
            mock.patch.dict(os.environ, environment),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.env = {}
        self.asked = []

    def scope_of(self, paths, base):
        """The scope the test set, or one that every file of `src/` reaches, as a
        package of its name."""
        self.asked.append((paths, base))
        if self.scope:
            return self.scope
        names = [p.removeprefix("src/") for p in paths or [] if p.startswith("src/")]
        jobs = ",g," if names or paths is None else ","
        packages = "all" if paths is None else " ".join(names) or "none"
        return {**rg.WHOLE, "jobs": jobs, "packages": packages, "tests": packages}

    def scoped(self):
        """A gate `g` that runs when a file of `src/` changed, and writes the
        packages it runs for to the file it returns the reader of. It fails while
        there is a file `broken`."""
        self.scope = None
        seen = os.path.join(self.out, "seen")
        outputs = "needs.scope.outputs"
        run = f'echo "${{{{ {outputs}.packages }}}}" > "{seen}"\n[ ! -e broken ]'
        condition = f"!cancelled() && ({outputs}.jobs == '' || contains({outputs}.jobs, ',g,'))"
        keys = {"needs": "scope", "if": f"${{{{ {condition} }}}}"}
        self.gates["g"] = self.job(run, **keys)
        self.main_is_here()

        def packages():
            with open(seen, encoding="utf-8") as f:
                return f.read().strip()

        return packages

    def main_is_here(self):
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")

    def commit(self, message, *options):
        self.git("add", ".")
        self.git("commit", "-m", message, *options)

    def job(self, more="", **keys):
        return ({"steps": [{"run": f'echo ran >> "{self.count}"\n{more}'}], **keys}, {})

    def write(self, name, text):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def git(self, *args):
        git_in(self.root, *args)

    def run_main(self, *arguments):
        """The exit code, the output and whether the gate ran."""
        before = self.runs()
        rg.toolchain.cache_clear()
        code, out = quietly(rg.main, [*arguments, "--logs", os.path.join(self.out, "logs")])
        return code, out, self.runs() > before

    def runs(self):
        try:
            with open(self.count, encoding="utf-8") as f:
                return len(f.readlines())
        except FileNotFoundError:
            return 0

    def test_a_pass_on_the_same_inputs_is_not_run_again(self):
        code, out, ran = self.run_main()
        self.assertEqual((code, ran), (0, True), out)
        self.assertIn("1 of 1 gates run now passed", out)
        self.assertNotIn("passed before", out)
        code, out, ran = self.run_main()
        self.assertEqual((code, ran), (0, False), out)
        when = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [-+]\d{4}"
        self.assertRegex(out, f"not needed, it passed on {when}, and nothing since reaches it: g\n")
        self.assertIn("0 of 0 gates run now passed", out)
        self.assertIn("1 passed before, and nothing since reaches them: g\n", out)
        self.assertTrue(os.path.isfile(os.path.join(self.root, ".git/run-gates-good.json")))
        code, out, ran = self.run_main("--rerun")
        self.assertEqual((code, ran), (0, True), out)

    def test_a_gate_needs_only_what_changed_since_it_passed(self):
        packages = self.scoped()
        self.write("src/a", "one")
        self.commit("a")
        self.assertEqual(self.run_main()[::2], (0, True))
        self.assertEqual(packages(), "a")
        # A document, then a source, committed or not; then the source as it was.
        self.write("doc", "one")
        self.assertEqual(self.run_main()[::2], (0, False))
        self.write("src/b", "one")
        passed = rg.recall(rg.store())["g"]["tree"]
        code, out, ran = self.run_main()
        self.assertEqual((code, ran, packages()), (0, True, "b"), out)
        self.assertRegex(out, r"to run, since it passed on [^:]*:.*: g\n")
        self.assertEqual(self.asked[-1], (["doc", "src/b"], passed))
        self.commit("b")
        self.assertEqual(self.run_main()[::2], (0, False))
        code, out, ran = self.run_main("--rerun")
        self.assertEqual((code, ran, packages()), (0, True, "a b"), out)

    def test_an_amended_and_a_rebased_commit_need_what_differs(self):
        packages = self.scoped()
        self.git("checkout", "-b", "work")
        self.write("src/a", "one")
        self.commit("a")
        self.run_main()
        self.commit("reworded", "--amend")
        self.assertFalse(self.run_main()[2])
        self.write("src/c", "one")
        self.commit("a", "--amend")
        self.assertEqual((self.run_main()[2], packages()), (True, "c"))
        self.git("checkout", "main")
        self.write("src/b", "one")
        self.commit("b")
        self.main_is_here()
        self.git("checkout", "work")
        self.git("rebase", "main")
        self.assertEqual((self.run_main()[2], packages()), (True, "b"))
        # What only main holds has passed there.
        self.git("checkout", "main")
        self.write("src/d", "one")
        self.commit("d")
        self.main_is_here()
        code, out, ran = self.run_main()
        self.assertEqual((code, ran), (0, False), out)
        self.assertIn("nothing since the merge base reaches it: g\n", out)

    def test_a_pass_under_other_conditions_leaves_the_merge_base(self):
        packages = self.scoped()
        self.write("scripts/step.sh", "true")
        self.write("scripts/comments-only.py", "one")
        self.write("scripts/gate-scope.sh", "one")
        self.write("scripts/run-gates.py", "one")
        self.write("scripts/other.sh", "one")
        self.commit("scripts")
        self.main_is_here()
        self.write("src/a", "one")
        (step,) = self.gates["g"][0]["steps"]
        step["run"] = "# scripts/step.sh, scripts/none.sh and scripts\n" + step["run"]
        self.run_main()
        self.write("scripts/other.sh", "two")
        self.assertFalse(self.run_main()[2], "a script the gate does not name")

        def tool():
            self.tools[0] = "compiler 2"

        def nothing_kept():
            state = rg.recall(rg.store())["g"]
            rg.remember(rg.store(), "g", {**state, "tree": "1" * 40})

        for name, change in {
            "a script it names": lambda: self.write("scripts/step.sh", "false"),
            "the script that chooses": lambda: self.write("scripts/gate-scope.sh", "two"),
            "the script that one calls": lambda: self.write("scripts/comments-only.py", "two"),
            "this script": lambda: self.write("scripts/run-gates.py", "two"),
            "its job": lambda: self.gates["g"][0].update(env={"A": "b"}),
            "the toolchain": tool,
            "the environment": lambda: os.environ.update(CARGO_PROFILE_DEV_OPT_LEVEL="1"),
            "an ignored file": lambda: self.write("notes/ignored", "one"),
            "a tree that git dropped": nothing_kept,
        }.items():
            self.assertFalse(self.run_main()[2], f"the control before {name}")
            change()
            code, out, ran = self.run_main()
            self.assertEqual((code, ran, packages()), (0, True, "a"), f"{name}: {out}")
            self.assertIn("to run, since the merge base: g\n", out)

    def test_the_merge_base_is_the_base_of_the_first_choice(self):
        self.scoped()
        self.write("src/a", "one")
        self.run_main("--list")
        self.assertEqual(self.asked, [(["src/a"], rg.merge_base_of("origin/main"))])

    def test_a_pass_counts_only_for_a_base_that_holds_its_own(self):
        packages = self.scoped()
        self.write("src/a", "one")
        self.commit("a")
        self.write("src/b", "one")
        self.assertEqual((self.run_main("--base", "HEAD")[2], packages()), (True, "b"))
        self.assertFalse(self.run_main("--base", "HEAD")[2])
        self.assertEqual((self.run_main()[2], packages()), (True, "a b"))
        self.assertFalse(self.run_main("--base", "HEAD")[2], "from an earlier base")
        # The base moves back below the one of a pass, by the same name.
        self.commit("b")
        self.main_is_here()
        self.write("src/c", "one")
        self.assertEqual((self.run_main("--rerun")[2], packages()), (True, "c"))
        self.git("update-ref", "refs/remotes/origin/main", "HEAD~2")
        self.assertEqual((self.run_main()[2], packages()), (True, "a b c"))

    def test_a_pass_of_everything_counts_for_any_base(self):
        packages = self.scoped()
        self.write("src/a", "one")
        self.commit("a")
        self.assertEqual((self.run_main("--all", "--base", "HEAD")[2], packages()), (True, "all"))
        self.assertFalse(self.run_main()[2])

    def test_an_edit_while_the_choice_is_made_is_not_taken_for_tested(self):
        """The choice is for the files that the run begins with, so a file that
        changes after that is seen as a change."""
        packages = self.scoped()
        self.write("src/a", "one")
        told = rg.inputs

        def then_edited():
            now = told()
            self.write("src/b", "one")
            return now

        with mock.patch.object(rg, "inputs", side_effect=then_edited):
            code, out, _ = self.run_main()
        self.assertEqual((code, packages()), (1, "a"), out)
        self.assertIn("NOT A PASS: the files changed during the run", out)
        code, out, ran = self.run_main()
        self.assertEqual((code, ran, packages()), (0, True, "a b"), out)

    def test_an_edit_while_the_inputs_are_read_is_not_taken_for_tested(self):
        """The paths come from the same reading as the state that is kept."""
        packages = self.scoped()
        self.write("src/a", "one")
        told = rg.inputs

        def edited():
            if inputs.call_count == 1:
                self.write("src/b", "one")
            return told()

        with mock.patch.object(rg, "inputs", side_effect=edited) as inputs:
            code, out, _ = self.run_main()
        self.assertEqual((code, packages()), (0, "a b"), out)

    def test_a_failure_leaves_what_changed_since_the_pass_owed(self):
        packages = self.scoped()
        self.write("src/a", "one")
        self.run_main()
        self.write("src/b", "one")
        self.write("broken", "")
        for _ in range(2):
            self.assertEqual(self.run_main()[::2], (1, True))
            self.assertEqual(packages(), "b")
        os.remove(os.path.join(self.root, "broken"))
        self.write("src/c", "one")
        self.assertEqual((self.run_main()[::2], packages()), ((0, True), "b c"))
        # A failure on the files of the pass itself refutes it.
        self.write("ignored", "")
        self.run_main()
        self.gates["g"][0]["steps"][0]["run"] += f' && [ ! -e "{self.out}/flag" ]'
        self.run_main()
        open(os.path.join(self.out, "flag"), "w", encoding="utf-8").close()
        self.assertEqual(self.run_main()[::2], (0, False))
        self.assertEqual(self.run_main("--rerun")[::2], (1, True))
        self.assertEqual((self.run_main()[::2], packages()), ((1, True), "a b c"))

    def test_a_gate_that_failed_unneeded_is_owed_whole(self):
        packages = self.scoped()
        self.write("broken", "")
        self.assertEqual(self.run_main("--only", "g")[::2], (1, True))
        code, out, ran = self.run_main()
        self.assertEqual((code, ran, packages()), (1, True, "all"))
        self.assertRegex(out, "to run, it failed on .* and has not passed since: g\n")
        self.assertEqual(self.run_main("--skip", "g")[0], 3)
        self.assertEqual(self.run_main("--rerun")[::2], (1, True))
        os.remove(os.path.join(self.root, "broken"))
        self.assertEqual((self.run_main()[::2], packages()), ((0, True), "all"))
        self.assertEqual(self.run_main()[::2], (0, False))
        # With `--all` too, when only a part of it was needed.
        self.write("src/a", "one")
        self.run_main()
        self.write("src/b", "one")
        self.write("broken", "")
        self.assertEqual(self.run_main("--all")[::2], (1, True))
        self.assertEqual((self.run_main()[0], packages()), (1, "all"))

    def test_the_final_gates_stay_owed_until_the_final_run(self):
        packages = self.scoped()
        self.gates["build"] = self.gates.pop("g")
        self.gates["fmt"] = ({"steps": [{"run": "[ ! -e broken ]"}]}, {})
        for name in ("a", "b"):
            self.write(f"src/{name}", "one")
            self.commit(name)
            code, out, ran = self.run_main("--commit")
            self.assertEqual((code, ran), (0, False), out)
            self.assertIn("LEFT FOR THE FINAL RUN: build\n", out)
            self.assertIn("1 of 1 gates run now passed\n", out)
            self.assertTrue(
                out.endswith("NOT A FULL PASS, left for the final run, without --commit: build\n")
            )
        code, out, ran = self.run_main()
        self.assertEqual((code, ran, packages()), (0, True, "a b"), out)
        self.assertNotIn("== fmt", out)
        self.assertNotIn("NOT A", out)
        self.assertEqual(self.run_main()[::2], (0, False))
        code, out, _ = self.run_main("--commit")
        self.assertNotIn("NOT A", out)
        self.write("src/c", "one")
        self.write("broken", "")
        self.assertEqual(self.run_main("--commit")[0], 1)
        self.assertEqual(self.run_main("--commit", "--skip", "fmt")[0], 3)

    def test_the_index_of_the_user_is_left_as_it_is(self):
        index = os.path.join(self.root, ".git/index")

        def state():
            with open(index, "rb") as f:
                return f.read(), git_in(self.root, "status", "--porcelain")

        self.write("tracked", "staged")
        self.git("add", "tracked")
        self.write("tracked", "later")
        self.write("new", "one")
        before = state()
        self.assertTrue(self.run_main()[2])
        self.assertEqual(state(), before)
        tree = rg.recall(rg.store())["g"]["tree"]
        self.assertEqual(git_in(self.root, "show", f"{tree}:tracked"), "later")
        self.assertEqual(git_in(self.root, "show", f"{tree}:new"), "one")
        self.assertEqual(
            sorted(name for name in os.listdir(os.path.join(self.root, ".git")) if "gates-" in name),
            ["run-gates-good.json", "run-gates-good.json.lock", "run-gates-times.jsonl"],
        )

    def test_a_file_that_git_is_told_not_to_look_at_leaves_nothing_remembered(self):
        for flag in ("assume-unchanged", "skip-worktree"):
            self.git("update-index", f"--{flag}", "tracked")
            self.assert_not_remembered()
            self.git("update-index", f"--no-{flag}", "tracked")

    def test_a_pass_after_the_toolchain_changed_does_not_count(self):
        """The choice was made for the toolchain at the start of the run."""
        self.gates = {"g": self.job(), "h": self.job()}

        def install(name, *_):
            if name == "g":
                self.tools[0] += "."
            return True

        with mock.patch.object(rg, "run_gate", side_effect=install):
            code, out, _ = self.run_main()
        self.assertEqual(code, 0, out)
        self.assertIn("not remembered: something changed since the choice was made", out)
        self.assertEqual(rg.recall(rg.store()), {})

    def test_every_input_counts(self):
        def policy(text):
            return lambda: self.write("../policy.md", text)

        def tool():
            self.tools[0] = "compiler 2"

        def variable(name):
            return lambda: os.environ.update({name: "changed"})

        changes = {
            "a tracked file": lambda: self.write("tracked", "two"),
            "an untracked file": lambda: self.write("new", ""),
            "its content": lambda: self.write("new", "more"),
            "its being tracked": lambda: self.git("add", "new"),
            "its mode": lambda: os.chmod(os.path.join(self.root, "new"), 0o755),
            "a deletion": lambda: os.remove(os.path.join(self.root, "new")),
            "a link": lambda: os.symlink("../linked", os.path.join(self.root, "link")),
            "the file it leads to": lambda: self.write("../linked", "one"),
            "that file's content": lambda: self.write("../linked", "two"),
            "an ignored file": lambda: self.write("notes/ignored", "one"),
            "an ignored file's content": lambda: self.write("notes/ignored", "two"),
            "an ignored file in a folder named as the examples' output": lambda: self.write(
                "notes/build/ignored", ""
            ),
            "an untracked file in a folder of that name": lambda: self.write("target/new", ""),
            "the commands": lambda: self.gates.update(g=self.job("true")),
            "the settings of the job": lambda: self.gates.update(g=self.job("true", env={"A": "b"})),
            "the settings of the workflow": lambda: self.env.update(C="d"),
            "the toolchain": tool,
            "the environment": variable("CARGO_PROFILE_DEV_OPT_LEVEL"),
            "the policy": policy("another"),
            "the data": lambda: self.write("../data/set.bin", "others"),
            "a new data file": lambda: self.write("../data/more.bin", ""),
            "a tag": lambda: self.git("tag", "v1"),
            "the merge base": self.main_is_here,
        }
        self.assertTrue(self.run_main()[2])
        for name, change in changes.items():
            self.assertFalse(self.run_main()[2], f"the control before {name}")
            change()
            code, out, ran = self.run_main()
            self.assertEqual((code, ran), (0, True), f"{name}: {out}")

    def test_what_no_gate_reads_does_not_count(self):
        self.write("tracked", "two")
        self.run_main()
        for folder in ("target/debug", "a/target", ".worktrees/b", "a/__pycache__"):
            self.write(f"{folder}/ignored", "")
        for folder in ("a/node_modules/b", "a/obj", "a/bin", "a/build"):
            self.write(f"examples/{folder}/ignored", "")
        self.write("examples/a/Cargo.lock", "")
        os.environ["SHLVL"] = "99"
        self.git("add", "tracked")
        self.assertFalse(self.run_main()[2])
        self.git("commit", "-m", "second")
        self.assertFalse(self.run_main()[2])

    def test_a_setting_that_a_gate_never_sees_does_not_count(self):
        login = {"TERM", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"}
        others = {"NEXTEST_PROFILE", "OXICRYPT_OTHER", "SOME_SESSION_ID", "GOOD", "XDG_SESSION_ID"}
        self.run_main()
        for name in (*login, *others):
            os.environ[name] = "changed"
            self.assertFalse(self.run_main()[2], name)
        self.assertEqual((login | others) & rg.callers_environment().keys(), login)
        for name in ("PATH", "LC_ALL", "RUSTFLAGS", "CC", "https_proxy", "GIT_DIR", "GOPATH"):
            with mock.patch.dict(os.environ, {name: "changed"}):
                self.assertIn(name, rg.callers_environment(rg.SETTINGS))

    def test_only_a_pass_is_remembered(self):
        self.gates["g"] = self.job("false")
        for _ in range(2):
            code, out, ran = self.run_main()
            self.assertEqual((code, ran), (1, True), out)
            self.assertIn("FAILED: g", out)
        self.gates["g"] = ({"steps": [{"run": "sudo true"}]}, {})
        for _ in range(2):
            code, out, _ = self.run_main()
            self.assertEqual(code, 1, out)
            self.assertIn("no step ran", out)

    def test_a_failure_withdraws_the_pass_on_the_same_inputs(self):
        flag = os.path.join(self.out, "flag")
        self.gates["g"] = self.job(f'[ ! -e "{flag}" ]')
        self.assertEqual(self.run_main()[0], 0)
        open(flag, "w", encoding="utf-8").close()
        self.assertEqual(self.run_main()[::2], (0, False))
        self.assertEqual(self.run_main("--rerun")[::2], (1, True))
        self.assertEqual(self.run_main()[::2], (1, True))

    def test_a_second_run_in_the_worktree_stops(self):
        self.run_main("--only", "g")
        ran = self.runs()
        with rg.only_run(rg.store()):
            for arguments in ([], ["--commit"], ["--only", "g"]):
                with self.assertRaisesRegex(rg.Unreadable, "another run is under way"):
                    self.run_main(*arguments)
            for arguments in (["--list"], ["--times"]):
                self.assertEqual(self.run_main(*arguments)[0], 0)
            self.assertEqual(self.runs(), ran)
        # Also while a gate of the first runs, and no longer once that has ended.
        second = []

        def meanwhile(*_):
            try:
                rg.only_run(rg.store()).close()
            except rg.Unreadable as fault:
                second.append(str(fault))
            return True

        with mock.patch.object(rg, "run_gate", side_effect=meanwhile):
            self.run_main("--rerun")
        self.assertEqual(second, ["another run is under way in this worktree"])
        rg.only_run(rg.store()).close()

    def test_the_machine_and_its_programs_are_measured(self):
        def answer(command, **_):
            if command[0] == "dotnet":
                raise FileNotFoundError
            return subprocess.CompletedProcess(command, 0, "answer to " + " ".join(command))

        processor = "processor: 0\nmodel name: b\nflags: aes sha_ni\ncpu MHz: 1\n"
        rg_toolchain.cache_clear()
        self.addCleanup(rg_toolchain.cache_clear)
        with mock.patch.object(rg.subprocess, "run", side_effect=answer), mock.patch(
            "builtins.open", mock.mock_open(read_data=processor)
        ), mock.patch.object(rg.shutil, "which", side_effect=lambda name: sys.executable):
            measured = rg_toolchain()
        self.assertIn(["flags: aes sha_ni\n", "model name: b\n"], measured)
        for command in (
            ("rustc", "-vV"),
            ("rustc", "+nightly", "-vV"),
            ("cargo", "nextest", "--version"),
            ("cargo", "+nightly", "miri", "--version"),
        ):
            self.assertIn([command, 0, "answer to " + " ".join(command)], measured)
        self.assertIn([("dotnet", "--list-sdks"), "missing"], measured)
        programs = {entry[0] for entry in measured if len(entry) == 4}
        self.assertLessEqual({"cargo", "dotnet", "node", "npm", "python3"}, programs)

    def test_a_machine_without_the_entropy_data_remembers_a_pass(self):
        missing = {"OXICRYPT_EA_DATA": os.path.join(self.out, "none")}
        with mock.patch.dict(os.environ, missing):
            self.assertTrue(self.run_main()[2])
            self.assertFalse(self.run_main()[2])
            self.write("../none/set.bin", "data")
            self.assertTrue(self.run_main()[2])

    def test_a_bare_machine_tells_its_inputs(self):
        """One with no Security Policy, entropy data, settings or `origin/main`."""
        os.remove(os.path.join(self.out, "policy.md"))
        bare = {"PATH": os.environ["PATH"], "HOME": os.path.join(self.out, "home")}
        with mock.patch.dict(os.environ, bare, clear=True):
            code, out, ran = self.run_main()
            self.assertEqual((code, ran), (0, True), out)
            self.assertNotIn("cannot be told", out)
            self.assertFalse(self.run_main()[2])

    def test_a_signal_ends_the_script_unless_the_caller_ignores_it(self):
        """`nohup` ignores the signal of a terminal that closes."""
        path = os.path.join(HERE, "run-gates.py")
        program = (
            "import importlib.util, os, signal, sys\n"
            f"spec = importlib.util.spec_from_file_location('rg', {path!r})\n"
            "rg = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(rg)\n"
            "number = signal.Signals(int(sys.argv[1]))\n"
            "signal.signal(number, getattr(signal, sys.argv[2]))\n"
            "rg.end_on_signals()\n"
            "os.kill(os.getpid(), number)\n"
        )
        for number in (signal.SIGTERM, signal.SIGHUP):
            for before, code in (("SIG_DFL", 128 + number), ("SIG_IGN", 0)):
                command = [sys.executable, "-c", program, str(int(number)), before]
                done = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual(done.returncode, code, (number, before, done.stderr))

    def test_the_settings_of_cargo_and_nextest_are_read(self):
        home = os.path.join(self.out, "cargo-home")
        with mock.patch.dict(os.environ, {"CARGO_HOME": home}):
            found = rg.outside_files()
        for folder in (home, *(os.path.join(f, ".cargo") for f in (self.root, self.out, "/"))):
            for name in ("config", "config.toml"):
                self.assertIn(os.path.join(folder, name), found)
        self.assertIn(os.path.expanduser("~/.config/nextest/config.toml"), found)
        self.assertIn(os.path.join(self.out, "policy.md"), found)
        self.run_main()
        self.write("../.cargo/config.toml", "[build]")
        self.assertTrue(self.run_main()[2])
        self.assertFalse(self.run_main()[2])

    def test_a_gate_named_and_not_needed_runs_whole(self):
        seen = os.path.join(self.out, "seen")
        outputs = "needs.scope.outputs"
        run = f'echo "${{{{ {outputs}.packages }}}}, ${{{{ {outputs}.tests }}}}" > "{seen}"'
        self.gates["g"] = self.job(run, **{"if": f"${{{{ contains({outputs}.jobs, ',g,') }}}}"})
        whole = f"{rg.WHOLE['packages']}, {rg.WHOLE['tests']}\n"
        narrow = {"packages": "oxicrypt-aes", "tests": "package(=oxicrypt-aes)"}
        for jobs, arguments, expected in (
            (",", ["--only", "g"], whole),
            (",g,", ["--only", "g"], "oxicrypt-aes, package(=oxicrypt-aes)\n"),
            (",g,", ["--all"], whole),
        ):
            self.scope.update(narrow, jobs=jobs)
            result, out, ran = self.run_main("--rerun", *arguments)
            self.assertEqual((result, ran), (0, True), out)
            with open(seen, encoding="utf-8") as f:
                self.assertEqual(f.read(), expected, (jobs, arguments))

    def fuzz(self, name, build="", run=""):
        """A gate for the fuzz target `name`, which waits in its timed run until
        the file `go` is there and tells what it does in the file `events`."""
        say = f'>> "{self.out}/events"'
        lines = f'echo {name} builds {say}\n{build}\nsleep 0.3\necho {name} built {say}\necho "built: {name}"\n'
        wait = f'for i in $(seq 100); do [ -e "{self.out}/go" ] && break; sleep 0.1; done\n'
        step = {"run": f'{lines}{wait}{run}\necho {name} ends {say}'}
        self.gates[f"fuzz:{name}"] = ({"steps": [step]}, {})
        self.scope["fuzz"] = " ".join(parts(self.gates, "fuzz"))

    def events(self):
        with open(os.path.join(self.out, "events"), encoding="utf-8") as f:
            return f.read().splitlines()

    def test_fuzz_targets_run_beside_the_other_gates_and_are_built_in_turn(self):
        self.fuzz("a")
        self.fuzz("b")
        self.gates["g"] = self.job(f'echo g >> "{self.out}/events"; touch "{self.out}/go"')
        code, out, _ = self.run_main()
        self.assertEqual(code, 0, out)
        events = self.events()
        self.assertEqual(events[:5], ["a builds", "a built", "b builds", "b built", "g"])
        self.assertEqual(sorted(events[5:]), ["a ends", "b ends"])
        self.assertIn("3 of 3 gates run now passed", out)
        times = re.findall(r"(?m)^ +(\d+) s  (.+)$", out)
        self.assertEqual([name for _, name in times][:-1], ["g", "fuzz:a", "fuzz:b"])
        self.assertTrue(times[-1][1].startswith("in all"), times)
        # Each pass is remembered as that of any other gate.
        self.run_main()
        self.assertEqual(self.events(), events)

    def test_the_time_of_each_gate_is_kept_and_added_up(self):
        self.write("../go", "")
        self.fuzz("a")
        self.run_main()
        self.gates["g"] = self.job("sleep 1; false")
        self.run_main("--commit")
        self.run_main("--only", "g")
        with open(os.path.join(self.root, ".git", "run-gates-times.jsonl"), encoding="utf-8") as f:
            lines = [json.loads(line) for line in f]
        head = {"branch": "main", "commit": rg.git("rev-parse", "--short", "HEAD").strip()}
        for line in lines:
            self.assertRegex(line.pop("start"), r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ")
            self.assertGreaterEqual(line.pop("seconds"), 0)
            self.assertEqual({key: line.pop(key) for key in head}, head)
        whole = {"narrowed": False}
        narrow = {"narrowed": True}
        self.assertEqual(
            lines,
            [
                {"mode": "final", "gate": "g", "result": "passed", **narrow},
                {"mode": "final", "gate": "fuzz:a", "result": "passed", **whole},
                {"mode": "final", "ran": 2, "failed": 0, "owed": 0, "still_good": 0},
                {"mode": "commit", "gate": "g", "result": "failed", **narrow},
                {"mode": "commit", "ran": 1, "failed": 1, "owed": 0, "still_good": 1},
                {"mode": "only", "gate": "g", "result": "failed", **whole},
                {"mode": "only", "ran": 1, "failed": 1, "owed": 0, "still_good": 1},
            ],
        )
        self.git("checkout", "-b", "other")
        self.assertRegex(quietly(rg.main, ["--times"])[1], r"(?m)^ +0 +0 +sum$")
        for arguments in (["--times", "all"], ["--times"]):
            code, out = quietly(rg.main, arguments)
            self.assertEqual(code, 0)
            rows = [line.split() for line in out.splitlines()[1:-1]]
            self.assertEqual([(r[0], r[-1]) for r in rows], [("3", "g"), ("1", "fuzz:a"), ("4", "sum")])
            self.assertEqual([int(rows[0][1]) >= 2, int(rows[0][2])], [True, 1])
            self.assertIn("3 runs of this script took", out)
            self.git("checkout", "main")

    def test_a_time_that_cannot_be_kept_fails_no_gate(self):
        os.mkdir(os.path.join(self.root, ".git", "run-gates-times.jsonl"))
        code, out, _ = self.run_main()
        self.assertEqual(code, 0, out)
        self.assertIn("the time is not recorded: ", out)
        with self.assertRaises(rg.Unreadable):
            rg.main(["--times"])

    def test_a_fuzz_target_that_fails_or_changes_an_input_did_not_pass(self):
        self.write("../go", "")
        for build, run, line in (
            ("false", "", "FAILED: fuzz:a"),
            ("", "false", "FAILED: fuzz:a"),
            ("echo x >> tracked", "", "NOT A PASS: its inputs changed while it ran"),
        ):
            self.fuzz("a", build, run)
            code, out, _ = self.run_main()
            self.assertEqual(code, 1, out)
            self.assertIn(line, out)
            _, out, _ = self.run_main("--list")
            self.assertRegex(out, r"(?m)^to run, .*fuzz:a")

    def test_an_edit_while_only_a_fuzz_target_still_runs_is_no_pass(self):
        """The last look at the files comes after the last gate has ended."""
        self.fuzz("a", run="echo x >> tracked")
        told = rg.inputs

        def then_edited():
            now = told()
            # For the choice, before the build, after it, and after the gate `g`.
            if inputs.call_count == 4:
                self.write("../go", "")
            return now

        with mock.patch.object(rg, "inputs", side_effect=then_edited) as inputs:
            code, out, _ = self.run_main()
        self.assertEqual(inputs.call_count, 5)
        self.assertEqual(code, 1, out)
        self.assertIn("NOT A PASS: its inputs changed while it ran", out)
        self.assertIn("NOT A PASS: the files changed during the run", out)
        self.assertNotIn("fuzz:a", rg.recall(rg.store()))

    def test_what_no_gate_of_its_kind_reads_does_no_harm_while_it_runs(self):
        """A tag and `git add`, for a gate that `gate-scope.sh` chooses."""
        self.scoped()
        self.write("src/a", "one")
        (step,) = self.gates["g"][0]["steps"]
        step["run"] += "\ngit add src/a\nof=refs/tags; git update-ref $of/here HEAD"
        code, out, _ = self.run_main()
        self.assertEqual(code, 0, out)
        self.assertNotIn("not remembered", out)
        self.assertFalse(self.run_main()[2])

    def test_a_tag_that_a_gate_names_counts_for_it(self):
        self.scoped()
        self.git("tag", "v1.0")
        self.write("src/a", "one")
        self.commit("a")
        (step,) = self.gates["g"][0]["steps"]
        step["run"] += "\n: git fetch origin +refs/tags/v1.0:refs/tags/v1.0"
        self.assertTrue(self.run_main()[2])
        for options, ran in (
            (["v1.0.1"], False),
            (["-d", "v1.0.1"], False),
            (["-f", "v1.0"], True),
            (["-d", "v1.0"], True),
        ):
            self.git("tag", *options)
            self.assertEqual(self.run_main()[2], ran, options)
            self.assertFalse(self.run_main()[2], "the control")

    def test_the_tag_that_the_c_tests_read_is_one_their_job_names(self):
        makefile = "../crates/oxicrypt-ffi/tests/c-integration/Makefile"
        with open(os.path.join(HERE, makefile), encoding="utf-8") as f:
            (tag,) = re.findall(r"(?m)^PREVIOUS_RELEASE := (\S+)$", f.read())
        job = GATES["c-integration"][0]
        told = rg.Inputs("", [], [], [None, "", f"1 tag\trefs/tags/{tag}\n2 tag\trefs/tags/v0"], [])
        self.assertEqual(rg.seen_by("c-integration", job, told).history, [f"1 tag\trefs/tags/{tag}"])

    def test_no_commit_runs_a_fuzz_target_and_it_stays_owed(self):
        self.write("../go", "")
        self.fuzz("a")
        with mock.patch.dict(rg.COMMIT, {"g": 1}):
            code, out, ran = self.run_main("--commit")
            self.assertEqual((code, ran), (0, True), out)
            self.assertFalse(os.path.exists(os.path.join(self.out, "events")))
            self.assertIn("fuzz:a", out.splitlines()[-1])
        self.run_main()
        self.assertEqual(self.events(), ["a builds", "a built", "a ends"])

    def test_what_a_gate_started_ends_with_the_script(self):
        started = os.path.join(self.out, "pid")
        job, matrix = self.job(f'sleep 60 & echo $! > "{started}"; echo "built: a"; wait')
        os.makedirs(os.path.join(self.out, "logs"), exist_ok=True)
        begun = rg.Beside("fuzz:a", {}, job, matrix, os.path.join(self.out, "logs"))
        self.assertTrue(begun.is_alive())
        with open(started, encoding="utf-8") as f:
            child = int(f.read())
        os.kill(child, 0)
        rg.stop_all()
        begun.join(10)
        self.assertEqual((begun.is_alive(), begun.passed), (False, False))
        # The signal takes a moment, and the process may stay as a zombie until
        # its new parent has asked for it.
        state = ""
        with contextlib.suppress(FileNotFoundError, ProcessLookupError):
            for _ in range(100):
                with open(f"/proc/{child}/stat", encoding="utf-8") as f:
                    state = f.read().rpartition(") ")[2][0]
                if state == "Z":
                    break
                time.sleep(0.1)
            self.assertEqual(state, "Z")

    def test_a_gate_whose_inputs_change_while_it_runs_did_not_pass(self):
        for change in (
            'echo x >> tracked',
            'mkdir -p a; echo x >> a/ignored',
            "cp tracked saved; echo x > tracked; cat saved > tracked; rm saved",
            f'echo x >> "{self.out}/policy.md"',
        ):
            self.gates["g"] = self.job(change)
            for _ in range(2):
                code, out, ran = self.run_main()
                self.assertEqual((code, ran), (1, True), out)
                self.assertIn("0 of 1 gates run now passed", out)
                self.assertIn("NOT A PASS, inputs changed while it ran: g\n", out)
                self.assertNotIn("FAILED", out)
        # What can no longer be read has changed too.
        self.gates["g"] = self.job("ln -s . folder")
        self.assertEqual(self.run_main()[::2], (1, True))

    def test_a_gate_that_changes_the_toolchain_passes_and_is_not_remembered(self):
        def install(*_):
            self.tools[0] += "."
            return True

        with mock.patch.object(rg, "run_gate", side_effect=install) as run:
            for count in (1, 2):
                code, out, _ = self.run_main()
                self.assertEqual((code, run.call_count), (0, count), out)
                self.assertIn("not remembered: it changed the toolchain", out)
        self.assertEqual(rg.recall(rg.store()), {})

    def test_gates_that_saw_different_files_are_no_pass(self):
        self.gates = {"g": self.job(), "h": self.job()}
        told = rg.inputs

        def edited():
            # The choice takes the first call, and the first gate the next.
            if inputs.call_count == 2:
                self.write("tracked", "edited")
            return told()

        with mock.patch.object(rg, "inputs", side_effect=edited) as inputs:
            code, out, _ = self.run_main()
        self.assertEqual(code, 1, out)
        self.assertIn("2 of 2 gates run now passed", out)
        self.assertIn("NOT A PASS: the files changed during the run", out)
        code, out, _ = self.run_main("--rerun")
        self.assertEqual(code, 0, out)

    def assert_not_remembered(self):
        for _ in range(2):
            code, out, ran = self.run_main()
            self.assertEqual((code, ran), (3, True), out)
            self.assertIn("not remembered: its inputs cannot be told", out)
            self.assertIn("NOT A PASS: the inputs cannot be told, so an edit", out)

    def test_a_tree_whose_content_cannot_be_told_is_not_remembered(self):
        self.write("inner/file", "")
        subprocess.run(["git", "init", os.path.join(self.root, "inner")], capture_output=True)
        self.assert_not_remembered()

    def test_a_file_that_cannot_be_read_leaves_nothing_remembered(self):
        policy = os.path.join(self.out, "policy.md")
        os.remove(policy)
        for name in ("new", "ignored", "../data/more.bin"):
            path = os.path.join(self.root, name)
            # A link in the tree that leads to itself is told whole by git.
            for target in (self.out, *([os.path.basename(name)] if name != "new" else [])):
                os.symlink(target, path)
                self.assert_not_remembered()
                os.remove(path)
        os.mkfifo(policy)
        self.assert_not_remembered()
        os.remove(policy)
        self.write("../policy.md/security-policy.md/file", "")
        self.assert_not_remembered()
        os.environ["OXICRYPT_SECURITY_POLICY"] = os.path.join(self.out, "folder/policy")
        self.write("../folder/policy", "policy")
        self.assertTrue(self.run_main()[2])
        self.assertFalse(self.run_main()[2], "the control")
        if os.geteuid() == 0:
            self.skipTest("root reads every file")
        for name in ("tracked", "../folder/policy", "../folder", "../data"):
            path = os.path.join(self.root, name)
            mode = os.stat(path).st_mode
            os.chmod(path, 0)
            try:
                self.assert_not_remembered()
            finally:
                os.chmod(path, mode)

    def test_a_store_that_cannot_be_read_holds_nothing(self):
        path = os.path.join(self.root, ".git/run-gates-good.json")
        for text in ("{", "[]", '{"g": 1}', '{"g": {"tree": "a"}}', '{"g": {"failed": 1}}'):
            self.run_main()
            self.assertFalse(self.run_main()[2])
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            self.assertTrue(self.run_main()[2], text)

    def test_a_gate_left_out_is_still_no_pass(self):
        self.assertEqual(self.run_main()[0], 0)
        self.gates["h"] = self.job("true")
        code, out, ran = self.run_main("--skip", "h")
        self.assertEqual((code, ran), (3, False), out)
        self.assertIn("1 passed before", out)
        self.assertIn("NOT A PASS, needed and left out: h", out)


if __name__ == "__main__":
    unittest.main()
