#!/usr/bin/env python3
"""Tests of `scripts/run-gates.py`: what it chooses for a change, and that a
gate that failed, ran nothing or was left out never reads as a pass.

Run by the `doc-guard` job: `python3 scripts/test_run_gates.py`.
"""

import contextlib
import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("run_gates", os.path.join(HERE, "run-gates.py"))
rg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rg)

WORKFLOW, GATES = rg.load()
ALWAYS = {"fmt", "lama", "doc-guard", "acvp-evidence", "cast-vectors"}


def chosen(*paths):
    return set(rg.choose(GATES, rg.scope_of(list(paths)))[0])


def parts(gates, family):
    return {g.partition(":")[2] for g in gates if g.startswith(family + ":")}


def quietly(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call(*args)
    return result, out.getvalue()


class Choice(unittest.TestCase):
    def test_every_job_is_a_gate(self):
        jobs = set(WORKFLOW["jobs"]) - {"scope"}
        self.assertEqual({g.partition(":")[0] for g in GATES}, jobs | {"kani"})
        self.assertGreater(len(parts(GATES, "miri")), 1)
        self.assertGreater(len(parts(GATES, "kani")), 1)

    def test_no_base_chooses_every_gate(self):
        self.assertEqual(rg.choose(GATES, rg.scope_of(None)), (list(GATES), []))
        self.assertIsNone(rg.changed_paths("refs/heads/no-such-branch"))

    def test_a_document_chooses_the_jobs_that_always_run(self):
        self.assertEqual(chosen("prd/aes.md"), ALWAYS)

    def test_a_source_of_doc_guard_adds_clippy(self):
        source = "tools/doc-guard/src/tests/gate_scope.rs"
        self.assertEqual(chosen(source), ALWAYS | {"clippy"})
        self.assertEqual(chosen("ISA.md", source), ALWAYS | {"clippy"})
        crate = "crates/oxicrypt-rsa/src/lib.rs"
        self.assertEqual(chosen(source, crate), chosen(crate))
        for path in (
            "tools/doc-guard/Cargo.toml",
            "tools/doc-guard/src/data.txt",
            "tools/ct-validation/src/main.rs",
        ):
            self.assertLessEqual({"clippy", "test:1", "build"}, chosen(path))

    def test_the_readme_adds_the_release_scripts(self):
        self.assertEqual(chosen("README.md"), ALWAYS | {"release-scripts"})

    def test_a_crate_chooses_what_is_built_from_it(self):
        gates = chosen("crates/oxicrypt-aes/src/ccm.rs")
        self.assertEqual(parts(gates, "miri"), {"aes", "records", "cmac", "ffi"})
        self.assertEqual(
            parts(gates, "kani"), {"oxicrypt-aes", "oxicrypt-cmac", "oxicrypt-ffi"}
        )
        self.assertLessEqual({"clippy", "test:1", "bindings"}, gates)
        self.assertNotIn("maxwell", gates)

        gates = chosen("crates/oxicrypt-rsa/src/lib.rs")
        self.assertEqual(parts(gates, "miri") | parts(gates, "kani"), set())
        self.assertIn("test:1", gates)

        self.assertIn("maxwell", chosen("crates/oxicrypt-maxwell/src/lib.rs"))

    def test_what_every_part_reads_chooses_every_part(self):
        families = {g for g in GATES if g.startswith(("miri:", "kani:"))}
        for path in (
            "Cargo.lock",
            "Cargo.toml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            ".config/nextest.toml",
            "vendor/nist/any.txt",
            "scripts/gate-scope.sh",
            "scripts/run-miri.sh",
            "scripts/check-kani-proofs.sh",
            ".github/workflows/ci.yml",
            "crates/oxicrypt-new/src/lib.rs",
            '"crates/oxicrypt-aes/src/a\\"b.rs"',
        ):
            self.assertLessEqual(families | {"clippy"}, chosen(path), path)
        self.assertIn("test:1", chosen(".config/nextest.toml"))
        self.assertIn("miri:aes", chosen("crates/oxicrypt-aes/src/\u00e9.rs"))

    def test_only_the_workflows_that_measure_count_as_documents(self):
        self.assertEqual(chosen(".github/workflows/ct-timing.yml"), ALWAYS)
        self.assertIn("clippy", chosen(".github/workflows/release-artifacts.yml"))

    def test_the_change_is_what_differs_from_the_merge_base(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(rg, "ROOT", root):

            def git(*args):
                identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
                quiet = ["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]
                quiet += ["-c", "core.hooksPath=/dev/null"]
                subprocess.run(
                    ["git", *identity, *quiet, *args], cwd=root, check=True, capture_output=True
                )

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
            self.assertEqual(rg.changed_paths("main"), ["first", "new", "second", "third"])
            self.assertEqual(rg.changed_paths("passed"), ["first", "new", "third"])

    def test_overrides_name_what_is_needed_and_left_out(self):
        scope = rg.scope_of(["prd/aes.md"])
        run, missing = rg.choose(GATES, scope, only="fmt,miri:aes")
        self.assertEqual(run, ["fmt", "miri:aes"])
        self.assertEqual(set(missing), ALWAYS - {"fmt"})
        run, missing = rg.choose(GATES, scope, skip="lama,kani")
        self.assertEqual((set(run), missing), (ALWAYS - {"lama"}, ["lama"]))
        run, missing = rg.choose(GATES, scope, everything=True, skip="kani")
        self.assertEqual((len(run), missing), (len(GATES) - len(parts(GATES, "kani")), []))
        with self.assertRaises(rg.Unreadable):
            rg.choose(GATES, scope, only="mir")

    def test_an_expression_that_is_not_known_stops_the_script(self):
        for condition in ("${{ github.actor == 'x' }}", "${{ startsWith('a', 'b') }}"):
            with self.assertRaises(rg.Unreadable):
                rg.holds(condition, {}, False)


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
        for name in ("test:1", "maxwell", "bindings", "testing-interfaces"):
            self.assertNotIn(name, chosen("prd/aes.md"))

    def test_steps_pass_values_on(self):
        passed, out = self.run_steps(
            {"id": "a", "run": 'echo "k=v" >> "$GITHUB_OUTPUT"\necho "E=1" >> "$GITHUB_ENV"'},
            {"name": "named", "run": '[ "$E" = 1 ]', "if": "${{ steps.a.outputs.k == 'v' }}"},
        )
        self.assertTrue(passed, out)
        self.assertIn("named", out)

    def run_real(self, name, **environment):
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
                result, out = quietly(rg.run_gate, name, WORKFLOW, *GATES[name], temp)
            with open(calls, encoding="utf-8") as f:
                return result, out, f.read()

    def test_real_gates_run_their_commands(self):
        for name, *commands in (
            ("test:3", "cargo nextest run --workspace", "--partition slice:3/4"),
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

    def test_a_setting_that_narrows_the_tests_is_dropped(self):
        _, _, calls = self.run_real(
            "maxwell",
            OXICRYPT_EA_DATA="/data",
            OXICRYPT_EA_DATA_OPTIONAL="1",
            NEXTEST_PROFILE="quick",
        )
        self.assertIn("EA=/data OPTIONAL= PROFILE= ", calls)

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
        ), mock.patch.object(rg, "scope_of", return_value=scope):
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
            self.assertIn("2 of 2 gates passed", out)


if __name__ == "__main__":
    unittest.main()
