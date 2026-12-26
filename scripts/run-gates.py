#!/usr/bin/env python3
"""Run the gates a change needs, here, with the commands continuous integration runs.

    run-gates.py                       the gates the change needs
    run-gates.py --list                the same choice, printed and not run
    run-gates.py --base <commit>       the change since <commit>
    run-gates.py --all                 every gate
    run-gates.py --only fmt,miri:aes   these and no other, needed or not
    run-gates.py --skip kani,test:2    the choice without these

A gate is a job of `.github/workflows/ci.yml`, read from that file, so there is
no second copy of its commands. `kani`, which continuous integration does not
run, is one more, with a part for each crate of `scripts/check-kani-proofs.sh`.
A job with a matrix has parts, `miri:aes` or `test:2`, and its bare name means
all of them. `--list --all` prints every name.

The change is every path that differs from the merge base with `--base`, by
default `origin/main`, committed or not. `scripts/gate-scope.sh` decides what it
needs, as it does for a pull request, and chooses everything when it cannot
tell. `--skip` applies after `--only` and `--all`.

Exit codes: 0 every gate the change needs passed, or `--list` was given, 1 a
gate failed, 2 a usage error or a workflow this script cannot read, 3 every gate
that ran passed and one that the change needs was left out. 3 is not a pass, and
the last line names what was left out.

What differs from continuous integration: the toolchains and tools must be
installed already, so steps that install a toolchain, fetch a tag or need root
are left out, as are the actions a job uses. Settings of the caller that could
narrow a check are dropped: `NEXTEST_*`, `MIRIFLAGS`, `LAMA_*`, `OXI_*` and
`OXICRYPT_*`, but for the locations `$OXICRYPT_EA_DATA` and
`$OXICRYPT_SECURITY_POLICY`. A job that names `target/` ignores `$CARGO_TARGET_DIR`. Each step's
output goes to a file of the directory printed first, or of `--logs`.

Needs Python 3.9 and PyYAML.
"""

import argparse
import itertools
import os
import re
import subprocess
import sys
import tempfile
import time

try:
    import yaml
except ImportError:
    sys.exit("run-gates.py: PyYAML is not installed (python3-yaml)")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = ".github/workflows/ci.yml"
EA_CHECKOUT = "/ea-reference"


class Unreadable(Exception):
    """The workflow holds something this script does not know how to follow."""


# ----- the workflow -----


def lookup(name, context):
    """The value of `needs.scope.outputs.rust` and its like. A step that did
    not run has no outputs, which read as empty, as they do in a workflow."""
    if name in context:
        return context[name]
    if name.startswith("steps."):
        return ""
    raise Unreadable(f"expression not known: {name}")


def substitute(text, context):
    return re.sub(
        r"\$\{\{(.*?)\}\}", lambda m: str(lookup(m.group(1).strip(), context)), text
    )


def holds(condition, context, failed):
    """Whether an `if:` holds, `failed` being whether an earlier step failed."""
    if condition is None:
        return not failed
    text = re.sub(r"^\$\{\{(.*)\}\}$", r"\1", str(condition).strip())
    whatever = "cancelled()" in text or "always()" in text
    text = text.replace("!cancelled()", " True ").replace("always()", " True ")

    def compare(m):
        equal = str(lookup(m.group(1), context)) == m.group(3)
        return str(equal == (m.group(2) == "=="))

    text = re.sub(r"([\w.-]+)\s*(==|!=)\s*'([^']*)'", compare, text)
    text = text.replace("&&", " and ").replace("||", " or ")
    if not re.fullmatch(r"(True|False|and|or|[()\s])+", text):
        raise Unreadable(f"condition not known: {condition}")
    return bool(eval(text, {"__builtins__": {}})) and (whatever or not failed)


def matrices(job):
    """The matrix entries of a job, each with the name of its part."""
    matrix = dict((job.get("strategy") or {}).get("matrix") or {})
    include = matrix.pop("include", None)
    if include and matrix:
        raise Unreadable("a matrix with both keys and include")
    if include:
        return [(str(i + 1), entry) for i, entry in enumerate(include)]
    if not matrix:
        return [("", {})]
    return [
        ("-".join(str(v) for v in values), dict(zip(matrix, values)))
        for values in itertools.product(*matrix.values())
    ]


def steps_text(job):
    return "\n".join(str(s.get("run") or "") for s in job["steps"])


def load(root=ROOT):
    """The gates in the order they run, `name` or `name:part` to its job."""
    with open(os.path.join(root, WORKFLOW), encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    gates = {}
    for name, job in workflow["jobs"].items():
        if name == "scope":
            continue
        for part, matrix in matrices(job):
            gates[f"{name}:{part}" if part else name] = (job, matrix)
    with open(os.path.join(root, "scripts/check-kani-proofs.sh"), encoding="utf-8") as f:
        crates = re.findall(r"^(oxicrypt-[a-z0-9-]+) \S+::\S+$", f.read(), re.M)
    for crate in dict.fromkeys(crates):
        step = {"name": f"Kani proofs of {crate}", "run": f"scripts/check-kani-proofs.sh {crate}"}
        gates[f"kani:{crate}"] = ({"steps": [step]}, {})
    return workflow, gates


# ----- the choice -----


def git(*args):
    done = subprocess.run(
        ["git", "-c", "core.quotepath=off", *args], cwd=ROOT, capture_output=True, text=True
    )
    return done.stdout if done.returncode == 0 else None


def changed_paths(base):
    """The paths that differ from the merge base, or None when that cannot be told."""
    merge_base = git("merge-base", base, "HEAD")
    if not merge_base:
        return None
    tracked = git("diff", "--no-renames", "--name-only", merge_base.strip())
    untracked = git("ls-files", "--others", "--exclude-standard")
    if tracked is None or untracked is None:
        return None
    return sorted(set((tracked + untracked).splitlines()))


def scope_of(paths):
    """What `scripts/gate-scope.sh` prints for the paths, or for no base."""
    script = os.path.join(ROOT, "scripts/gate-scope.sh")
    done = subprocess.run(
        [script] if paths is None else [script, "--paths"],
        cwd=ROOT,
        input="\n".join(paths or []),
        capture_output=True,
        text=True,
    )
    scope = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
    keys = {"rust", "maxwell", "bindings", "code", "lint", "readme", "miri", "kani"}
    if done.returncode != 0 or not keys <= scope.keys():
        raise Unreadable(f"scripts/gate-scope.sh gave no decision: {done.stdout}{done.stderr}")
    return scope


def context_of(scope, matrix):
    context = {f"needs.scope.outputs.{k}": v for k, v in scope.items()}
    context["needs.scope.result"] = "success"
    context["github.workspace"] = ROOT
    context.update(
        {f"matrix.{k}": str(v).lower() if v is True else v for k, v in matrix.items()}
    )
    # A key that only some entries of a matrix have reads as empty in the others.
    context.setdefault("matrix.kat", "")
    return context


def needed(name, job, matrix, scope):
    """Whether a change of this scope needs the gate."""
    family, _, part = name.partition(":")
    if family in ("miri", "kani"):
        return part in scope[family].split()
    if not holds(job.get("if"), context_of(scope, matrix), False):
        return False
    # The jobs scoped inside their steps, which pass early when it is false.
    # A job with a step that carries no such condition is needed whatever they say.
    runs = [str(s["run"]) for s in job["steps"] if s.get("run") and not left_out(s["run"])]
    keys = [
        re.search(
            r'^\s*if \[ "\$\{\{ needs\.scope\.outputs\.(\w+) \}\}" !?= "\w+" \]; then$',
            run,
            re.M,
        )
        for run in runs
    ]
    return not keys or any(key is None or scope[key.group(1)] != "false" for key in keys)


def named(text, gates):
    """The gates a comma-separated list names."""
    out = set()
    for word in filter(None, (w.strip() for w in text.split(","))):
        found = {g for g in gates if g == word or g.startswith(word + ":")}
        if not found:
            raise Unreadable(f"no gate is named {word}; --list --all prints them")
        out |= found
    return out


def choose(gates, scope, everything=False, only=None, skip=None):
    """The gates to run, and those the change needs that are left out."""
    need = {n for n, (job, matrix) in gates.items() if needed(n, job, matrix, scope)}
    run = set(gates) if everything else set(need)
    if only is not None:
        run = named(only, gates)
    if skip is not None:
        run -= named(skip, gates)
    return [g for g in gates if g in run], [g for g in gates if g in need - run]


# ----- the runs -----

# A gate that is run is run whole: the scope chose it, or the caller did.
WHOLE = {
    "rust": "true",
    "maxwell": "true",
    "bindings": "true",
    "code": "true",
    "lint": "true",
    "readme": "true",
}

KEPT = {"OXICRYPT_EA_DATA", "OXICRYPT_SECURITY_POLICY"}


def callers_environment():
    """The environment without the settings that could narrow a check."""
    return {
        key: value
        for key, value in os.environ.items()
        if key in KEPT or not re.match(r"NEXTEST_|OXICRYPT_|OXI_|LAMA_|MIRIFLAGS$", key)
    }


def left_out(run):
    """Why a step is not run here, or None. A step is left out whole, so one that
    also does something else cannot be."""
    lines = [line.strip() for line in run.strip().splitlines()]
    reasons = {
        "sudo ": "needs root",
        "rustup toolchain install ": "installs a toolchain",
        "git fetch ": "fetches from the remote",
    }
    found = [why for start, why in reasons.items() if any(l.startswith(start) for l in lines)]
    if not found:
        return None
    alone = (*reasons, "rustup target add ")
    if any(not l.startswith(alone) or re.search(r"[;&|]", l) for l in lines):
        raise Unreadable(f"a step that {found[0]} and does more: {lines[0]}")
    return found[0]


def pairs(path):
    """The `key=value` lines a step wrote to one of the workflow's files."""
    with open(path, encoding="utf-8") as f:
        return dict(line.split("=", 1) for line in f.read().splitlines() if "=" in line)


def run_gate(name, workflow, job, matrix, logs):
    """Run a gate's steps as a job does. Returns whether every step passed."""
    context = context_of({**WHOLE, "miri": name.partition(":")[2]}, matrix)
    base = callers_environment()
    if re.search(r"(^|[\s\"'/])target/", steps_text(job)):
        base.pop("CARGO_TARGET_DIR", None)
    failed = False
    ran = 0
    with tempfile.TemporaryDirectory(prefix="gate-") as temp:
        files = {
            key: os.path.join(temp, key.lower())
            for key in ("GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")
        }
        for path in files.values():
            open(path, "w", encoding="utf-8").close()
        for number, step in enumerate(job["steps"]):
            if step.get("run") is None or not holds(step.get("if"), context, failed):
                continue
            label = substitute(str(step.get("name") or step["run"].strip().splitlines()[0]), context)
            if "continue-on-error" in step:
                raise Unreadable(f"continue-on-error is not known: {label}")
            why = left_out(step["run"])
            if why:
                print(f"  left out, {why}: {label}", flush=True)
                continue
            env = dict(base)
            from_steps = pairs(files["GITHUB_ENV"])
            for source in (workflow.get("env"), job.get("env"), from_steps, step.get("env")):
                for key, value in (source or {}).items():
                    value = substitute(str(value), context)
                    if not value.startswith(ROOT + EA_CHECKOUT):
                        env[key] = value
            env.update(files, RUNNER_TEMP=temp, GITHUB_WORKSPACE=ROOT)
            open(files["GITHUB_OUTPUT"], "w", encoding="utf-8").close()
            shell = ["bash", "--noprofile", "--norc", "-e"]
            if step.get("shell") == "bash":
                shell += ["-o", "pipefail"]
            elif step.get("shell") is not None:
                raise Unreadable(f"shell not known: {step['shell']}")
            script = os.path.join(temp, "step.sh")
            with open(script, "w", encoding="utf-8") as f:
                f.write(substitute(step["run"], context))
            log = os.path.join(logs, f"{name.replace(':', '.')}.{number:02}.log")
            begun = time.monotonic()
            with open(log, "w", encoding="utf-8") as f:
                status = subprocess.run(
                    [*shell, script],
                    cwd=ROOT,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=f,
                    stderr=subprocess.STDOUT,
                ).returncode
            ran += 1
            took = int(time.monotonic() - begun)
            word = "passed" if status == 0 else f"FAILED ({status}), see {log}"
            print(f"  {word} in {took} s: {label}", flush=True)
            if "id" in step:
                context[f"steps.{step['id']}.outcome"] = "success" if status == 0 else "failure"
                for key, value in pairs(files["GITHUB_OUTPUT"]).items():
                    context[f"steps.{step['id']}.outputs.{key}"] = value
            if status != 0:
                failed = True
    if not ran:
        print("  FAILED: no step ran", flush=True)
    return ran > 0 and not failed


def main(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--logs")
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--all", action="store_true")
    which.add_argument("--only")
    parser.add_argument("--skip")
    args = parser.parse_args(argv)

    workflow, gates = load()
    paths = changed_paths(args.base)
    scope = scope_of(paths)
    run, missing = choose(gates, scope, args.all, args.only, args.skip)
    if paths is None:
        print(f"no merge base with {args.base}, so the change needs every gate")
    else:
        print(f"{len(paths)} changed path(s) since the merge base with {args.base}")
    print(f"to run: {' '.join(run) or 'none'}")
    print(f"not needed: {' '.join(g for g in gates if g not in run + missing) or 'none'}")
    if missing:
        print(f"NEEDED AND LEFT OUT: {' '.join(missing)}")
    if args.list:
        return 0

    logs = args.logs or tempfile.mkdtemp(prefix="oxicrypt-gates-")
    os.makedirs(logs, exist_ok=True)
    print(f"logs: {logs}", flush=True)
    failures = []
    for name in run:
        print(f"== {name}", flush=True)
        if not run_gate(name, workflow, *gates[name], logs):
            failures.append(name)
    print(f"{len(run) - len(failures)} of {len(run)} gates passed")
    if failures:
        print(f"FAILED: {' '.join(failures)}")
    if missing:
        print(f"NOT A PASS, needed and left out: {' '.join(missing)}")
    return 1 if failures else 3 if missing else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Unreadable as error:
        print(f"run-gates.py: {error}", file=sys.stderr)
        sys.exit(2)
