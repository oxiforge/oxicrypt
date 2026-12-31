#!/usr/bin/env python3
"""Run the gates a change needs, here, with the commands continuous integration runs.

    run-gates.py                       the gates the change needs
    run-gates.py --commit              those of them that a commit needs
    run-gates.py --list                the same choice, printed and not run
    run-gates.py --base <commit>       the change since <commit>
    run-gates.py --all                 every gate
    run-gates.py --only fmt,miri:aes   these and no other, needed or not
    run-gates.py --skip kani,miri:aes  the choice without these
    run-gates.py --rerun               the same choice, passes not reused
    run-gates.py --times [all]         what each gate took on this branch, or on all

A gate is a job of `.github/workflows/ci.yml`, read from that file, so there is
no second copy of its commands. Two more are not run there: `kani`, with a part
for each crate of `scripts/check-kani-proofs.sh`, and `fuzz`, with one for each
target of `scripts/run-fuzz.sh`. The fuzz targets are built one after the other
and then run beside each other and beside the other gates.
A job with a matrix has parts, `miri:aes` or `features:2`, and its bare name means
all of them. The slices of `test` are one gate here. `--list --all` prints every
name.

The change is every path that differs from the merge base with `--base`, by
default `origin/main`, committed or not. `scripts/gate-scope.sh` decides what it
needs, as it does for a pull request, and chooses everything when it cannot
tell. `--skip` applies after `--only` and `--all`. A gate that the change needs
runs for the packages the change can reach. With `--all`, or when `--only` names
a gate that is not needed, it runs whole.

A pass is remembered with the files it saw. From then on the gate needs only
what changed since: it does not run when nothing that reaches it did, and
otherwise runs for the packages that changed since. What changed is told from the
files, so it includes what an amended commit, or a rebase, brought in. The
earlier pass counts only when its merge base is an ancestor of the present one,
and under the same conditions: the gate's commands and the scripts they name,
this script, `scripts/gate-scope.sh` and `scripts/comments-only.py`, which it
calls, the environment the gate is given, the versions of the toolchains and
programs, the files that git ignores, but for build output, and those outside the
tree that a gate reads, the Security Policy among them. Otherwise, and with
`--rerun`, the gate needs what changed since the merge base. A gate that changed
something it could read did not pass, whatever its steps say, and no run passes
when the files changed before its end. A gate that failed while the change did
not need it is needed whole until it passes. The passes are in the git directory,
and one run at a time may work with them.

`--commit` runs the gates of the table `COMMIT`. Those of `FINAL` stay owed: the
run without it, at the end of a build, runs each once, for everything since it
last passed. That run comes before the merge. Continuous integration runs neither
the Kani proofs nor the fuzz targets, and once the base holds the change nothing
is owed for it.

Exit codes: 0 every gate the change needs passed, now or before, or `--list` was
given, 1 a gate failed or an input changed while it ran, 2 a usage error or a
workflow this script cannot read, 3 every gate that ran passed, and one that the
change needs was left out or the inputs could not be told, so an edit during the
run would not have been seen. 3 is not a pass, and the last lines say why. With
`--commit`, 0 says that the commit gates passed, and the last line names those
that wait: it is no full pass.

What differs from continuous integration: the toolchains and tools must be
installed already, so steps that install a toolchain, fetch a tag or need root
are left out, as are the actions a job uses. Of the caller's environment a gate is
given what `SETTINGS` and `LOGIN` name, so none that could narrow a check, such as
`NEXTEST_*` or `OXICRYPT_*`, but for the locations `$OXICRYPT_EA_DATA` and
`$OXICRYPT_SECURITY_POLICY`. A job that names `target/` ignores
`$CARGO_TARGET_DIR`. Each step's output goes to a file of the directory printed
first, or of `--logs`.

Needs Python 3.9 and PyYAML.
"""

import argparse
import contextlib
import fcntl
import functools
import hashlib
import itertools
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import typing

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
    """The value of `needs.scope.outputs.jobs` and its like. A step that did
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

    def contains(m):
        return str(m.group(2) in str(lookup(m.group(1), context)))

    text = re.sub(r"contains\(([\w.-]+), '([^']+)'\)", contains, text)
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
        entries = matrices(job)
        # The slices of one set of tests. Which test is in which depends on the
        # set, so they pass together or not at all, and here as one slice.
        if "strategy.job-total" in steps_text(job):
            entries = [("", entries[0][1])]
        for part, matrix in entries:
            gates[f"{name}:{part}" if part else name] = (job, matrix)
    with open(os.path.join(root, "scripts/check-kani-proofs.sh"), encoding="utf-8") as f:
        crates = re.findall(r"^(oxicrypt-[a-z0-9-]+) \S+::\S+$", f.read(), re.M)
    for crate in dict.fromkeys(crates):
        step = {"name": f"Kani proofs of {crate}", "run": f"scripts/check-kani-proofs.sh {crate}"}
        gates[f"kani:{crate}"] = ({"steps": [step]}, {})
    with open(os.path.join(root, "scripts/run-fuzz.sh"), encoding="utf-8") as f:
        targets = re.findall(r"^([a-z0-9_]+) +oxicrypt-[a-z0-9-]+ +\d+ +\d+$", f.read(), re.M)
    for target in targets:
        step = {"name": f"Fuzz target {target}", "run": f"scripts/run-fuzz.sh {target}"}
        gates[f"fuzz:{target}"] = ({"steps": [step]}, {})
    return workflow, gates


# ----- the choice -----


def git(*args, env=None):
    done = subprocess.run(
        ["git", "-c", "core.quotepath=off", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
    )
    return done.stdout if done.returncode == 0 else None


def merge_base_of(base):
    """The merge base of HEAD and the commit, or None."""
    return (git("merge-base", base, "HEAD") or "").strip() or None


def between(earlier, later):
    """The paths that differ between two trees, or None when that cannot be told."""
    found = git("diff", "--no-renames", "--name-only", earlier, later)
    return None if found is None else found.splitlines()


def scope_of(paths, base=None):
    """What `scripts/gate-scope.sh` prints for the paths, or for no base. With
    `base`, the commit or the tree the paths differ from, it can tell which
    entries of `Cargo.lock` changed, and which Rust files changed in comments
    alone."""
    script = os.path.join(ROOT, "scripts/gate-scope.sh")
    done = subprocess.run(
        [script] if paths is None else [script, "--paths", base or ""],
        cwd=ROOT,
        input="\n".join(paths or []),
        capture_output=True,
        text=True,
    )
    scope = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
    keys = {*WHOLE, "jobs", "miri", "kani", "fuzz"}
    if done.returncode != 0 or not keys <= scope.keys():
        raise Unreadable(f"scripts/gate-scope.sh gave no decision: {done.stdout}{done.stderr}")
    return scope


def context_of(scope, matrix):
    context = {f"needs.scope.outputs.{k}": v for k, v in scope.items()}
    context["needs.scope.result"] = "success"
    context["github.workspace"] = ROOT
    context["strategy.job-total"] = "1"
    context.update(
        {f"matrix.{k}": str(v).lower() if v is True else v for k, v in matrix.items()}
    )
    # A key that only some entries of a matrix have reads as empty in the others.
    context.setdefault("matrix.kat", "")
    return context


@functools.lru_cache(maxsize=None)
def unaffected(packages, scope):
    """Whether `scripts/gate-scope.sh` says that the change cannot reach any of
    the packages, `scope` being its `packages`."""
    done = subprocess.run(
        [os.path.join(ROOT, "scripts/gate-scope.sh"), "--unaffected", *packages.split()],
        cwd=ROOT,
        env={**os.environ, "PACKAGES": scope},
        capture_output=True,
    )
    return done.returncode == 0


def passes_early(run, context):
    """Whether the first lines of a step end it, because the change does not need
    it. A first line of another form ends nothing."""
    lines = [line.strip() for line in run.strip().splitlines()]
    lines = [line for line in lines if not line.startswith("#")] or [""]
    guard = re.fullmatch(
        r"if scripts/gate-scope\.sh --unaffected (.+); then exit 0; fi", lines[0]
    )
    if guard:
        packages = substitute(guard.group(1), context)
        return unaffected(packages, context["needs.scope.outputs.packages"])
    test = re.fullmatch(
        r'if \[ "\$\{\{ (needs\.scope\.outputs\.\w+) \}\}" (!?=) "(\w+)" \]; then', lines[0]
    )
    if not test or "fi" not in lines or "exit 0" not in lines[: lines.index("fi")]:
        return False
    return (lookup(test.group(1), context) == test.group(3)) == (test.group(2) == "=")


def needed(name, job, matrix, scope):
    """Whether a change of this scope needs the gate."""
    family, _, part = name.partition(":")
    if family in ("miri", "kani", "fuzz"):
        return part in scope[family].split()
    context = context_of(scope, matrix)
    if not holds(job.get("if"), context, False):
        return False
    # A job is not needed when each of its steps passes early.
    runs = [str(s["run"]) for s in job["steps"] if s.get("run") and not left_out(s["run"])]
    return not runs or not all(passes_early(run, context) for run in runs)


def named(text, gates):
    """The gates a comma-separated list names."""
    out = set()
    for word in filter(None, (w.strip() for w in text.split(","))):
        found = {g for g in gates if g == word or g.startswith(word + ":")}
        if not found:
            raise Unreadable(f"no gate is named {word}; --list --all prints them")
        out |= found
    return out


# Every gate, with the minutes a runner of continuous integration takes when it
# runs whole, those of its parts added up, or None when that is not known.
# `--commit` runs the first group. The second waits for the run without it, at
# the end of a build: a gate there is slow, or repeats what the first has tested
# in another configuration.
COMMIT = {
    "fmt": 0.5,
    "clippy": 2.4,
    "test": 19.8,
    "lama": 0.1,
    "doc-guard": 2.2,
    "acvp-evidence": 0.1,
    "cast-vectors": 0.1,
}
FINAL = {
    "fuzz": 360.8,  # the times its targets are given, which pass beside each other
    "miri": 163.2,  # 103 of them estimated from processor time: `ecc_*` and `rsa`
    "kani": None,  # not a job of continuous integration
    "maxwell": None,  # one of its tests alone takes over 20
    "features": 7.8,
    "fault-injection": 6.3,
    "c-integration": 5.6,
    "build": 5.3,
    "release-scripts": 4.2,
    "accelerated": 2.3,
    "testing-interfaces": 2.0,
    "bindings": 1.9,
    "doctests": 1.5,
    "i686": 0.7,
    "release-guard": 0.5,
}


def is_final(name):
    return name.partition(":")[0] in FINAL


def select(gates, need, everything=False, only=None, skip=None):
    """The gates to run, and those of `need` that are left out."""
    run = set(gates) if everything else set(need)
    if only is not None:
        run = named(only, gates)
    if skip is not None:
        run -= named(skip, gates)
    return [g for g in gates if g in run], [g for g in gates if g in need - run]


# ----- the runs -----

# What the scope job says of a gate that is run whole. A gate that the change
# chose is run for the `packages` and `tests` that the change selects.
WHOLE = {
    "packages": "all",
    "tests": "not package(oxicrypt-maxwell)",
    "maxwell": "true",
    "bindings": "true",
}

# The variables of the caller that a gate is given, and that are inputs of it:
# those of the system, of the compilers and of what they start. Any other is
# dropped, so one that names a session makes no difference, and neither does one
# that could narrow a check or that names a file a shell runs before a step.
SETTINGS = (
    r"PATH|HOME|USER|LOGNAME|SHELL|LANG|LANGUAGE|TZ|TMPDIR|CI|VIRTUAL_ENV|SOURCE_DATE_EPOCH"
    r"|CC|CXX|AR|CPATH|LIBRARY_PATH|JAVA_HOME|(C|CXX|CPP|LD)FLAGS|XDG_(CONFIG|CACHE|DATA)_HOME"
    r"|(LC|LD|CARGO|SCCACHE|CGO|BUN|NODE|NPM|COREPACK|DOTNET|NUGET|PKG_CONFIG|SSL|ANDROID)_.*"
    r"|(RUST|PYTHON).*|GO(PATH|ROOT|BIN|OS|ARCH|ENV|FLAGS|PROXY|TOOLCHAIN|(MOD)?CACHE)"
    r"|GIT_(CONFIG.*|DIR|WORK_TREE|INDEX_FILE)"
    r"|(?i:(https?|all|no)_proxy|npm_config_.*)|OXICRYPT_(EA_DATA|SECURITY_POLICY)"
)
# What a program needs of the login it runs in, which decides no result.
LOGIN = r"TERM|DISPLAY|WAYLAND_DISPLAY|XAUTHORITY|DBUS_SESSION_BUS_ADDRESS|XDG_RUNTIME_DIR"


def callers_environment(names=f"{SETTINGS}|{LOGIN}"):
    """The variables of the caller whose name is one of `names`."""
    return {key: value for key, value in os.environ.items() if re.fullmatch(names, key)}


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


def nothing_to_run(log):
    """What a step that passed says when it ran nothing, or None."""
    with open(log, encoding="utf-8", errors="replace") as f:
        lines = f.read().split("\n")[:-1]
    if lines and all(line.endswith(" — skipping (scripts/gate-scope.sh)") for line in lines):
        return lines[0] if len(lines) == 1 else f"{lines[0]}, and {len(lines) - 1} more"
    if lines and lines[-1].endswith(" — skipping (scripts/run-test-slice.sh)"):
        return lines[-1]
    return None


def log_of(logs, name, number):
    """The log of a gate's step."""
    return os.path.join(logs, f"{name.replace(':', '.')}.{number:02}.log")


# The steps that run now, each the leader of a process group.
RUNNING = set()


def stop_all():
    """End the steps that still run, with what they started."""
    for process in list(RUNNING):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        process.wait()


def run_gate(name, workflow, job, matrix, logs, narrowed=None, say=None):
    """Run a gate's steps as a job does, `narrowed` holding the outputs of the
    scope job that differ from `WHOLE`. Returns whether every step passed. `say`
    takes the lines that tell how each ended, which are printed without it."""
    say = say or functools.partial(print, flush=True)
    context = context_of({**WHOLE, **(narrowed or {}), "miri": name.partition(":")[2]}, matrix)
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
                say(f"  left out, {why}: {label}")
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
            log = log_of(logs, name, number)
            begun = time.monotonic()
            with open(log, "w", encoding="utf-8") as f:
                process = subprocess.Popen(
                    [*shell, script],
                    cwd=ROOT,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=f,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            RUNNING.add(process)
            status = process.wait()
            RUNNING.discard(process)
            ran += 1
            took = int(time.monotonic() - begun)
            word = "passed" if status == 0 else f"FAILED ({status}), see {log}"
            idle = nothing_to_run(log) if status == 0 else None
            if idle:
                say(f"  {label}: {idle}")
            else:
                say(f"  {word} in {took} s: {label}")
            if "id" in step:
                context[f"steps.{step['id']}.outcome"] = "success" if status == 0 else "failure"
                for key, value in pairs(files["GITHUB_OUTPUT"]).items():
                    context[f"steps.{step['id']}.outputs.{key}"] = value
            if status != 0:
                failed = True
    if not ran:
        say("  FAILED: no step ran")
    return ran > 0 and not failed


class Beside(threading.Thread):
    """A gate of one step that runs beside the others once it has built what it
    runs, which the line `built:` of its log tells. Until then it may use Cargo."""

    def __init__(self, name, workflow, job, matrix, logs):
        super().__init__(daemon=True)
        self.lines = []
        self.passed = False
        self.begun, self.took = time.time(), 0.0
        self.log = log_of(logs, name, 0)
        self.gate = (name, workflow, job, matrix, logs, None, self.lines.append)
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.log)  # of an earlier run into the same folder
        self.start()
        while self.is_alive() and not self.is_built():
            time.sleep(0.2)

    def run(self):
        clock = time.monotonic()
        self.passed = run_gate(*self.gate)
        self.took = time.monotonic() - clock

    def is_built(self):
        with contextlib.suppress(FileNotFoundError), open(
            self.log, encoding="utf-8", errors="replace"
        ) as f:
            return any(line.startswith("built: ") for line in f)
        return False


# ----- the states the gates were good in -----

WHEN = "%Y-%m-%d %H:%M:%S %z"

# The folders that builds write, in which a file that git ignores is no input.
BUILD_OUTPUT = {"target", ".worktrees", "__pycache__"}

# What the `release-scripts` job writes when it runs the examples: these names,
# below `examples/` alone.
EXAMPLE_OUTPUT = {"node_modules", "obj", "bin", "build", "Cargo.lock"}


def is_build_output(path):
    """Whether a file that git ignores is one a build writes."""
    folder, *below = path.split("/")
    names = {folder, *below}
    return bool(BUILD_OUTPUT & names or folder == "examples" and EXAMPLE_OUTPUT & names)


# Every program a gate calls that is not part of a base system. The first group
# is asked for its version, since a launcher stays the same when what it starts
# is replaced.
VERSIONS = (
    ("rustc", "-vV"),
    ("rustc", "+nightly", "-vV"),
    ("cargo", "-vV"),
    ("cargo", "+nightly", "-vV"),
    ("cargo", "nextest", "--version"),
    ("cargo", "kani", "--version"),
    ("cargo", "+nightly", "miri", "--version"),
    ("cargo", "fuzz", "--version"),
    ("rustup", "toolchain", "list"),
    ("rustup", "target", "list", "--installed"),
    ("rustup", "component", "list", "--installed"),
    ("rustup", "component", "list", "--installed", "--toolchain", "nightly"),
    ("cc", "--version"),
    ("dotnet", "--list-sdks"),
    ("python3", "-c", "import sys, yaml; print(sys.version, yaml.__version__)"),
)
PROGRAMS = (
    "ar bash bun cargo cbmc cc clang cmake dotnet gcc gdb git go java javac jq ld lld make "
    "minisign mold nm node npm objdump openssl perl python3 readelf rustc shellcheck strip valgrind zig"
).split()


@functools.lru_cache(maxsize=None)
def toolchain():
    """The machine and the programs the gates call."""
    out = [list(os.uname())]
    with contextlib.suppress(OSError), open("/proc/cpuinfo", encoding="utf-8") as f:
        out.append(sorted({line for line in f if line.startswith(("flags", "model name"))}))
    for command in VERSIONS:
        try:
            done = subprocess.run(
                command, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True
            )
            out.append([command, done.returncode, done.stdout])
        except OSError:
            out.append([command, "missing"])
    for program in PROGRAMS:
        path = shutil.which(program)
        if path:
            path = os.path.realpath(path)
            status = os.stat(path)
            out.append([program, path, status.st_size, status.st_mtime_ns])
    return out


def outside_files():
    """The files outside the tree that a gate reads: the Security Policy, found
    as `tools/doc-guard` finds it, the entropy-assessment data, found as
    `oxicrypt-maxwell` finds them, and the settings of Cargo, nextest and git."""
    home = os.path.expanduser("~")
    policy = os.environ.get("OXICRYPT_SECURITY_POLICY") or f"{home}/repos/oxicrypt-policy"
    if os.path.isdir(policy):
        policy = os.path.join(policy, "security-policy.md")
    data = (
        os.environ.get("OXICRYPT_EA_DATA") or f"{home}/repos/SP800-90B_EntropyAssessment/bin"
    )
    data = os.path.expanduser(data)
    out = [policy, f"{home}/.config/nextest/config.toml", f"{home}/.gitconfig"]

    def refuse(error):
        raise error

    # A machine without the data has no folder to walk: its absence is the input.
    if not os.path.isdir(data):
        out.append(data)
        data = None
    for folder, folders, names in os.walk(data, onerror=refuse) if data else ():
        links = [name for name in folders if os.path.islink(os.path.join(folder, name))]
        out += [os.path.join(folder, name) for name in names + links]
    folders = [os.environ.get("CARGO_HOME") or f"{home}/.cargo"]
    parent, below = ROOT, None
    while parent != below:
        folders.append(os.path.join(parent, ".cargo"))
        parent, below = os.path.dirname(parent), parent
    out += [os.path.join(f, name) for f in folders for name in ("config", "config.toml")]
    return sorted(set(out))


def file_state(path):
    """The content and kind of a path, a link's with those of the file it leads
    to, and what changes when one of them is written. Raises OSError when they
    cannot be told, as for a folder or a pipe."""
    try:
        status = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return ["missing"], []
    mark = (status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns)
    if stat.S_ISLNK(status.st_mode):
        target = os.path.realpath(path)
        if os.path.islink(target):
            raise OSError(f"{path} leads to itself")
        state, marks = file_state(target)
        return ["link", os.readlink(path), state], [mark, *marks]
    if not stat.S_ISREG(status.st_mode):
        raise OSError(f"{path} is no file")
    with open(path, "rb") as f:
        content = hashlib.sha256(f.read()).hexdigest()
    return [bool(status.st_mode & 0o100), content], [mark]


def snapshot():
    """The files of the tree, committed or not but for those git ignores, as a
    tree object, and the links among them. None when git cannot record each
    file's content. The index of the user is copied and left as it is."""
    index = git("rev-parse", "--git-path", "index")
    flags = git("ls-files", "-v")
    # A flag of the index can make git take a file for unchanged unread.
    if not index or flags is None or not all(l.startswith("H ") for l in flags.splitlines()):
        return None
    index = os.path.join(ROOT, index.strip())
    handle, copy = tempfile.mkstemp(dir=os.path.dirname(index), prefix="run-gates-index-")
    os.close(handle)
    try:
        # With its time, by which git tells a file written just after the index was.
        shutil.copy2(index, copy)
        own = {**os.environ, "GIT_INDEX_FILE": copy}
        if git("-c", "core.fsmonitor=false", "add", "--all", ".", env=own) is None:
            return None
        listed = git("ls-files", "-z", "--stage", env=own)
        tree = git("write-tree", env=own)
    finally:
        for name in (copy, copy + ".lock"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(name)
    if listed is None or tree is None:
        return None
    links = []
    for line in filter(None, listed.split("\0")):
        about, _, path = line.partition("\t")
        # A repository inside this one, of which git records only the commit.
        if about.startswith("160000"):
            return None
        if about.startswith("120000"):
            links.append(path)
    return tree.strip(), links


class Inputs(typing.NamedTuple):
    """Everything but its own commands that decides how a gate ends."""

    tree: str  # the files, as `snapshot` records them
    beside: list  # the other files a gate reads, and the environment
    programs: list  # what `toolchain` measures
    history: list  # the merge base with `origin/main`, the untracked files, the tags
    marks: list  # what changes when a file is written, even with what it held


def inputs():
    """The inputs, or None when they cannot be told, which a file that cannot be
    read is enough for."""
    try:
        return read_inputs()
    except OSError:
        return None


def read_inputs():
    """What `inputs` returns, or OSError.

    A file that git ignores counts, since a check can read one: `doc-guard` reads
    the notes of `.auto-memory/`. Only build output does not. The name of the
    commit is no input: the build scripts of `oxi`, `acvp-harness` and
    `esv-harness` read HEAD only to print it.
    """
    listed = git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
    ignored = git("ls-files", "-z", "--others", "--ignored", "--exclude-standard")
    untracked = git("ls-files", "-z", "--others", "--exclude-standard")
    tags = git("for-each-ref", "refs/tags")
    recorded = snapshot()
    if None in (listed, ignored, untracked, tags, recorded):
        return None
    tree, links = recorded
    marks = []
    for path in sorted(set(filter(None, listed.split("\0")))):
        with contextlib.suppress(FileNotFoundError, NotADirectoryError):
            status = os.lstat(os.path.join(ROOT, path))
            marks.append([path, status.st_ino, status.st_mtime_ns, status.st_ctime_ns])
    # What the tree does not record: ignored files, those outside it, and what
    # its links to them lead to.
    top = os.path.realpath(ROOT) + os.sep
    beside = [p for p in ignored.split("\0") if p and not is_build_output(p)]
    beside += [p for p in links if not os.path.realpath(os.path.join(ROOT, p)).startswith(top)]
    content = []
    for path in sorted(beside) + outside_files():
        state, mark = file_state(os.path.join(ROOT, path))
        content.append([path, state])
        marks.append([path, mark])
    history = [git("merge-base", "origin/main", "HEAD"), untracked, tags]
    return Inputs(tree, [content, callers_environment(SETTINGS)], toolchain(), history, marks)


def seen_by(name, job, told):
    """The inputs without what the gate cannot read. One that
    `scripts/gate-scope.sh` does not choose may read the history. Any other reads
    of it only the tags that its steps name, as the step does that fetches one."""
    if told and (name.startswith(("kani:", "fuzz:")) or "scope" in str(job.get("needs", ""))):
        named = set(re.findall(r"refs/tags/[\w./-]*\w", steps_text(job)))
        tags = [line for line in told.history[2].splitlines() if line.split("\t")[1] in named]
        return told._replace(history=tags)
    return told


# The scripts that choose the gates and run them. Their text, and that of the
# scripts a gate's steps name, is part of what the gate is: a pass that a weaker
# one gave says nothing about the next.
CHOOSERS = ("scripts/comments-only.py", "scripts/gate-scope.sh", "scripts/run-gates.py")


def conditions_of(told, workflow, job, matrix):
    """What a pass of the gate holds under, besides the files of the tree, when
    `told` is what `seen_by` returns. When it differs, the pass says nothing about
    a later state."""
    named_scripts = re.findall(r"\bscripts/[\w./-]*\w", steps_text(job))
    scripts = [
        [path, file_state(os.path.join(ROOT, path))[0]]
        for path in sorted({*CHOOSERS, *named_scripts})
        if not os.path.isdir(os.path.join(ROOT, path))
    ]
    whole = [*told[1:4], workflow.get("env"), job, matrix, scripts]
    text = json.dumps(whole, sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def store():
    """The file of the last good states, in the git directory of this worktree."""
    directory = git("rev-parse", "--absolute-git-dir")
    if not directory:
        raise Unreadable("this is no git repository")
    return os.path.join(directory.strip(), "run-gates-good.json")


def only_run(path):
    """The lock beside the file of the states, held while the result is open: two
    runs in one worktree could each write over what the other has found."""
    lock = open(path + ".lock", "a", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise Unreadable("another run is under way in this worktree") from None
    return lock


def recall(path):
    """The last good state of each gate: its `tree`, its `conditions`, the time
    `when` it passed and the merge base `base` that its choice was made from,
    empty for one that ran whole. For a gate that failed where the change did not
    need it, only `failed`, the time. A file that cannot be read holds none."""
    try:
        with open(path, encoding="utf-8") as f:
            states = json.load(f)
    except (OSError, TypeError, ValueError):
        return {}
    forms = ({"failed"}, {"tree", "conditions", "when", "base"})
    if not isinstance(states, dict) or not all(
        isinstance(state, dict)
        and set(state) in forms
        and all(isinstance(v, str) for v in state.values())
        for state in states.values()
    ):
        return {}
    return states


def remember(path, name, state):
    """Replace the gate's state, or drop it when `state` is None."""
    states = recall(path)
    states.pop(name, None)
    if state is not None:
        states[name] = state
    with open(path + ".new", "w", encoding="utf-8") as f:
        json.dump(states, f)
    os.replace(path + ".new", path)


# ----- the time each gate took -----


def times_file():
    """The file of the times, which the worktrees of a repository share."""
    directory = git("rev-parse", "--git-common-dir")
    return os.path.join(ROOT, directory.strip(), "run-gates-times.jsonl") if directory else None


def branch():
    return (git("rev-parse", "--abbrev-ref", "HEAD") or "").strip()


def record(args, begun, seconds, **more):
    """Add a line to the file of the times: for a gate that ended, or for the
    run. No gate fails for it."""
    mode = "all" if args.all else "only" if args.only else "commit" if args.commit else "final"
    line = {
        "start": time.strftime(WHEN, time.localtime(begun)),
        "seconds": round(seconds, 1),
        "mode": mode,
        "branch": branch(),
        "commit": (git("rev-parse", "--short", "HEAD") or "").strip(),
        **more,
    }
    try:
        with open(times_file(), "a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")
    except (OSError, TypeError) as error:
        print(f"  the time is not recorded: {error}")


def print_times(which):
    """Print what each gate took, on this branch or, for `all`, on every one."""
    try:
        with open(times_file(), encoding="utf-8") as f:
            lines = [json.loads(line) for line in f]
    except (OSError, TypeError, ValueError) as error:
        raise Unreadable(f"the times cannot be read: {error}") from error
    lines = [line for line in lines if which == "all" or line["branch"] == branch()]
    taken, runs = {}, []
    for line in lines:
        (taken.setdefault(line["gate"], []) if "gate" in line else runs).append(line["seconds"])
    print(f"{'runs':>5} {'total s':>9} {'longest s':>9}  gate")
    for gate, seconds in sorted(taken.items(), key=lambda item: -sum(item[1])):
        print(f"{len(seconds):5} {sum(seconds):9.0f} {max(seconds):9.0f}  {gate}")
    print(f"{sum(map(len, taken.values())):5} {sum(map(sum, taken.values())):9.0f} {'':9}  sum")
    print(f"{len(runs)} runs of this script took {sum(runs):.0f} s")


# ----- what each gate still needs -----


class Need(typing.NamedTuple):
    """What a gate needs."""

    needed: bool
    scope: dict  # what changed since the state it was last good in
    why: str  # that state, or why there is nothing to run
    since_pass: bool = False  # that state is a pass of this script, not the merge base
    whole: bool = False  # it is to run whole, whatever changed


def needs_of(gates, workflow, scope, merge_base, told, states):
    """What each gate needs: only what changed since it was last good, from the
    pass that `states` holds, or since the merge base, whose scope is `scope`,
    when there is none that counts."""

    @functools.lru_cache(maxsize=None)
    def since(tree):
        paths = between(tree, told.tree)
        return paths, None if paths is None else scope_of(paths, tree)

    @functools.lru_cache(maxsize=None)
    def reaches_back(base):
        """Whether a pass covers all that differs from the merge base, being for
        what differed from an earlier one, or for everything."""
        ancestor = ("merge-base", "--is-ancestor", base, merge_base or "")
        return base == "" or git(*ancestor) is not None

    found = {}
    for name, (job, matrix) in gates.items():
        state = states.get(name, {})
        if "failed" in state:
            why = f"it failed on {state['failed']} and has not passed since"
            found[name] = Need(True, scope, why, whole=True)
            continue
        if not needed(name, job, matrix, scope):
            found[name] = Need(False, scope, "nothing since the merge base reaches it")
            continue
        found[name] = Need(True, scope, "since the merge base")
        if (
            told
            and state
            and reaches_back(state["base"])
            and state["conditions"]
            == conditions_of(seen_by(name, job, told), workflow, job, matrix)
        ):
            paths, later = since(state["tree"])
            if paths is None:
                continue
            passed = f"it passed on {state['when']}"
            if paths and needed(name, job, matrix, later):
                found[name] = Need(True, later, f"since {passed}", since_pass=True)
            else:
                why = f"{passed}, and nothing since reaches it"
                found[name] = Need(False, later, why, since_pass=True)
    return found


def print_by_reason(title, names, needs):
    """The gates, a line for each reason."""
    reasons = {}
    for name in names:
        reasons.setdefault(needs[name].why, []).append(name)
    for why, together in reasons.items():
        print(f"{title}, {why}: {' '.join(together)}")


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
    which.add_argument("--commit", action="store_true")
    parser.add_argument("--skip")
    parser.add_argument("--rerun", action="store_true")
    parser.add_argument("--times", nargs="?", const="branch", choices=("branch", "all"))
    args = parser.parse_args(argv)
    if args.times:
        print_times(args.times)
        return 0

    workflow, gates = load()
    good = store()
    lock = None if args.list else only_run(good)
    # The files first: the choice is for these, and an edit after this is seen.
    start = inputs()
    merge_base = merge_base_of(args.base)
    paths = between(merge_base, start.tree) if start and merge_base else None
    scope = scope_of(paths, merge_base)
    states = recall(good)
    if args.rerun:
        states = {name: state for name, state in states.items() if "failed" in state}
    needs = needs_of(gates, workflow, scope, merge_base, start, states)
    need = {name for name in gates if needs[name].needed}
    run, missing = select(gates, need, args.all, args.only, args.skip)
    later = [name for name in run if args.commit and is_final(name)]
    run = [name for name in run if name not in later]
    if not start:
        print("the inputs cannot be told, so every gate is needed and no pass is remembered")
    elif paths is None:
        print(f"no merge base with {args.base}, so the change needs every gate")
    else:
        print(f"{len(paths)} changed path(s) since the merge base with {args.base}")
    print_by_reason("to run", [g for g in run if g in need], needs)
    if unneeded := [g for g in run if g not in need]:
        print(f"to run whole, not needed: {' '.join(unneeded)}")
    print_by_reason("not needed", [g for g in gates if g not in run + missing + later], needs)
    if later:
        print(f"LEFT FOR THE FINAL RUN: {' '.join(later)}")
    if missing:
        print(f"NEEDED AND LEFT OUT: {' '.join(missing)}")
    if args.list:
        return 0

    logs = args.logs or tempfile.mkdtemp(prefix="oxicrypt-gates-")
    os.makedirs(logs, exist_ok=True)
    print(f"logs: {logs}", flush=True)
    failures, changed = [], []
    moved = False  # whether a gate found other files than the choice was made for

    def is_whole(name):
        return args.all or needs[name].whole or not needs[name].needed

    def look():
        """The inputs now, and whether the files are still those of the choice."""
        nonlocal moved
        toolchain.cache_clear()
        now = inputs() if start else None
        if start and (not now or now[:2] != start[:2]):
            moved = True
        return now

    def settle(name, passed, before, after):
        """Remember how a gate ended that saw `before` when it began and `after`
        when it had ended."""
        before, after, first = (seen_by(name, gates[name][0], i) for i in (before, after, start))
        if not passed:
            failures.append(name)
            # What changed since an earlier pass still needs the gate, so that
            # pass stands. One that ran whole can have failed for another cause,
            # and is then owed whole. Any other is owed since the merge base.
            if is_whole(name) or paths is None:
                remember(good, name, {"failed": time.strftime(WHEN)})
            elif not needs[name].since_pass:
                remember(good, name, None)
        elif not before:
            print("  not remembered: its inputs cannot be told")
        elif after == before:
            # The choice was made for the state at the start, so a pass counts
            # for that one alone. The marks may differ: a file written again.
            if before[:4] == first[:4]:
                conditions = conditions_of(before, workflow, *gates[name])
                state = {"tree": before.tree, "conditions": conditions}
                state["base"] = "" if is_whole(name) or not merge_base else merge_base
                remember(good, name, {**state, "when": time.strftime(WHEN)})
            else:
                print("  not remembered: something changed since the choice was made")
        elif after and after._replace(programs=before.programs) == before:
            print("  not remembered: it changed the toolchain")
        else:
            print("  NOT A PASS: its inputs changed while it ran")
            changed.append(name)

    def note(name, begun, seconds, narrowed=False):
        took[name] = seconds
        result = "failed" if name in failures else "changed" if name in changed else "passed"
        record(args, begun, seconds, gate=name, result=result, narrowed=narrowed)

    # A fuzz target runs for its whole time and starts no build after its first,
    # so each is built in turn and then runs beside whatever follows.
    beside = []
    took, started = {}, time.monotonic()
    for name in (g for g in run if g.startswith("fuzz:")):
        print(f"== {name}: building", flush=True)
        beside.append((look(), Beside(name, workflow, *gates[name], logs)))
    after = look()
    for name in run:
        if name.startswith("fuzz:"):
            continue
        print(f"== {name}", flush=True)
        before = after
        scope_now = needs[name].scope
        narrowed = {} if is_whole(name) else {k: scope_now[k] for k in ("packages", "tests")}
        begun, clock = time.time(), time.monotonic()
        passed = run_gate(name, workflow, *gates[name], logs, narrowed)
        seconds = time.monotonic() - clock
        after = look()
        settle(name, passed, before, after)
        note(name, begun, seconds, narrowed.get("packages", "all") != "all")
    for _, gate in beside:
        gate.join()
    # Once more when all has ended, also for an edit since the last gate began.
    end = look() if beside else after
    for before, gate in beside:
        name = gate.gate[0]
        print("\n".join([f"== {name}", *gate.lines]), flush=True)
        settle(name, gate.passed, before, end)
        note(name, gate.begun, gate.took)
    print("time of each gate:")
    for name in run:
        print(f"  {took[name]:6.0f} s  {name}")
    in_all = time.monotonic() - started
    print(f"  {in_all:6.0f} s  in all, with gates that ran beside each other")
    print(f"{len(run) - len(failures) - len(changed)} of {len(run)} gates run now passed")
    before_now = [g for g in gates if g not in run and needs[g].since_pass and not needs[g].needed]
    counts = {"ran": len(run), "failed": len(failures) + len(changed)}
    counts |= {"owed": len(later) + len(missing), "still_good": len(before_now)}
    record(args, time.time() - in_all, in_all, **counts)
    if before_now:
        print(f"{len(before_now)} passed before, and nothing since reaches them: {' '.join(before_now)}")
    if failures:
        print(f"FAILED: {' '.join(failures)}")
    if changed:
        print(f"NOT A PASS, inputs changed while it ran: {' '.join(changed)}")
    if moved:
        print("NOT A PASS: the files changed during the run, so the gates did not all see the same")
    if not start:
        print("NOT A PASS: the inputs cannot be told, so an edit during the run would not be seen")
    if later:
        print(f"NOT A FULL PASS, left for the final run, without --commit: {' '.join(later)}")
    if missing:
        print(f"NOT A PASS, needed and left out: {' '.join(missing)}")
    if lock:
        lock.close()
    return 1 if failures or changed or moved else 3 if missing or not start else 0


def end_on_signals():
    """Leave by `sys.exit` on these signals, so that `stop_all` runs. One that the
    caller has set to be ignored, as `nohup` does, stays so."""
    for number in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(number) != signal.SIG_IGN:
            signal.signal(number, lambda received, _: sys.exit(128 + received))


if __name__ == "__main__":
    end_on_signals()
    try:
        sys.exit(main(sys.argv[1:]))
    except Unreadable as error:
        print(f"run-gates.py: {error}", file=sys.stderr)
        sys.exit(2)
    finally:
        stop_all()
