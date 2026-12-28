# Power-up self-test performance

Measured figures for how long each entry point spends on its power-up
self-tests before the module becomes operational. The entry points are
`oxi_init` in the C library, the ACVP harness and the `oxi` command-line tool.
Each runs two groups, in this order:

- **The integrity group** (`oxicrypt_integrity::KATS`): the ML-DSA-87
  signature-verification CAST, the SHA-256 CAST, and the integrity test itself,
  an ML-DSA-87 verification over the signed extent of the artifact.
- **The algorithm self-tests**: the known-answer tests of every approved
  algorithm crate the entry point links.

The two are measured differently, because the integrity test only passes inside
a signed artifact and a benchmark binary is not one.

As with [`entropy-performance.md`](entropy-performance.md), read the qualifiers
beside each figure, not only the figure.

## Reference platform

| | |
|---|---|
| CPU | AMD Ryzen 7 4800H, 8 vCPU exposed to the guest, reporting 2899.532 MHz |
| Virtualization | **KVM guest**, clocksource `kvm-clock`; `tsc_known_freq` and `tsc_scale` present |
| Frequency control | **Not recorded.** The guest exposes no `cpufreq` interface, so governor and boost state are unknown, and host-side frequency and load are not visible from the guest at all. |
| Machine state | Not controlled; no other benchmark or build ran during the measurements, and each was held on one processor with `taskset -c 3` |
| OS | Ubuntu 26.04.1 LTS, kernel 7.0.0-56-generic |
| Toolchain | rustc 1.97.1 (2026-07-14), criterion 0.5.1, hyperfine 2.0.0, release profile |
| Build | default features; no `parallel` |

> **Keep the virtualization and frequency rows when copying this table.** These
> figures characterise this VM. Self-tests are ordinary compute, so a KVM guest
> is less distorting here than for the entropy source, but the unrecorded
> frequency behaviour still applies, and nothing here is a figure for any
> operational environment.

## Algorithm self-tests

```sh
cargo bench -p oxicrypt-bench --bench power_up
```

The `power_up` benchmark compiles each entry point's own power-up list, so it
times the set that entry point runs. Criterion point estimate and 95%
confidence interval, 10 samples each:

| Entry point | Algorithm self-tests |
|---|---|
| `oxi_init` (C library) | **219.73 ms** (215.63–225.35) |
| ACVP harness | **218.86 ms** (216.37–222.24) |
| `oxi` | **8.2931 ms** (8.1781–8.3910) |

`oxi_init` and the harness link every approved algorithm crate. `oxi` links
only what its subcommands use: SHA, HMAC, AES, the DRBG, SHAKE, ML-DSA and
ML-KEM.

Per crate, in the order the harness runs them:

| Crate | Time | Crate | Time |
|---|---|---|---|
| `sha` | 34.841 µs (34.729–35.038) | `rsa` | 18.947 ms (18.817–19.162) |
| `xof` | 25.819 µs (25.779–25.860) | `ecdh` | 2.7395 ms (2.7118–2.7667) |
| `hmac` | 19.212 µs (19.126–19.300) | `tls-kdf` | 13.685 µs (13.592–13.805) |
| `kdf` | 1.1369 ms (1.1272–1.1532) | `dh` | 30.819 ms (30.698–30.956) |
| `aes` | 1.7601 ms (1.7527–1.7681) | `ml-kem` | 474.57 µs (467.62–485.11) |
| `cmac` | 26.097 µs (25.934–26.277) | `ml-dsa` | 4.1740 ms (4.1115–4.2344) |
| `drbg` | 1.6864 ms (1.6753–1.6974) | `slh-dsa` | **145.84 ms** (144.03–148.26) |
| `ecdsa` | 6.6820 ms (6.6084–6.7767) | `lms` | 743.32 µs (739.71–749.00) |
| `eddsa` | 1.0597 ms (1.0536–1.0702) | `xmss` | 2.2890 ms (2.2742–2.3018) |

**SLH-DSA is about two thirds of the full set**, then finite-field DH and RSA.
The full set is about 220 ms; without those three it would be under 25 ms.

**These are warm, back-to-back figures.** Each iteration re-runs a set whose
code and tables are already in cache. An entry point runs its set once, cold,
in a new process.

## Integrity group

Measured on a signed `oxi`, as whole-process wall-clock time, because the
integrity test runs once per process and only a signed artifact passes it.

Wall clock as hyperfine reports it, 500 runs each:

| Command | What it runs | Median | Mean ± σ |
|---|---|---|---|
| `oxi` (no arguments) | process start, usage message, exit; no module initialisation | 1.754 ms | 1.782 ± 0.131 ms |
| `oxi --integrity` | full power-up: integrity group, then algorithm self-tests | 35.456 ms | 35.677 ± 1.038 ms |
| `oxi selftest --quiet` | full power-up, then every power-up self-test again except the image check, and the entropy source's on-demand test | 51.053 ms | 51.855 ± 4.105 ms |

`oxi selftest` re-runs the whole power-up list, the two integrity CASTs
included, and reports the image check's verdict from process start rather than
running it again. It also runs the entropy source's on-demand health test,
which is no part of power-up. The differences of the medians:

- **Power-up in total: 33.702 ms**, `oxi --integrity` less the
  no-initialisation baseline.
- **Algorithm self-tests, the two integrity CASTs and the entropy source's
  on-demand test, in the same process: 15.597 ms**, `oxi selftest --quiet` less
  `oxi --integrity`.
- **Integrity group (the two CASTs and the image check): about 25.4 ms**, the
  total less the criterion figure for `oxi`'s algorithm self-tests (8.29 ms).
- **Image check alone: between 18.1 ms and 25.4 ms.** The lower figure is the
  total less the whole of the re-run, which includes the entropy source's test
  and so takes too much away. The upper figure is the group, which includes the
  two CASTs.

**The extent it was measured on: 3,432,292 bytes in 940 entries**, 98.12% of
the 3,497,828 bytes the loader maps, from a 7,601,400-byte release `oxi`.
`oxicrypt-integrity-sign --show` prints the same breakdown for any signed
artifact. The integrity test reads every byte of the extent, and the ML-DSA-87
verification hashes all of it as part of the signed message, so its time grows
with the extent. The C library and the ACVP harness have extents of their own
and are not covered by this figure.

These subtractions are estimates, not direct measurements. They assume the rest
of `oxi --integrity` (reading the slot to print the extent, four lines of
output) is negligible against 34 ms, and the group estimate mixes a
whole-process figure with a warm in-process one.

**Run-to-run variation is a few percent.** A second
500-run measurement on the same guest gave a total of 33.352 ms (1.0% lower)
and a re-run of 15.224 ms (2.4% lower). Taken from that run, the group is
25.1 ms and the lower figure for the image check 18.1 ms, so read the group as
about 25 ms.

### Reproducing the integrity figures

With a scratch key generated outside the tree, as
[`integrity-signing.md`](integrity-signing.md) describes:

```sh
cargo build --release -p oxicrypt-integrity-sign
./target/release/oxicrypt-integrity-sign --keygen /tmp/oxi-bench-keys
OXICRYPT_INTEGRITY_VERIFY_KEY=/tmp/oxi-bench-keys/integrity-verify.pub \
  cargo build --release -p oxicrypt-cli
./target/release/oxicrypt-integrity-sign --sign \
  --key /tmp/oxi-bench-keys/integrity-signing.key target/release/oxi
./target/release/oxi --integrity    # must report "integrity: passed"
hyperfine -N --warmup 20 --runs 500 -i --export-json power-up.json \
  'target/release/oxi' 'target/release/oxi --integrity' \
  'target/release/oxi selftest --quiet'
jq -r '.results[]
  | (if (.command | test(" --integrity$| selftest --quiet$")) then 0 else 2 end) as $want
  | if all(.measurements[]; .exit_code == $want) then . else error("\(.command): an exit code is not \($want)") end
  | .summary.time_wall_clock as $t
  | [.command, $t.median * 1e3, $t.mean * 1e3, $t.stddev * 1e3, $t.count] | @tsv' \
  power-up.json
```

`-i` is needed because `oxi` with no arguments prints its usage and exits 2.
It applies to every command, so hyperfine would also time a failed
`--integrity` or `selftest` run without complaint. The `jq` step is the check:
it exits non-zero unless every run of the baseline exited 2 and every run of
the other two exited 0.

## Per entry point

| Entry point | Algorithm self-tests (warm) | Integrity group | Measured end to end |
|---|---|---|---|
| `oxi` | 8.29 ms | about 25 ms, on a 3.4 MB extent | **33.70 ms** |
| `oxi_init` (C library) | 219.73 ms | not measured; depends on the library's extent | no |
| ACVP harness | 218.86 ms | not measured; depends on the harness's extent | no |

## What these figures do not cover

- **Any operational environment.** Every number here is from a KVM guest.
- **The integrity group in the C library and the ACVP harness**, whose
  extents differ from `oxi`'s.
- **The cold, first-in-process cost of the algorithm self-tests** for
  `oxi_init` and the harness. Only `oxi` has a whole-process measurement.
- **A processor without the accelerated instructions.** Accelerated SHA-256,
  four-way Keccak, AES and GHASH code is compiled into every
  build and is part of the validated configuration. The module's acceleration
  setting, off by default, selects it with `Acceleration::On` or `oxi_init_accel(profile, 1)`.
  An implementation serves only after its own self-test has passed at power-up,
  and that self-test runs whatever the setting is: over four SHAKE128
  computations, one SHA-256 message of three blocks, or an AES-256-GCM
  encryption and decryption of 64 bytes, with one AES-256 block in each
  direction for the AES block function. The `sha` and `aes` figures, and every
  total they are part of, include these self-tests, portable and accelerated:
  the processor measured has SHA-NI, AVX2, AES-NI and PCLMULQDQ. Where one is
  absent, the self-test of its implementation does not run that code. The
  setting changes no other self-test: all run with it off.
- **Non-default builds.** The feature `parallel` is off, matching the
  validation-target configuration. It affects algorithms these self-tests
  exercise, SLH-DSA among them, and is not measured here.
- **The module's state machine**, which is a few atomic operations.
- **The entropy source's start-up health tests**, which run when a pipeline
  starts rather than at module power-up. Their figure is in
  [`entropy-performance.md`](entropy-performance.md#start-up-health-test-time).
