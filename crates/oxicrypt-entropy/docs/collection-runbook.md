# Raw-data collection runbook

Operator guide for the off-boundary `collect` binary. The binary captures
SP 800-90B raw and restart datasets for one operational environment (OE) per
invocation, writes them under a per-OE directory layout with versioned
metadata sidecars and a top-level sha256 manifest, and is resumable via a
content-hash checkpoint.

> **Off-boundary tooling.** `collect` is built behind the default-off
> `collection` feature and is **outside** the cryptographic boundary. The
> default and library build graphs carry none of it, and the crate's
> `RawCollector` stays crate-private. Build it explicitly:
>
> ```sh
> cargo build -p oxicrypt-entropy --features collection --release
> ```
>
> Collection runs on **bare metal** only — VM-collected jitter is
> methodologically contested and taints the evidence package.

## One command per dataset type

A single `collect` invocation produces **both** dataset types for an OE,
across **both** boundaries. There is one command to remember per OE; the
dataset types it emits are:

| Dataset type | File | Count | Notes |
|--------------|------|-------|-------|
| Raw          | `raw.bin`     | 1,000,000 samples | Streamed, one byte per sample; certification posture (a mid-run health trip invalidates and signals re-collect). |
| Restart      | `restart.bin` | 1000 × 1000 samples | A **fresh source instance per restart round**, each re-running startup health gating. |

```sh
# Collect raw + restart, lower + upper boundary, for one OE:
collect --oe-id <oe-id> --datasets-dir <dir>
```

Preview the plan without touching the noise source or the checkpoint:

```sh
collect --oe-id <oe-id> --datasets-dir <dir> --dry-run
```

## Layout produced

```text
<dir>/<oe-id>/<timer>/<boundary>/
  raw.bin          1,000,000 one-byte samples
  restart.bin      1000 x 1000 one-byte samples (fresh source per round)
  metadata.json    versioned sidecar (the vendored schema's fields and
                   restart_total; records sample_count, timer, measured
                   counter frequency (always null: the tool does not
                   measure it), the OE id in the CPU model field, OS, and
                   health-trip annotations, the first 4096 of a capture;
                   trips in restart rounds are not recorded)
<dir>/manifest.sha256          sha256 of every dataset file (one per line)
<dir>/collection-session.json  resumable content-hash checkpoint
```

Two directories are always emitted per OE, `lower` and `upper`, meant for a
tight-loop capture and a normal-operation capture. The tool collects both in
the same way, so neither is a lower bound on the other (#156).

## Characterization capture (`--characterization N`)

The per-OE independence and periodicity evidence (`maxwell independence`,
`maxwell periodicity`) wants **one long uninterrupted stream** rather than the
1M raw / restart-matrix layout. `--characterization N` captures, per boundary,
a single contiguous run of `N` one-byte samples:

```sh
# One contiguous N-sample capture per boundary (both boundaries), e.g. N = 10M:
collect --oe-id <oe-id> --datasets-dir <char-dir> --characterization 10000000
```

| Dataset type     | File                  | Count | Notes |
|------------------|-----------------------|-------|-------|
| Characterization | `characterization.bin`| `N` samples | Single contiguous run under the characterization posture: the health battery runs live and **annotates** RCT/APT trips into `metadata.json` (at most one per sample, the first 4096), but never drops a sample or stitches the run. Prefer a trip-free run for the evidence package; re-collect if trips are annotated. |

The sidecar is the same versioned `metadata.json`, marked
`"characterization": true`; its `sample_count` equals the bytes in
`characterization.bin`. The trip annotations use the tool's default claim
(H = 1, α = 2⁻³⁰) — they are informational; the credited entropy claim is
**assessment-derived** downstream by `maxwell`, which takes its own `--claim`.

> **Use a dedicated `--datasets-dir` for a characterization capture.** Both a
> characterization run and a certification run write `metadata.json` into the
> `<oe>/<timer>/<boundary>/` directory, so they must not share one. The
> resume checkpoint keys characterization and certification on distinct
> content hashes, but the sidecar filename is shared — keep the captures in
> separate dataset trees.

Downstream analysis (per boundary), the ISC-120 recipe:

```sh
maxwell independence <char-dir>/<oe>/<timer>/<boundary>/characterization.bin 4 \
  --claim 0.5 --metadata <char-dir>/<oe>/<timer>/<boundary>/metadata.json
maxwell periodicity  <char-dir>/<oe>/<timer>/<boundary>/characterization.bin
```

## Resuming an interrupted collection

Collection is **resumable**. Every completed boundary dataset is recorded in
`collection-session.json` by a **content hash** of its specification (OE,
timer, boundary, counts or characterization length, claim, α, and a
descriptor-format tag). A characterization capture with health trips is not
recorded. Re-running the exact same command:

- **skips** any boundary whose content hash is already recorded — no source
  is rebuilt and no file is rewritten for it. A characterization capture is
  skipped only when its file also has the requested length;
- **collects** any boundary whose spec is not recorded (a different count or
  claim hashes differently).

So an interrupted run is resumed simply by issuing the same command again —
already-completed datasets are skipped, and collection continues from the
first incomplete one. The checkpoint is rewritten each time a dataset is
recorded, after that dataset's files are written.

A recorded hash stays in the file when a later run with another claim writes
over the same boundary's files. Going back to the earlier claim then skips the
boundary, although its files are the later run's. Going back to an earlier
characterization length collects again, because the file's length differs.

## Verifying the manifest

```sh
# From the datasets dir, re-verify every checksum:
sha256sum -c manifest.sha256
```

The manifest is rewritten after each boundary completes, so it always
reflects the files currently on disk.
