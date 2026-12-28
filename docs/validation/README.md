# Algorithm testing evidence

This directory publishes the record of oxicrypt's algorithm testing against NIST's **ACVP
demonstration server**.

## What this is, and what it is not

`acvp-demo-evidence.json` lists **every vector set graded with a recorded verdict**, identified by the
**test session ID** and **vector set ID** NIST itself issued, together with the algorithm, mode,
revision, verdict and grading date: **182 vector sets graded.**

A row may also state how the vector set was computed, in two fields that stand together:

| Field | Value |
|---|---|
| `acceleration` | the module's acceleration setting while the set ran, `"off"` or `"on"` |
| `implementations_served` | the names of the accelerated implementations that served a call of the set, such as `["sha-ni"]`; `[]` when none did |

The names are those of [`validated-configuration.toml`](validated-configuration.toml). The harness
takes them from a counter in each implementation, read before and after the set, so an
implementation that is selected and serves no call of a set is not named for it. A row without the
two fields states no setting.

**It is not a certificate.** These results come from NIST's *demonstration* server. That server runs
the same protocol and the same test-vector generators as the certification path, but it issues no
certificate and confers no validation status.

**oxicrypt holds no CAVP algorithm certificate and no FIPS 140-3 module certificate.** Nothing here
should be read as claiming otherwise. The project is targeting validation; it has not been submitted
to a testing laboratory.

## Why the raw transcripts are not published

The harness writes a full transcript for every session. Those transcripts are **not** in this
repository and will not be: every session registration embeds an account access token whose payload
carries personal identifying data in cleartext. The file here is the derived, scrubbed record —
NIST's identifiers and verdicts, and nothing else.

## What these identifiers let a reader do

Being exact about this matters, because the obvious reading is wrong. These rows are **attestable,
not re-queryable by a third party.** ACVP test sessions expire thirty days after creation and most
of these are long past that; session URLs are also scoped to the account that created them, so
another party's demonstration-server credentials reach their own sessions, not these.

What the identifiers give a reader is the ability to put a specific, falsifiable question to NIST or
to a testing laboratory about a named session, and to hold this record against any future
certification submission. That is weaker than "re-run it yourself" and stronger than an unsourced
number.

## What is reproducible from this file, and what is not

A per-case count is recomputed from the retained verdict body where one exists, and **omitted rather
than estimated where it does not**. Two cuts of that limit, because the second is sharper and should
not have to be discovered:

- By vector set: 109 of 182 graded sets carry a reproducible count.
- **By algorithm: only 29 of 60 carry any reproducible count at all**, and the 31 that do not
  include the high-volume symmetric and hash families.

The `summary` block therefore reports what this file proves and nothing more. It does **not** restate
the project's overall test-case total, because that total is not reconstructible from this record.

Note also that the algorithm count here is *distinct ACVP algorithm registrations*, a finer unit than
the algorithm-family count quoted elsewhere in the project. Different units, not competing figures.

## Regenerating this record

To record both settings, grade every vector set under each value on a processor that runs an
accelerated implementation, using one harness binary: `acvp-harness demo-run --acceleration off` and
`--acceleration on`. In a transcript, the event `vector_set_run` carries the setting and the
implementations of each set, with its `tsId` and `vsId`.

After a graded ACVP session, three steps, in order. The first runs outside this repository,
alongside the transcript directory it reads:

```sh
<extractor> <transcripts-dir>                        # rebuild the JSON from raw transcripts
scripts/gen-acvp-evidence-md.py                      # re-render ACVP-EVIDENCE.md from the JSON
scripts/check-acvp-evidence.py                       # validate (also runs in CI)
```

The transcript directory is deliberately **not** in this repository and must never be added to it:
every session registration embeds an account access token whose payload carries personal identifying
data in cleartext. The extractor lives with them, outside this repository, and is the scrub — it
reads those transcripts and emits only
NIST-issued identifiers, verdicts and counts. It refuses to write if anything credential-shaped
survives into its output, and it verifies that refusal against a planted string on every run.

Because the record is derived rather than transcribed, it cannot drift the way a hand-maintained
table does. The extractor is reproducible: re-running it against the same transcripts reproduces the
committed JSON byte for byte.

## Integrity checking

`scripts/check-acvp-evidence.py` runs in CI and does four things.

1. **It re-derives every published figure from the rows.** Every `summary` field except `vector_sets_without_recorded_verdict`, which counts
   sets this file does not list, and the
   top-level `algorithms` list are recomputed from the `sessions` array; any disagreement fails the
   build, and nothing else may appear in `summary`.
2. **It rejects credential- and identity-shaped strings** — JWTs, token and key names, PEM blocks,
   e-mail addresses, POSIX and Windows user paths — against both the raw file *and* every decoded
   string in the parsed document. The second half matters: `\/home\/user` and `eyJ`
   are ordinary JSON escapes that many writers emit by default, and a raw-bytes scan never sees them.
3. **It pins the honesty statements** so the demonstration-server caveat and the no-certificate
   sentence cannot be removed, gutted, or inverted into an affirmative claim.
4. **It checks the two fields of a run**: both or neither, a setting of `off` or `on`, names that
   `validated-configuration.toml` lists, no name twice, and none with the setting off.

Each leak pattern and each rule on a run is exercised against a planted fault on every run, because a guard that has
silently stopped matching reads exactly like a clean file.

The script does not know which algorithm reaches which implementation. The tests of
`tools/doc-guard/src/tests/acvp_evidence.rs` do, from the harness's own table, and they apply two
sets of rules:

- **To every row that has either field, on each test run**: the rules of point 4; the row is of an
  algorithm, mode and revision that the harness registers; every named
  implementation is of an operation that the row's algorithm reaches; and a row with the setting on
  names an implementation of each operation that every test group of its algorithm reaches. A row
  that names fewer than its algorithm can reach passes when the rest depends on the test type, the
  hash function, the parameter set or the direction.
- **To the record as a whole, in a test marked ignored, because the record holds no such runs**: every
  row states its setting; every vector set the harness registers, XMSS aside, has a passing run
  under each setting; and each operation that only some test groups reach is named by a passing run
  with the setting on.

**What this cannot do.** These are consistency and hygiene checks, not attestation. A record whose
rows and summary agree can still be wrong — deleting rows and recomputing the summary produces a
file that passes every check here. No local check can close that gap; only NIST can confirm a
grading, which is why every row carries the identifiers needed to ask.
