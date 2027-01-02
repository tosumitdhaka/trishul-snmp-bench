# Guarded Python SMI workload source

The worker, fixture generator, locks, protocol, host/control/staging code,
and original MIT attribution are an extraction
from the Python [Trishul SMI v0.6.4 release source](https://github.com/tosumitdhaka/trishul-smi/tree/2c4f9300b0988e82ea4588f586a1fb54e428399e/benchmarks/ci),
Copyright (c) 2026 GhaatakJi. The [retained MIT notice](../../../LICENSES/trishul-snmp-MIT.txt) is byte-identical to the source license; see [NOTICE](../../../NOTICE.md). The original Python SMI runner, not the
shared harness, produced [the qualified v0.6.4 benchmark](https://github.com/tosumitdhaka/trishul-smi/actions/runs/53296063877).
This extraction does not claim that the shared harness has reproduced its
result. Mechanical dictionary-literal/string/style edits align with shared
lint rules; the incumbent host gates, sample schedule, process lifecycle,
release resolver and paired statistical functions are reused, not replaced.
The launcher now verifies the actual called workflow commit independently
of the canonical caller checkout and records both identities.

* `protocol.py`: nine fixed panels, 96 primary and 12 descriptive A0/A1/B
  triplets, real16 cold-strict single-call active baseline control.
* `python_worker.py`: public installed API; cold versus source-present
  warm versus source-absent offline with a private arm/mode native cache.
  Checks real source fingerprints, status, dependencies, module and
  manifest/OID index semantics, then reports native CPU/wall and worker RSS.
  Formatter operations count formats, not targets. Compile operations
  count requested targets, not outputs or dependencies.
* `fixtures.py` and `inputs.lock.json`: identical deterministic synthetic
  bytes, immutable real16 target and source-archive identities, and wheel
  hashes. No vendor corpus or third-party package payload is copied here.
* `runtime.lock` and `build.lock`: fixed common dependency and build
  constraints from that release comparison.

## Opt-in reusable workflow (not yet calibrated)

The dedicated `.github/workflows/guarded-smi-bench.yml` is an opt-in
Python SMI release-comparison entry point for a reviewed future shadow pilot.
**Keep the incumbent Python SMI #107 workflow authoritative until that
pilot has passed independent exact-source, full-corpus and hosted gates.**
No shared hosted measurement is claimed here. It does not replace the
ordinary protocol-1 harness or add Rust timing to the Python cohort.

Only the public canonical `tosumitdhaka/trishul-smi` caller on main, from
its `.github/workflows/benchmark.yml`, may perform a guarded comparison
after workflow dispatch, push or schedule. The caller pins the shared
workflow to the approved **full commit SHA**; GitHub's actual
[`job.workflow_repository` and `job.workflow_sha`](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts)
identify the called definition and select the controller checkout. The
workflow fails closed if that context is unavailable or malformed, rather
than checking out a mutable default branch. A second verification checks
the exact SHA and clean controller path before staging. The caller
repository's `GITHUB_SHA` is distinct from the controller SHA.

Future approved caller (placeholder, not a published reference):

```yaml
jobs:
  guarded-shadow:
    permissions:
      contents: read
    uses: tosumitdhaka/trishul-snmp-bench/.github/workflows/guarded-smi-bench.yml@<reviewed-full-commit-sha>
    with:
      profile: full
      candidate: v0.6.4
      baseline: v0.6.3
```

Runner and protocol remain fixed: free public `ubuntu-24.04` x64,
CPython 3.12.16, two physically distinct visible CPU cores and an enforced
2-CPU/8-GiB service leaf, no paid or self-hosted runner. The controller stages
pinned sources and locked wheelhouse as data. Only the canonical release
metadata step receives a read-only token; isolated source builds, fixture
proof, child workers and numerical replay receive no token. The service
runs as an unprivileged account with networking disabled and retains
the incumbent cgroup, process, deadline, active A/A and per-block gates.
This is a trusted reviewed-product workflow, not proof against an
intentionally dishonest product that manipulates its own result. VM
exclusivity remains unproven; HOLD means HOLD, no retry to green.

Full retains the original nine panels, 108 A0/A1/B triplets (96 primary,
12 descriptive), 28 primary CPU/wall/RSS gates, five idle observations and
24 real16 single-call baseline children. Smoke has 12 descriptive triplets;
it cannot certify release performance. Changed compile targets or semantic
outputs are not equal work.

`python3 -I -B suites/smi/guarded/replay.py EXTRACTED_ARTIFACT_DIRECTORY --historical`
independently recomputes the published panel numbers from ordered raw
samples/events and the original paired-statistics functions, checks
recorded host controls, correctness/identity commitments and terminal
status, and fails closed on missing or altered evidence. It does not
execute either product, rerun benchmarks, authenticate the artifact, or
convert historical HOLD into PASS. Historical mode explicitly labels
`provenance_bound: false` even if the recorded numbers and terminal
match. The new live workflow requires `--live --profile PROFILE` with
trusted caller/job/runner context: before timing the runner-owned report
captures source-stage provenance, independently hashed actual wheel/sdist
build receipts, and correctness evidence. The trusted controller verifies
the prepared manifest and records its exact hash and derived provenance
commitment in `expected.json` outside all unprivileged service writable
paths. Live replay independently reconstructs this expectation, checks
current workflow identity and all expected provenance against the
recorded summary, and fails closed on missing or changed commitments.
A recorded controller PASS is provisional until this gate succeeds; the
workflow renders its PASS headline only after successful live replay. Compare the artifact checksum with
the original run record before replay. Near-threshold rounded host
observations may be conservatively held. The inherited host/controller,
reference resolver, automatic policy and composition/render
modules were verified against the pinned release with normalized AST
equality (only dictionary-literal syntax normalized). Worker, fixture
materializer and all three locks are byte-identical. New code is limited
to called-workflow identity, launcher/provenance wiring, and offline replay. Real archived incumbent receipts
were replayed during development (no fresh timing); the new shared hosted
workflow still needs its own qualified pilot.

The original offline tests are retained with only wrapper-path/style
adaptations. Run them separately:

```sh
bash -n suites/smi/guarded/run.sh
python3 -I -B -m unittest discover -s suites/smi/guarded -p 'test_*.py'
```
