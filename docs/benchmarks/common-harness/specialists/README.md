# Version-selectable specialist smoke profiles (derivative launcher)

The [common v2c harness](../README.md) directly selects its public client adapters. This extension takes the next step: run the *realistic specialist* profiles with other compatible wheel versions using one manifest. It is a compatibility and exact-work proof, **not a new full timing comparison**. The historical full reports and raw data remain immutable and replay with their original scripts and locks.

**Observed compatibility:** [actual seven-profile version-swapping demonstration](../../trishul-snmp-0.7.4/specialist-version-smoke/DEMO.md), including 10 first-attempt validated slots and both separately repaired v3 slots, exact older-version proof exclusions and all native exclusions.

## Quick start

From the repository root, Linux CPython 3.12 (venv, pip, three distinct allowed logical CPUs), choose wheels in `specialists/participants.json` and trials/profiles in `specialists/example.json`.

```sh
s=docs/benchmarks/common-harness/specialists
python3 -B bench.py tsnmp specialist "$s/example.json" --wheelhouse /path/to/wheels --fetch \
  --work /new/derivative-run --cpus 0,1,2 --net-snmp-fixture /path/to/locked/extracted/fixture
python3 -B bench.py tsnmp specialist "$s/example.json" --wheelhouse /path/to/wheels \
  --work /new/derivative-run --replay --negative
```

The registry enforces the additive functional-capacity gate: exactly 36 cells, 984 admitted and 984 valid results, with no measured errors. A historically well-accounted error is not a functional PASS. Direct `launch.py` invocation is for reproducing archived measurements only.

The wheelhouse must include the exact local merged-main 0.7.4 fixture wheel, the pinned published participant wheels (can be fetched from official PyPI with `--fetch`), and the optional dependency wheels for v3. To configure the independent ordinary v3 fixture, follow the historical [v3 preparation](../../trishul-snmp-0.7.4/v3/README.md) to obtain the hash-locked extracted Net-SNMP fixture without installing a system service. No fallback fixture, external devices or cloud SNMP targets. If that fixture isn't supplied, v3 is explicitly unsupported for the run. Use distinct new work directories. The launch tool always runs the specialist's **smoke** mode, not a full saturation or endurance profile. No parallel profile launches.

The report exposes a version-selectable T (pure Python Trishul), P (PySNMP package), and independent F (fixed Trishul peer/fixture) for all manager/listener/collector roles. T/P select actual distribution versions and fixed compatible public adapter surfaces; individual specialist paths D/E are prescribed by profile, not substituted when absent. For example, heavy and sparse-wide exercise both PySNMP v1arch dispatcher and v3arch engine against synthetic v2c; listener and collector require the v3arch engine. Native PyO3 does not implement these async/streamed public contracts, so it is classified unsupported, not assigned the T or P adapter. Full native implementation requires a reviewed compatible streaming or application-role adapter, not a version label change.

**New version:** copy a participant row, replace its exact wheel file/metadata/SHA256/source and dependency wheel pins; do not keep the old optional payload hash when changing the archive. Select that participant ID in `example.json`. F is configured separately and does not follow T when T changes. Each derivative rebuilds isolated role venvs, checks exact archive bytes and installed metadata/modules before running and specialist-specific installed payloads during/replay. The original specialist contract expects one interpreter runtime across roles; specify the same interpreter hash or use the launcher interpreter for all. A different backend/ABI/public API is not implied compatible.

## Capability matrix

| Profile | Configurable in derivative | Fixed workload/fixture | Smoke completion proof |
|---|---|---|---|
| Baseline, 500, 32×20 | [Original common numeric v2c runner](../README.md) | Independent stdlib agent | Same public work; both common manifests already measured. |
| Heavy | compatible T, D/E version selection | fixed F wheel, one million *addressable* bindings; smoke GET1/10, two 1,000-row slices, one 5,000-row GETNEXT, two 5,000-row BULKWALKs | Streamed typed/count/order and complete wire/sentinel digest, not a buffered or million-delivered-row claim for smoke. |
| Sparse-wide | compatible T, D/E | fixed F; six numeric ASN.1 types, 32 sparse columns | 736+736+23,064 checked streamed bindings per client; exact lexicographic and terminal cursor proof. |
| Notifications | compatible T, D/E sender, T/E listener | fixed F peer and exact typed event/ACK schedule | actual peer arrival or public callback validation; closed-loop exact INFORM acknowledgment. |
| Mixed collector | compatible T/E | fixed F peer; 2-second smoke windows, 1-second warmups, polling and burst schedule | exact offered vs completed poll and trap rows, socket-role topology retained, not a long-running soak. |
| Ordinary v3 integration | compatible T/E | existing independent, hash-pinned Net-SNMP fixture and optional dependency lock | unchanged ordinary public integration, cold/warm typed answer and packet-class counts; no standalone crypto benchmarking. |
| Responder capacity | compatible T/P responder, separate fixed F poller | count-bound two calls per lane over preloaded/generated 128, 4,096, and 65,536 leaves, c1/8/32 | validated typed replies, exact short capacity fixture/poller role; not timed saturation, not a substitute for the long trial. |

The launcher defaults to the canonical versioned release directory if present; use `--source-root PATH` for any exact relocated copy. Original provenance retains the legacy hosted path at the pinned commit, not a falsely relabeled path.

All rich profile source files are checked against exact Git blob IDs from the public study revisions listed in `sources.json`. If a later source file changes, the launcher rejects it; do not change the pin simply to make a mismatch pass. To support a new public adapter, prepare a separately reviewed derivative routing/identity mapping. Original workload sizes, protocol semantics, mandatory wire/result checks, timing code, typed oracles, resource policies, and smoke schedule are unchanged.

## Evidence and identity boundary

The launcher verifies originals before copying the minimal specialist source set into a fresh work directory. Only documented role routing, wheel-lock handling and derivative identity fields are adjusted by exact-match substitutions. Every before/after string, occurrence count, original SHA256, source commit, config-selected role wheel/payload closure, interpreter receipt and generated code hash is recorded in `stage.json`. A separate `derivative` field binds this together with the transformation template and launcher hashes. Original Git BASE/TREE constants remain true historical constants; derivatives do not pretend to have a different Git source commit or to reproduce historical measured candidate identities. The original tracked files/readable evidence are never copied over or rewritten.

Each trial/profile slot yields its own status and stage ID, exact raw hash if available, actual installed package receipts and sanitized diagnostics. A failed or ineligible slot does not receive a score and isn't silently replaced. Child stdout/stderr supervision retains bounded counts of permitted progress and unexpected lines; a bounded 64 KiB diagnostic excerpt remains private in the local work directory; unknown diagnostic output, timeouts, failure or failed strict replay excludes clean proof. Raw reports use synthetic local traffic. Retain the private work directory for independent byte/replay checks; the final public evidence selects only sanitized proof files. On `--replay`, rebuilt expected transforms/locks and the immutable originals are checked, then the staged specialist's own strict replay validates complete typed wire/result/role resources. Replay uses the wheel archives to recalculate installed payload receipts, not just a version string inside the raw.

These are trusted-wheel, trusted-source tools, not a security sandbox. Keep the run exclusive; guest CPU pinning and hard/soft 1 GiB virtual-address limits follow the existing role resources (v3 fixture and relay share the second core in that specialist's original design). Capacity source originated in a reviewed-local source-only commit, verified byte-identical to its final local reporting commit. The long capacity trial has a quarantined strict resource-proof failure; this derivative uses only the independently accepted count-bound smoke, not the failed full result. No claims about dedicated hardware, field throughput, application availability, or security follow from this compatibility demonstration.
