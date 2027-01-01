# Trishul-SNMP 0.7.4 release benchmark evidence

This is the canonical release-specific directory. The measured Python candidate is the unreleased 0.7.4 package built from [upstream merged source `fedcf83a`](https://github.com/tosumitdhaka/trishul-snmp/commit/fedcf83afed976cf80379afeb160986eb4b8f92f). It compares public Python APIs from released Trishul versions, an actual Rust-backed Python binding and PySNMP, but **only in verified supported contracts**. The portable [common runner and adapter guide](../common-harness/README.md) is separate from frozen release observations.

All restricted studies used ordinary synthetic localhost work, one logical CPU and hard/soft 1 GiB address-space limits per relevant process. That is an address-space limit, not a physical RAM cgroup or an exclusive CPU guarantee. Compare timings **within** each matched profile and read its controls; guest scheduling, distinct public APIs and instrumentation boundaries matter. No universal network throughput, security, or release claim follows.

## Participants and comparable work

- Python `trishul-snmp` 0.7.2 and 0.7.3 released wheels, exact candidate 0.7.4.
- PySNMP 7.1.38 dispatcher (D) and engine (E): two public paths of **one** implementation wheel, SNMPv2c on the wire in the v2c profiles. The separately recorded version-switch smoke also uses 7.1.37.
- Rust-backed Python `trishul-snmp-rust` 0.2.4 from the real PyO3 wheel: the frozen neutral demo verifies its synchronous integer GET contract; the unsupported async and multi-binding public contracts are not assigned times.
- Fixed independent reference fixtures/peers have their own identities. Version-switch smoke keeps the fixture fixed; it is compatibility evidence, not re-timed comparative performance.

## Evidence directory

| Profile | Where to read and replay | What was actually tested |
|---|---|---|
| Standard v2c | [Baseline study](README.md) | GET1/GET10, concurrent/fleet16 and64, GETBULK25, 200-cell GETNEXT WALK and BULKWALK. T/D/E with exact typed request/response counts. |
| Heavy traversal | [Heavy study](heavy/README.md) | 200 single-column table subtrees / 1 million accessible bindings; each implementation actually completed a million-binding BULKWALK once; separate repeated scaled trials and 500 distinct sequential GETs. Single pass is descriptive. |
| Wide sparse table | [Wide results](wide-table/RESULTS.md) | 32-column ×1,000-row sparse model, 23,064 existing mixed-type cells per full BULKWALK; verified cell/order/termination, smaller GETNEXT/BULK. |
| Notifications | [Trap and INFORM integration](notifications/README.md) | 41,472 verified actual timed receipts /3,456 ACKs. D delivered expected traffic but produced observed unhandled background exceptions; its values are descriptive, not a clean operational arm. |
| Ordinary v3 | [Cold/warm v3](v3/README.md) | Normal authNoPriv/authPriv interoperability, same typed result, cold discovery and steady request counts, fixed independent Net-SNMP fixture. No crypto-primitive performance or security claim. |
| Responder capacity | [Capacity guide](responder-capacity/README.md) and [results](responder-capacity/RESULTS.md) | 48 fresh trials /144 fixed-duration cells, 2,354,064 typed-valid GETs; original **strict resource-evidence FAIL** preserved (one VmHWM reversal, not evidence of a cap breach). 138 cells eligible for post-hoc paired diagnostics after affected-pair exclusions. [Separate 12-cell follow-up](responder-capacity/FOLLOWUP.md) strict PASS, 181,573 replies, never pooled or replacement. Tested configured lanes, not inferred maximum or wire concurrency. |
| Collector | [Short mixed and isolated trials](collector/RESULTS.md) and [continuous 180s pair](collector/sustained/RESULTS-180.md) | Repeated 24×30s windows: 7,200 GETs and1,440 traps delivered, 1 T mixed deadline miss. Separate single continuous T→E 180s each: 3,600 GETs and1,440 traps delivered; T15/E14 completion misses, minute RSS trends descriptive, not leak freedom or capacity. |
| Native BER | [Codec study](codec/README.md) | Separate valid prebuilt encode/decode; 221,184 of each, exact matching bytes and typed values, shared PySNMP codec once; not a public manager or network-path time. |
| Cold start and MIB data | [Startup/MIB report](startup-mib/README.md) | Fresh public import/construct and distinct readiness, scoped cold symbolic data reads/preload/worker-thread and lag controls; unequal representations are diagnostic, not a MIB speedup ratio. |
| Reusable version selection | [Six-participant neutral demo](neutral-comparison/DEMO.md), [specialist version smoke](specialist-version-smoke/DEMO.md) | Actual six public participant paths, exact 500 serial and supported 32×20 GETs with one shared session, p50/p95/throughput in a limited demonstration. Specialist fixed-peer version swap: 12/14 eligible configs verified, 2 older .3 listener/collector proof-counter unavailable, 7 native role exclusions; first v3 staging error retained and corrected only in separate two-slot repair. No performance scores from derivative smoke. |

The exact neutral comparison includes previous versions and the actual Rust-backed wheel. See its table and the [generic configuration guide](../common-harness/README.md) for version/adapter selection, unsupported rows and tested invocation. Earlier source-specific full profiles remain pinned reproducers; the [specialist launcher](../common-harness/specialists/README.md) supports verified version-swapping smoke with a separate fixed fixture and independent derivative provenance, not blanket support or a retimed ranking.

### Default numeric lookup: observed MIB data reads

The separate untimed [default-manager evidence](startup-mib/README.md) instrumented actual default numeric manager construction, UDP open and first successful GET without passing a MIB bundle. It found **zero scoped MIB-artifact reads/open events** at those stages, and exact typed localhost result proof. Seven Python MIB implementation bytecode opens during import were counted separately as code, not data. A known-positive explicit symbolic control found two real catalog sidecar reads and a cold JSON module read on the event-loop thread. This demonstrates the observed default path under the defined instrumentation, **not zero synchronous I/O, zero event-loop blocking, or all-path nonblocking**.

## Historical release context

The immutable upstream [corrected 0.7.2/0.7.3/0.7.4 comparison](https://github.com/tosumitdhaka/trishul-snmp/blob/4d426fc99d573c1148f201db19785652a7331dea/docs/benchmarks-0.7.4-corrected.md), [merged pool64 repeat](https://github.com/tosumitdhaka/trishul-snmp/blob/fedcf83afed976cf80379afeb160986eb4b8f92f/docs/benchmarks-pool64-merged.md), and [prior cross-library history](https://github.com/tosumitdhaka/trishul-snmp/blob/fedcf83afed976cf80379afeb160986eb4b8f92f/docs/benchmarks.md) retain their exact source and environment boundaries. They include adverse 0.7.4/v0.7.2 pool64 signals; do not pool those separate runs or mistake this release candidate for a published release. The earlier superseded audit [before compatibility corrections](https://github.com/tosumitdhaka/trishul-snmp/blob/efdf42406215b02e1a5f3b827e9d75e77866c64d/docs/benchmarks-0.7.4-final.md) is historical provenance only.

## Reproduction and artifacts

For a fresh run choose the profile README and its pinned wheels/fixture/commands. Candidate package assembly uses a clean **upstream** `trishul-snmp` checkout at `fedcf83a`, not this standalone benchmark repository; published wheels are hash checked. New raw outputs use fresh filenames. For offline replay, each profile supplies the actual readable raw/compact evidence, CSVs and manifest hashes, strict replay and negative tests; no elapsed-time equality is expected on new hosts. The owner-only high-resolution capacity raw archives are separately hashed; public compact evidence is sufficient to reproduce the summary/status, not all individual chronology.

[Path migration map](path-migration.json) records original and current names/hash pairs. Immutable raw data, measured source inputs and evidence identity are preserved; path/checkout/doc links were corrected for this standalone layout.

## Neutral v2 audit follow-up (new measurement contract)

The [controlled neutral-v2 study](neutral-v2/README.md), [audit dispositions](neutral-v2/AUDIT-DISPOSITIONS.md), and [reusable v2 runner](../common-harness/v2/README.md) preserve the previous public-return demo and its evidence. Simultaneous per-call process CPU windows are not additive; use whole-batch CPU/completion for overlap. Historical lifetime ru_maxrss is launcher-influenced and not an arm-footprint ranking. The new runner uses separate post-exec memory and direct client/fixture measurements, bounded journal and replay gates.

Actual first functional proof: 17/17 slots, 3,535 exchanges, 3,850 delivered rows, all 51 bounded quiet-barrier receipts zero. Real stock puresnmp uses a distinct values-only/per-exchange contract (4 actual endpoint creations/sources) with no synthetic response OIDs or unlike-topology score. Real synchronous Rust PyO3 BULKWALK uses explicit REP8/NR0 with exact dense/sparse/scaled counts and single source; no async/multi-GET substitution or invented flattened ASN tags. Mixed typed REP25 and separate 4×4 public source-topology proofs are explicit profiles. Native reference fixture independently matched 1,224 valid offline byte vectors and live terminal behavior, not a claim about native client speed.

Fixed controlled follow-up: 84/84 original slots, 364,804 measured GETs plus 45,600 warmups, crossed placements, same-build controls and separately labeled cold first-GET jobs. All adverse results/high-steal flags retained. Deferring Python fixture bookkeeping lowered measured peer CPU but slowed serial500 both placements, and the 32×20 wall direction was sensitive to placement. Direct role measurements do not establish fixture saturation or a universal native-peer speed advantage. See the paired results and exact receipts rather than pooling with earlier studies.

The [audit ledger](neutral-v2/AUDIT-DISPOSITIONS.md) also documents observed public-call occupancy from capacity private intervals, legacy notification receipt-entry verification and asymmetric symbolic preload census boundaries, explicit unsupported or unequal work, and verified optional storage/replay behavior. For fresh collection prefer v2; keep the original reference reproducible.
