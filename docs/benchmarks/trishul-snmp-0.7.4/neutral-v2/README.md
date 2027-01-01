# Neutral v2: SNMP 0.7.4 candidate, controlled loopback results

[Audit dispositions](AUDIT-DISPOSITIONS.md) · [Preregistration](PREREGISTRATION.md) · [Calibration rule](TIMING-CALIBRATION.md) · [Exact wheel pins](wheels.json) · [All measured slots](matched.csv) · [Paired ratios, IQR and ranges](paired.json)

**84/84 original measured slots passed**: 64 counterbalanced workload blocks, 16 independent same-build controls, 4 separately labeled cold first-GET jobs. **364,804 measured and 45,600 warmup GET completions**; no retries, omissions or substituted runs. Additional functional gate: 17/17. Calibration only: 2/2. Fixed 8 repetitions per warm measured group on each placement: 500 serial GETs per batch or 32 tasks × 20 sequential GETs per batch, using one manager and one synthetic loopback responder. Fastest measured warm group was 678.1 ms; 0/80 were shorter than 200 ms. Under the preregistered ≥10% per-role host-steal criterion, 32/80 warm groups were flagged (32 client, 25 fixture; actual nonmissing ranges 0.0–43.6% and 0.0–37.4%). All remain included.

Conditions: **A** candidate 0.7.4 + immediate Python fixture transcript; **B** same candidate + Python deferred transcript; **C** same candidate + compiled Rust deferred fixture; **D** 0.7.3 + Python deferred fixture. The Rust *fixture* is not the PyO3 participant: all timed clients here are the exact Python Trishul wheels. Placement 1 uses client/fixture CPUs 0/1; placement 2 swaps to 1/0. Controller CPU 2. One CPU per measured role; hard/soft AS 1 GiB. This is one host, not a general library capacity result.

## Complete-batch wall time

Medians of four independent blocks per condition and placement, in **ms per complete 500/640-call batch**, not request latency. Ratios below are medians of four matched block ratios (smaller = lower wall for the numerator); the final column is the largest symmetric B/B repeat drift from two independently started adjacent pairs. It is descriptive, not a formal confidence limit.

| Workload | Placement | A/B/C/D ms | B/A | C/B | B/D | B/B drift |
|---|---:|---:|---:|---:|---:|---:|
| async32x20 | 1 | 130.6 / 107.7 / 101.3 / 109.8 | 0.828 | 0.941 | 1.012 | 1.069 |
| async32x20 | 2 | 99.4 / 96.6 / 93.2 / 98.7 | 0.977 | 0.980 | 0.979 | 1.116 |
| sustained-get500 | 1 | 188.6 / 233.3 / 239.0 / 226.4 | 1.280 | 0.935 | 1.128 | 1.113 |
| sustained-get500 | 2 | 132.2 / 192.3 / 96.5 / 131.1 | 1.338 | 0.592 | 1.347 | 1.095 |

**Interpretation:** against immediate bookkeeping, the deferred Python fixture was slower for serial500 on both placements (paired +28.0%/+33.8%), even though its own measured CPU share fell. For 32×20 the paired benefit was placement-dependent (−17.2%/−2.3%; the latter sits inside the observed repeat drift). Comparing *client builds* with the same deferred peer, the candidate was slower on serial500 (+12.8%/+34.7%); its 32×20 direction reversed. Keep the adverse outcomes. These observations do not identify a production code regression cause, prove Python-fixture saturation, or justify switching the default by language.

## Direct process CPU observations

Percentages are process CPU divided by the role's observed wall interval, not host utilization or wire occupancy. Each cell lists medians across four blocks in A/B/C/D order. Client CPU covers the complete owned-output group; fixture CPU brackets that group, excluding deferred validation and quiet checks. Python fixture uses process_time_ns; the single-thread Rust responder uses Linux schedstat. The native proxy is not counted as responder CPU. Both exact windows, per-completion CPU and post-exec role memory are present in the CSV and raw records.

| Workload | Placement | Client CPU %, A/B/C/D | Fixture CPU %, A/B/C/D |
|---|---:|---:|---:|
| async32x20 | 1 | 99.9 / 100.0 / 100.0 / 99.9 | 55.2 / 46.3 / 12.8 / 45.5 |
| async32x20 | 2 | 100.0 / 100.0 / 100.0 / 99.8 | 59.5 / 47.9 / 12.2 / 47.0 |
| sustained-get500 | 1 | 62.8 / 57.5 / 71.5 / 60.3 | 39.9 / 31.8 / 15.8 / 32.0 |
| sustained-get500 | 2 | 66.2 / 60.6 / 85.2 / 66.6 | 43.8 / 33.4 / 15.9 / 35.0 |

[Staged memory by group](memory-groups.json): in both placements, immediate Python gained 0 KiB median fixture high-water during each measured group. Deferred Python gained 1,012/1,004 KiB for serial500 and 1,276/1,276 KiB for 32×20; native gained 600/600 and 772/772 KiB respectively. These are within-process **post-exec VmHWM increments after warmup**, not baseline allocator footprints. Across these four-block groups median client post-group VmHWM was 35,840–36,096 KiB.

Only compare A/B to diagnose **this** fixture bookkeeping choice; both source tracking and event hashing move outside the group. C/B changes the responder implementation, not client language. B/D keeps topology and fixture constant for this workload. No p95/p99, inferred saturation, extrapolated device rate, or global speed winner. Four cold first-GET observations are reported separately in the CSV, never ranked. Heap allocation, socket queue occupancy and simultaneous on-wire packets were not measured.

## Evidence and reproduction

* [Original 17 functional slots](functional-run/complete.json), [functional census](functional-census.json), [strict functional negatives](functional-replay.json).
* [Calibration observations and selected work](calibration-proof.json), [84-slot fixed schedule](fixed-plan.json), [original 84-slot manifest](matched-run/complete.json), [strict measured replay and six actual-record negatives](matched-replay.json).
* [Native binary build identity](native-build.json), [native 1,224-vector byte parity](native-vectors.json), [post-exec vs inherited memory floor](memory-floor.json), [storage/reconstruction](storage.json).
* Offline from common-harness/v2: `python -B gate.py /path/to/neutral-v2`. No wheel installation or live network required. See the adjacent reusable v2 tooling guide for a fresh gated run. Exact candidate wheel must be supplied locally, not inferred from its version.

The historical public-return timer, demo, unsupported count and original capacity quarantine/CSV remain unchanged. The point is reproducible boundary-specific evidence, not a replacement score for those old measurements.
