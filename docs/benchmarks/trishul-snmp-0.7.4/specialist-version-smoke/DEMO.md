# Specialist version-switching compatibility proof

This is an actual bounded, strict public-API **compatibility demonstration**, not a performance ranking or rerun of the full historical timing studies. [Reusable launcher and config](../../common-harness/specialists/README.md).

Two configurations selected independently verified installed wheels with **no version-specific runner edits**:

- Released pair: Trishul Python **0.7.3**, PySNMP **7.1.38**.
- Candidate pair: exact merged-main Trishul Python **0.7.4**, PySNMP **7.1.37**.
- The fixed independent opposite Python role F used the **same 0.7.4 wheel and payload hashes** in both pairs, in a separate clean environment. The ordinary v3 fixture instead used the same independently pinned Net-SNMP fixture and optional dependency closure. The source-only capacity reference is the actual reviewed-local commit `9328dbba5d9880183f5d6ecbccec65aa7fb15bb4`; every original capacity source byte was checked equal to the final reviewed local commit `94c041fa34d756e0ced0e0796067a93005949eef`. The historical full capacity resource-proof failure remains quarantined; the below result uses only the count-bound smoke.

| Specialist profile | Released .3 / .38 | Candidate .4 / .37 |
|---|---|---|
| Heavy streamed manager (million addressable) | PASS: 51,072 delivered, 21,633 exchanges | PASS: identical work |
| Sparse-wide mixed-type streaming | PASS: 73,608 delivered, 5,070 requests | PASS: identical work |
| Notification sender | PASS: 84 offers received, 18 INFORM ACKs | PASS: identical work |
| Notification listener | Not admitted for this proof: missing required public queue-drop counter | PASS: 56 offered/delivered, 12 INFORM ACKs |
| Collector | Not admitted for this proof: same missing counter | PASS: 2 workers, 80 timed polls, 16 timed traps |
| Ordinary v3 integration | PASS after staging repair: 4 fresh workers, 16 checked replies incl primers, 20 wire exchanges | PASS after staging repair: identical counts |
| Responder-role capacity short smoke | PASS: 36 cells, 984/984 valid admitted replies | PASS: identical work |

Heavy and wide checks validate streamed rows, signed typed value/OID/order, complete subtree termination and independently observed request shapes, not materialized or sampled rows mislabeled as streaming. Heavy actually delivers 17,024 checked bindings per manager (T, D, E), plus warmups against the million-addressable fixture; wide delivers 24,536 per manager across the exact three sparse/large cases. Notification counts above exclude separate checked warmups. Collector uses its 2-second isolated/mixed smoke and separate warmup, not a sustained collector trial. Each capacity worker is a **responder** T or P; its separate fixed F poller is the shared workload. Its count-bounded two calls per lane are not saturation or the failed full-capacity evidence.

Every verified case passes the independently stamped original specialist replay. Each process used the original profile's constrained-role setup (1 GiB hard/soft address-space cap, observed thread affinity and negative mapping proof; separate client/peer/controller in v2c profiles, and original v3 two-CPU fixture/relay topology). No claim of dedicated hardware or deployment throughput follows. Raw clocks are retained for audit, not used to compare speed between the two configurations (both package versions changed).

### All original attempts retained

The first exact launcher freeze `51b361ee1ec227410b5d82c91e2883b4aa8ed6b1538add24ab9a39bcc214afc2` recorded **all 21 slots**, with 10 verified, 7 native-role exclusions and 4 failed. The two released listener/collector failures occurred when the frozen proof asked for `SnmpNotificationListener.udp_queue_drops`, absent in that released version. This is a missing mandatory resource/drop proof capability, not evidence that notifications or collection generally fail. No zero counter was invented. Both v3 slots also failed in the launcher before network traffic because the source inventory omitted the already-existing `v3/manifest.json`. They are **harness-staging defects**, not library failures. [All first-attempt statuses](first-attempt/results.json) · [failure reasons and bounded diagnostic hashes](failure-reasons.json).

A narrowly reviewed source-inventory amendment added only that exact historical manifest blob `f1890678dfa9b8258dfa1aeed044c3122118ecbc` and a separate two-v3-slot config. Freeze `c65497866c2e0c5b1faef76d3b03b152f7ca0dd59c5a8eb15ddcaf8f6f67656d`. Both targeted v3 slots then passed once, without changing any public adapter/workload/oracle code. [Actual v3 repair outcomes](v3-repair/results.json). First failures are retained; results are not pooled or retroactively relabeled. The overall applicable evidence has 12 verified profile/config cells out of 14 attempted non-native combinations, and two unavailable older-version proof contracts.

The Rust-backed Python binary was genuinely verified for synchronous closed-loop GETs in the [neutral comparison](../neutral-comparison/DEMO.md). It cannot be substituted for the async/streamed/specialist responder, listener, collector or v3 paths without explicitly reviewed matching API contracts. Its seven specialist slots were intentionally rejected with no scores.

### Reproduce and independently audit

From this release evidence directory, with the precise wheels in the [specialist participant lock](../../common-harness/specialists/participants.json):

```sh
python3 -B check_release.py --wheelhouse /path/to/wheels
```

This uses stdlib-only offline replay plus exact archive inspection; it does not install packages, open a socket or start the fixture. It rebuilds the original launcher input from its preserved freeze and original source inventory, reconstructs the historical compressed capacity archives byte-for-byte from readable JSONL, verifies staged transformation/source/wheel/payload identities and invokes the original specialist proof replayers. It independently rejects 24 actual identity/cap corruptions (20 original verified cells, 4 corrected v3 cells). Four first-attempt failure statuses are expected, not ignored. The corrected v3-only proof must have both slots successful.

The public raw files and transformation manifests are retained under each attempted slot. The gzip capacity raw is represented once as readable lossless JSONL; the exact original compressed SHA is in the results receipt and recovered by the checker. Private traceback excerpts stay private, with only exact relevant public attribute or staging error and diagnostic hash summarized. Previous version-specific benchmark source and raw data were not modified.
