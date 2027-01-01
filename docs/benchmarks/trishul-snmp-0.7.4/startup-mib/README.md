# Fresh Python startup/RSS and symbolic MIB asyncio diagnostics

**Startup:** median fresh usable public import + local construction (sum of three measured phase intervals) took T 50.678 / 50.084 ms, D 58.739 / 62.270 ms and E 156.270 / 166.903 ms. D's root import and local constructor were quicker than T's, and its combined p95 was lower on placement 1 (74.593 vs 84.473 ms). Launch and ready milestones were mixed and do different work. Ready process peak RSS medians: T 20.25 / 20.25, D 23.10 / 23.10, E 27.96 / 27.96 MiB. These aren't a cold first-packet estimate.

**Actual symbolic MIB loading is synchronous in the measured cold loop path:** T had two successful sidecar reads during catalog construction, then one successful synthetic module read inside cold lookup. P catalog construction had no scoped successful read, then one synthetic module plus four standard support successful reads on the loop during cold lookup. Offloading shifted these scoped lookup reads to a worker thread (T one, P five), not onto the event loop. Explicit preload read all eight fixture modules on the loop for both; P had four additional support reads. Preloaded lookup had zero scoped successful reads in these probes, not a general zero-blocking claim.

**Offload is not a guaranteed latency fix on one logical CPU:** median maximum heartbeat lateness during cold synchronous lookup was T 4.879 / 5.324 ms and P 50.167 / 60.854 ms; the worker-thread probe measured T 4.628 / 5.290 ms and P 31.534 / 45.272 ms. The separately instrumented controls distinguished ordinary event-loop blocking from awaited sleep in observed probes (positive ~25–29 ms, negative ~1–1.5 ms). In placement 2 one positive-control worker per arm produced no qualifying callback; that is N/A, not zero delay. Results are diagnostic for unequal compiled-artifact representations and support/view work, not a T/P MIB speedup. Scoped I/O counts and these heartbeat observations do not prove universal nonblocking behavior.

<!-- tables:start -->
Startup: 168 fresh short processes, 672 timed phases, 2027-01-01T11:26:47+00:00 to 2027-01-01T11:27:45+00:00 UTC. MIB: 24 independent fresh processes, 36,864 hot verified symbolic lookups, 144 separate instrumented heartbeat probes, 2027-01-01T11:27:45+00:00 to 2027-01-01T11:28:05+00:00 UTC.

### Fresh startup wall time

Cells show placement 1 / placement 2; milliseconds. p50 and nearest-rank p95 are across independent comparison processes, not repeated calls in one warm process. The ready row does different API work (Trishul opens a UDP client; PySNMP creates its first numeric target while its dispatcher can still configure transport lazily). No packets are sent. Do not treat this row or the API-root import as equivalent feature work.

| Phase | T p50 | D p50 | E p50 | T p95 | D p95 | E p95 |
|---|---|---|---|---|---|---|
| launch | 106.831 / 111.105 | 105.147 / 113.907 | 102.499 / 105.824 | 174.350 / 165.219 | 135.854 / 145.839 | 148.107 / 168.536 |
| root_import | 0.508 / 0.509 | 0.211 / 0.227 | 0.226 / 0.216 | 0.994 / 1.413 | 0.356 / 0.524 | 0.637 / 1.728 |
| api_import | 50.004 / 49.325 | 58.478 / 61.894 | 57.533 / 58.408 | 83.990 / 63.034 | 74.401 / 78.356 | 83.243 / 113.262 |
| construct | 0.043 / 0.041 | 0.025 / 0.025 | 94.795 / 107.384 | 0.146 / 0.162 | 0.135 / 0.038 | 124.281 / 134.120 |
| ready | 5.513 / 5.115 | 5.419 / 5.971 | 5.263 / 5.752 | 10.841 / 9.109 | 11.095 / 8.483 | 7.904 / 10.574 |
| import_construct_total | 50.678 / 50.084 | 58.739 / 62.270 | 156.270 / 166.903 | 84.473 / 63.941 | 74.593 / 78.614 | 203.014 / 245.155 |

### Startup process CPU and high-water RSS

| Phase | T CPU p50 | D CPU p50 | E CPU p50 | T CPU p95 | D CPU p95 | E CPU p95 |
|---|---|---|---|---|---|---|
| root_import | 0.507 / 0.508 | 0.211 / 0.226 | 0.225 / 0.216 | 0.994 / 1.413 | 0.357 / 0.524 | 0.637 / 1.728 |
| api_import | 50.001 / 49.216 | 58.463 / 61.707 | 57.530 / 58.410 | 83.991 / 63.035 | 74.392 / 78.347 | 75.559 / 108.654 |
| construct | 0.043 / 0.042 | 0.025 / 0.025 | 94.785 / 107.173 | 0.148 / 0.163 | 0.136 / 0.039 | 124.282 / 131.575 |
| ready | 5.515 / 5.115 | 5.420 / 5.972 | 5.264 / 5.754 | 10.843 / 9.111 | 11.096 / 8.485 | 7.905 / 10.576 |
| import_construct_total | 50.697 / 49.975 | 58.723 / 62.083 | 156.262 / 165.031 | 84.474 / 63.943 | 74.584 / 78.604 | 195.789 / 240.068 |

Independent worker median high-water RSS (MiB), no claimed additive per-phase allocation.

| Boundary | T RSS | D RSS | E RSS |
|---|---|---|---|
| baseline | 18.25 / 18.25 | 18.25 / 18.25 | 18.25 / 18.25 |
| root_import | 18.37 / 18.37 | 18.37 / 18.37 | 18.37 / 18.38 |
| api_import | 19.37 / 19.37 | 22.10 / 22.10 | 22.37 / 22.38 |
| construct | 19.50 / 19.37 | 22.10 / 22.10 | 27.75 / 27.74 |
| ready | 20.25 / 20.25 | 23.10 / 23.10 | 27.96 / 27.96 |

| Phase | T same-build wall max | D same-build wall max | E same-build wall max |
|---|---|---|---|
| launch | 1.73 / 1.93 | 1.65 / 1.31 | 1.19 / 1.39 |
| root_import | 1.63 / 4.06 | 1.36 / 1.19 | 1.04 / 2.12 |
| api_import | 1.16 / 1.69 | 2.11 / 1.41 | 1.15 / 1.48 |
| construct | 1.04 / 2.75 | 1.12 / 1.10 | 1.07 / 1.43 |
| ready | 2.70 / 1.37 | 1.15 / 1.02 | 1.22 / 1.22 |
| import_construct_total | 1.16 / 1.71 | 2.11 / 1.41 | 1.07 / 1.45 |

### Symbolic MIB phase diagnostics

Each cell gives placement 1 / 2. Times in ms for single cold/preload stages and median per-message normalized hot batches. Single-observation stages also show independent-process ranges, not invented per-worker cold-tail percentiles. Logical scalar OIDs match, but compiled JSON vs executable PySNMP modules, sidecar/support-module loading, symbol/view construction and namespace setup differ. These rows are diagnostic measurements, **not matched speedup ratios**.

| Phase | T wall | T CPU | P wall | P CPU |
|---|---|---|---|---|
| setup | 16.910 [14.602–18.840] / 24.590 [15.154–37.819] | 16.922 [14.603–18.843] / 24.592 [15.156–37.814] | 0.401 [0.388–0.778] / 0.817 [0.462–1.556] | 0.400 [0.388–0.779] / 0.814 [0.461–1.556] |
| first | 4.040 [3.509–5.450] / 4.993 [3.989–9.676] | 4.042 [3.511–5.455] / 4.997 [3.991–9.680] | 37.236 [29.196–40.692] / 54.125 [43.354–72.028] | 37.238 [29.199–40.695] / 54.118 [43.356–71.930] |
| steady | 0.00267 (p95 0.00998) / 0.00267 (p95 0.01636) | 0.00267 (p95 0.01003) / 0.00267 (p95 0.01669) | 0.01773 (p95 0.02601) / 0.01730 (p95 0.05415) | 0.01776 (p95 0.02636) / 0.01733 (p95 0.05425) |
| preload_setup | 17.876 [13.952–19.810] / 19.560 [16.542–23.983] | 17.879 [13.956–19.814] / 19.564 [16.546–23.987] | 0.244 [0.236–0.366] / 0.523 [0.240–0.557] | 0.245 [0.236–0.369] / 0.525 [0.240–0.558] |
| preload | 38.284 [34.162–45.389] / 44.969 [40.006–54.112] | 38.287 [34.166–45.385] / 44.974 [40.011–54.104] | 70.078 [61.251–79.729] / 85.154 [68.029–107.071] | 70.081 [61.158–79.703] / 85.151 [68.030–107.076] |
| preloaded_first | 0.025 [0.022–0.164] / 0.025 [0.024–0.027] | 0.025 [0.022–0.165] / 0.025 [0.024–0.026] | 0.085 [0.075–0.180] / 0.089 [0.087–0.190] | 0.085 [0.075–0.182] / 0.090 [0.087–0.192] |
| preloaded_steady | 0.00273 (p95 0.00865) / 0.00264 (p95 0.01451) | 0.00273 (p95 0.00868) / 0.00264 (p95 0.01452) | 0.01748 (p95 0.03952) / 0.02031 (p95 0.05349) | 0.01745 (p95 0.03959) / 0.02036 (p95 0.05338) |

### Independent heartbeat and successful-read census

These separately instrumented probes run in a warm interpreter with **fresh MIB catalog instances** where stated. A 1 ms scheduled heartbeat measures lateness while the operation runs; no callback due during a very short interval is reported as N/A, not zero lag. Positive control blocks the loop with a deliberate 25 ms sleep; negative control awaits a 25 ms async sleep. Worker-thread lookup is awaited with no concurrent use of that catalog. Read counts refer only to the documented instrumented scope.

| Arm | Probe | P1 lag med ms | P1 loop reads | P1 worker reads | P2 lag med ms | P2 loop reads | P2 worker reads |
|---|---|---|---|---|---|---|---|
| T | positive_control | 25.035 (4/4 probes) | 0–0 | 0–0 | 29.394 (3/4 probes) | 0–0 | 0–0 |
| T | negative_control | 1.198 (4/4 probes) | 0–0 | 0–0 | 1.506 (4/4 probes) | 0–0 | 0–0 |
| T | cold_sync | 4.879 (4/4 probes) | 1–1 | 0–0 | 5.324 (4/4 probes) | 1–1 | 0–0 |
| T | preload | 46.928 (4/4 probes) | 8–8 | 0–0 | 34.877 (4/4 probes) | 8–8 | 0–0 |
| T | preloaded_lookup | N/A | 0–0 | 0–0 | N/A | 0–0 | 0–0 |
| T | cold_thread | 4.628 (4/4 probes) | 0–0 | 1–1 | 5.290 (4/4 probes) | 0–0 | 1–1 |
| P | positive_control | 25.135 (4/4 probes) | 0–0 | 0–0 | 25.230 (3/4 probes) | 0–0 | 0–0 |
| P | negative_control | 1.263 (4/4 probes) | 0–0 | 0–0 | 1.411 (4/4 probes) | 0–0 | 0–0 |
| P | cold_sync | 50.167 (4/4 probes) | 5–5 | 0–0 | 60.854 (4/4 probes) | 5–5 | 0–0 |
| P | preload | 80.508 (4/4 probes) | 12–12 | 0–0 | 115.553 (4/4 probes) | 12–12 | 0–0 |
| P | preloaded_lookup | 0.163 (2/4 probes) | 0–0 | 0–0 | 0.679 (1/4 probes) | 0–0 | 0–0 |
| P | cold_thread | 31.534 (4/4 probes) | 0–0 | 5–5 | 45.272 (4/4 probes) | 0–0 | 5–5 |

| Arm | Initial peak RSS MiB | After cold first | After preload | After census |
|---|---|---|---|---|
| T | 18.25 / 18.25 | 20.22 / 20.22 | 21.97 / 21.97 | 26.72 / 26.72 |
| P | 18.25 / 18.25 | 25.03 / 25.03 | 27.36 / 27.35 | 36.11 / 35.98 |

startup, placement 1, client CPU 0: guest steal 8.7–41.4%.

startup, placement 2, client CPU 1: guest steal 5.0–44.2%.

mib, placement 1, client CPU 0: guest steal 14.0–32.5%.

mib, placement 2, client CPU 1: guest steal 24.2–44.9%.
<!-- tables:end -->

## Identities and scope

T = Trishul Python 0.7.4, exact merged main [fedcf83](https://github.com/tosumitdhaka/trishul-snmp/commit/fedcf83afed976cf80379afeb160986eb4b8f92f); D = PySNMP 7.1.38 v1arch asyncio community dispatcher; E = PySNMP 7.1.38 v3arch asyncio full engine. P denotes the shared PySNMP symbolic MIB builder/view code (not two duplicate MIB arms). Same [locked wheel closure](../wheels.lock) and clean installed-package verification as previous benchmarks. This profile complements, and does not replace, the earlier [cold startup and first local GET study](../README.md#fresh-process-costs). That study includes actual first request/response and is not pooled with these measurements.

Fresh Linux worker processes each receive singleton logical CPU affinity and **hard and soft RLIMIT_AS = 1,073,741,824 bytes before exec**, proven at start and end, including observed worker threads and rejection of an extra inaccessible 1 GiB anonymous mapping. The controller has its own logical CPU; client CPU swaps between placements. This is a per-process address-space cap, not a cgroup physical RSS or exclusive physical core. Observed Linux ru_maxrss is high-water RSS in KiB; report uses MiB. Process clock deltas are retained as measured, not converted into utilization percentages. No packets are sent, no actual devices/network/MIB downloads are used. The synthetic fixture is local files rather than a separately running server. Exact host and guest steal deltas are in raw records.

## Fresh startup

The short public startup profile begins with the same standard-library harness and event loop present. Parent wall launch to "ready to import" includes process exec, Python/stdlib harness initialization and cap checks. Separate fresh-process boundaries:

- Root package import: import the top-level package only (not a usable manager or engine).
- Usable public API import: access Trishul's lazy V2cManager export; PySNMP imports chosen asyncio HLAPI module.
- Local public construction: create V2cManager with numeric loopback target, or dispatcher / engine + auth + applicable context. No real devices or external sockets involved.
- Ready: explicitly open Trishul manager UDP client against the loopback address without sending; PySNMP creates its first numeric UDP target but can bind/configure transport lazily at first real operation. The two ready milestones are **not identical**; no first-GET or network RTT is claimed here.
- Import+construct total in this profile sums the three measured component boundaries; unlike an elapsed launch-through-GET timing, it excludes ready/first exchange and intermediate accounting.

Capture process high-water RSS immediately before and after each boundary, before final teardown/package hashing. CPU and wall measured separately. OS filesystem/page caches stay as observed and are not flushed; “cold” means fresh interpreter and package state, not a cold machine cache. The startup profile uses 24 balanced T/D/E triples per placement (all six order permutations four times) and two same-arm pairs per arm per placement, 168 fresh processes. p50 and nearest-rank p95 are descriptive across 24 independent comparison workers per arm/placement; controls show actual same-build variation. Do not interpret the different import/constructor feature scopes as equal work or root-package-only timings as ready-to-poll latency.

## Symbolic lookup and blocking census

The [fixture generator](fixture.py) writes two equivalent logical symbol sets, 8 synthetic MIBs × 256 integer scalar definitions = 2,048 numeric scalar OIDs per artifact representation, under documentation enterprise 32473. Both resolve the same qualified symbol and .0 instance OID. Trishul receives synthetic schema-compatible JSON IR 1.1 modules plus manifest and OID index. The module JSON uses the producer marker required by the installed validator; the fixtures are generated here, not claimed to have been produced by a real MIB compiler. PySNMP receives ordinary generated Python MIB-builder modules using its shipped standard support MIB classes. The Python artifact is deliberately compact generated source, not a real over-the-wire MIB or the exact same bytes/representation as JSON. Bytes and hashes for every generated file are verified; file generation and hash verification precede all clocks, so filesystem cache is not a controlled cold disk. PySNMP may synchronously load shipped support MIBs/execute module code too. **These are representation- and setup-specific diagnostics; do not claim a matched T/P MIB speedup.**

Numeric polling from earlier studies used numeric OIDs and intentionally avoided the symbolic MIB path where supported. Numeric manager requests without a Trishul bundle do not request that bundle's lazy module lookup. PySNMP also has API-specific internal MIB work even when response enrichment is disabled, as documented in the earlier reports. A numeric fast path is not proof of symbolic no-I/O or asyncio nonblocking behavior.

1. In a fresh process after importing symbolic APIs, create a lazy catalog/builder/view and time the first qualified symbolic resolve. Resolve 32 symbols in the already loaded module repeatedly, 4 excluded warmup batches and 24 measured batches; each operation constructs the public symbolic input as required by that API. Validate exact instance OIDs.
2. Create a new catalog/builder in the now-warm interpreter, explicitly preload all 2,048 scalar definitions (Trishul public bundle modules property materializes lazy pending modules; PySNMP load_modules plus view indexing), measure preload and first post-preload resolution, then warmed batches. Complete module counts verified. The fresh catalog still runs in a warm interpreter/filesystem cache.
3. Separately, after uninstrumented latency measurements, install a scoped I/O census and test fresh catalog instances with a bounded 1 ms event-loop heartbeat. Compare first cold lookup run synchronously on the event loop, explicit whole preload on the loop, first lookup after preload, and first cold lookup awaited with Python's asyncio.to_thread. A known deliberate 25 ms synchronous sleep and 25 ms awaited async sleep are positive/negative heartbeat controls. Each timed probe is separate; the worker thread owns that lookup for its duration, the main loop does not use/mutate the catalog concurrently. Catalog initialization before each probe is separately counted. A heartbeat callback measures lateness relative to its scheduled 1 ms deadline; skipped deadlines are counted, no unbounded catch-up backlog, and an operation without a qualifying observed callback is **N/A**, not evidence of zero blocking. The raw scheduled_callbacks field counts observed callbacks whose scheduled deadlines fell inside the probe, not all potential heartbeats. Host scheduling and one-CPU contention may also delay heartbeat callbacks; compare controls rather than assuming every delay is library I/O.

### What the census counts

Trishul's installed loader uses Path.read_bytes to read JSON (successful returns counted, also scope Path.read_text if used). PySNMP's installed MIB builder uses DirMibSource / ZipMibSource _get_data (successful returns counted), then can execute source via runpy.run_path; successful relevant runpy module executions tracked separately. A Python audit hook records relevant open events including module execution/import mechanisms; those are observed **open events**, not asserted successful read syscalls or unique module reads. Source read counts, execution counts and open-event counts must not be added together. Relevant successful read wrappers count actual high-level returned file/module data, not OS page faults, stat/listdir operations, every low-level kernel read, unrelated Python imports outside the synthetic/shipped MIB paths, or hidden extension/library activity. A zero only means none in that instrumented scope. Thread identities are correlated with the event-loop thread and sanitized as loop or worker-N; actual host thread IDs and paths are not published. Census wrappers run in these diagnostic phases only, not native lookup latency batches; their overhead is part of the observed instrumented diagnostic and not a production microbenchmark.

**Safe usage note:** synchronous lazy load/preload can consume event-loop time; preloading needed definitions before entering a latency-sensitive loop moves that work out of the path. [Python 3.12 asyncio.to_thread documentation](https://docs.python.org/3.12/library/asyncio-task.html#asyncio.to_thread) provides a standard awaitable way to run blocking synchronous code on another thread. The measured offload performs a single catalog lookup with exclusive ownership and waits for completion. If applying this to a complete warm-up, construct/load/resolve within one worker-thread operation before handing off exclusive access; do not mutate a shared bundle or PySNMP MIB builder concurrently. We have not established thread safety for concurrent access. One CPU, GIL-held JSON/Python compilation and resolver work may still delay the loop despite file reads running off the loop thread. No guarantee of zero event-loop latency.

The MIB cohort uses four balanced T/P pairs and one same-arm pair per arm per placement, 24 fresh workers. Cold single observations report median and ranges across independent comparison workers, not artificial single-worker p95. Hot batch-normalized p50/p95 are separate and exclude verification. All phase clocks and census counts retained. The [versioned workload contract](workloads.json) defines the scope and units.

### Separate untimed observation: default numeric first GET (no bundle)

A fresh installed Trishul 0.7.4 public V2cManager with its **bundle argument omitted** used one real benign IPv4 loopback GET against a separately capped fixed V2cResponder. It returned the one expected INTEGER (42017 at `1.3.6.1.4.1.32473.7.1.0`), success status/index; the responder handled one request. Client, responder and controller each proved their singleton CPU mask and hard/soft 1 GiB address-space limit, including ENOMEM guard. This is a functional census, **not another timing benchmark or a PySNMP comparison**.

| Phase | Successful scoped MIB-artifact reads | Scoped MIB-artifact audit-open events | Python MIB implementation code audit-open events |
|---|---:|---:|---:|
| Usable public manager API import | 0 | 0 | 7 |
| Default manager construction | 0 | 0 | 0 |
| UDP open | 0 | 0 | 0 |
| First actual numeric GET | 0 | 0 | 0 |
| Positive control: explicit lazy bundle catalog setup | 2 | 2 | 0 |
| Positive control: first qualified symbolic lookup | 1 | 1 | 0 |

All three positive-control successful reads occurred on the event-loop thread: manifest and OID-index sidecars, then the matching generated module JSON. The exact symbolic result matched its known instance OID. The seven import-stage events were Python implementation bytecode opens under the installed `trishul_snmp/mib` package, **not compiled MIB artifact reads**. This separate census wraps actual successful Path.read_bytes/read_text returns for the synthetic fixture and observed MIB-like file suffixes; Python audit opens are reported separately, and unknown file names/paths are sanitized. It is not a syscall tracer, all-file-access census, or evidence that numeric polling universally performs no synchronous code, no imports, or no blocking. It shows no scoped compiled MIB artifact reads in this default numeric request, in this exact fresh installed environment, with working known-positive instrumentation.

The separate [probe](numeric_probe.py), [raw untimed evidence](numeric-default-probe.json) and [checksum manifest](numeric-probe.sha256.json) leave all three timed datasets unchanged. After preparing the baseline environment using the variables in the reproduction section below, use a new output path:

```bash
python3 "$diag/numeric_probe.py" --trishul "$work/env/T/bin/python" --output "$work/numeric-default-probe.json"
```

Verify the frozen observation offline with `python3 startup-mib/verify_numeric_probe.py` and `python3 startup-mib/test_numeric_probe.py`. Fresh imports and scoped counts may differ by environment; the known-positive control and actual typed reply should still succeed.

## Reproduce and audit

Prepare exact locked wheels from the [baseline entry point](../README.md#reproduce-or-audit). Run the short startup and MIB profiles sequentially on three allowed Linux logical CPUs:

```bash
bench="$PWD/docs/benchmarks/trishul-snmp-0.7.4"
diag="$bench/startup-mib"
work="$(mktemp -d)"
git clone --no-checkout https://github.com/tosumitdhaka/trishul-snmp.git "$work/source"
git -C "$work/source" checkout --detach fedcf83afed976cf80379afeb160986eb4b8f92f
python3 "$bench/prepare.py" "$work/source" "$work/env"
for p in startup mib; do
  python3 "$diag/run.py" --profile "$p" --smoke --trishul "$work/env/T/bin/python" \
    --pysnmp "$work/env/P/bin/python" --output "$work/$p-smoke.json"
  python3 "$diag/run.py" --profile "$p" --trishul "$work/env/T/bin/python" \
    --pysnmp "$work/env/P/bin/python" --output "$work/$p.json"
done
```

No network needed during the measured profiles; no synthetic assets need downloading. Runner refuses overwriting and keeps an attempt ledger locally if a gate fails. [Startup raw](startup.json), [MIB raw](mib.json), [startup CSV](startup.csv), [MIB CSV](mib.csv), separate [startup preflight](startup-smoke.json) and [MIB preflight](mib-smoke.json), and [exact artifact hashes](evidence.sha256.json) are portable plain text.

```bash
python3 startup-mib/replay.py --reference
python3 startup-mib/report_tables.py --check
python3 startup-mib/test_replay.py
```

Offline replay (stdlib only) checks the exact source and package payload identities, caps, schedules, deterministic fixture hashes and lookup results, read-thread/census boundaries, heartbeat calculations, and regenerated CSV/report. A new run may have different scheduling, filesystem and latency observations.
