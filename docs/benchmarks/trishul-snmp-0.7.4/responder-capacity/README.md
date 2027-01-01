# Responder capacity under fixed local resources

**Recorded run: strict full replay FAILED** on one Linux VmHWM reversal. [Post-hoc diagnostic and its exclusions](RESULTS.md) · [All 144 status rows](summary.csv) · [Uncompressed public evidence](full.json). No full-schedule capacity claim. A [separate predeclared follow-up](FOLLOWUP.md) passed strict replay; its results are not pooled with or substituted into the failed study.

Measures the end-to-end service rate of two **SNMPv2c GET responders** driven by **one identical installed Trishul V2cManager**. All traffic is ordinary read-only work on IPv4 loopback. There are no remote targets, discovery, traps, security tests, or encode/decode microbenchmarks.

## Workload

See [manifest.json](manifest.json) for the portable contract. The arms are Trishul V2cResponder with its public source hook, and PySNMP's engine with GetCommandResponder and its registered read_variables instrumentation. Only the registered synthetic integer subtree is served by the measured adapters. The dispatcher is not a like-for-like public responder. These are **not stock full MIB-tree/VACM workloads**, and the Python/native syntax-object conversion costs are included.

* Preloaded: independently constructed dictionaries of all 128, 4,096 or 65,536 full OID/typed-value pairs, resident before warmup. Generated: the same accessible leaves/values, generated on demand without building those dictionaries. Do not combine these modes or describe accessible rows as rows all fetched.
* One warmed client socket; one integer per GET, identical validated value and OID rule, timeout 2 s and zero retries. Levels 1, 8 and 32 are bounded numbers of closed-loop lanes. Each follows a fixed strided key sequence. A faster participant can admit more requests in a fixed time: **the offer policy and accessible data match, not the completed totals of a fixed-duration run**.
* Five seconds of admissions per cell. Stop admitting at the deadline, finish all already admitted requests, and count valid replies divided by the complete elapsed interval including drain and in-loop checking. Per-request wall latency is measured around the public GET call, not until the caller finishes value validation. Timeout, SNMP failure, invalid value/type and other library failures do not count as useful completions. All warmup and boundary probes are excluded.
* A new responder and poller process per arm, table size and data mode. The same three concurrency levels share those processes (reverse the levels in the second block); startup is separately measured from first library import through construction/UDP readiness, after local RECORD checks, not OS process launch or empty machine cache. Memory is Linux current RSS / process-lifetime high-water RSS in KiB; the hard **and** soft 1 GiB bound is address space, not a physical RAM reservation.
* Two CPU-swapped placements. TP/ PT and then PT/ TP provide both orders and two same-build observations for every arm and placement. Same-build repeats are descriptive drift checks, not adjacent same-arm controls for both arms: the middle pair is adjacent in each placement, the outer pair is separated by the other arm. A matched cell can also have other table/concurrency windows between its two arm passes. These are not confidence intervals. The controller limits itself before launching any peers. All worker threads are pinned to one logical CPU per process with a pre-exec kernel cap, regular guard checks and an ENOMEM negative-control mapping. The fixed peer uses a distinct guest-reported core, not guaranteed isolation at the physical host. CPU steal ticks are noisy host-level counters, not CPU isolation.

## Reproduce

From this directory, use the parent profile's pinned [prepare.py](../prepare.py) and [wheels.lock](../wheels.lock) to create separate T and P environments. Replace T_PYTHON and P_PYTHON below with their absolute interpreter paths. Requires Linux, /proc, three allowed cores, and at least ~13 minutes for measured admissions alone. Output is write-once. The optional journal directory must already exist and be empty.

```sh
python3 run.py --trishul "$T_PYTHON" --pysnmp "$P_PYTHON" --smoke --output new-smoke.jsonl.gz
python3 replay.py new-smoke.jsonl.gz --public new-smoke.json --csv new-smoke.csv
python3 run.py --trishul "$T_PYTHON" --pysnmp "$P_PYTHON" --output new-full.jsonl.gz
python3 replay.py new-full.jsonl.gz --public new-full.json --csv new-full.csv
python3 replay.py new-full.json --csv compact-replay.csv
python3 test_replay.py
```

Raw compressed JSONL begins with the stamped contract/host and ends with a trial count and content checksum. The per-lane samples are [start offset ns, GET duration ns, outcome]. Each lane also records a SHA-256 receipt over returned checked ordinal/OID suffix/type/value tuples; replay independently regenerates the key stream and checks every valid receipt, per-process guards and wheel identities before creating CSV. The smoke path uses a small fixed request count per lane; its timings are **not performance evidence**.

Do not attribute a plateau to the server alone: the fixed single-core poller, localhost transport, validation and host scheduling are all in the path. No capacity beyond the tested points or extrapolation to multi-core, WAN devices or real MIB instrumentation is implied.

The large raw gzip logs stay private. The committed public projection retains per-lane admitted counts, failed ordinal/status pairs, typed receipts, actual boundary checks, and valid-latency histograms (power-of-two bins split to preserve exact nearest-rank p50/p95 as singleton nanoseconds). Public replay regenerates the CSV including exact order statistics, checksums and work counts; individual raw chronology is not reconstructable from those histograms. The projection is accepted only if raw and compact independent replays produce identical CSV rows.

Replay independently bounds each RSS, virtual size and process high-water observation against 1 GiB, and checks monotonic cumulative CPU and both peak series per process. It does not assume values from separate kernel reads are atomic.


### Inspect the original failed study

`python3 replay.py full.json` **must fail** on the original nonmonotone per-process high-water check. The separate archival diagnostic recognizes only the exact original observation and verifies all other gates without adjusting the raw. It leaves the three resource-rejected cells and all three opposite-arm matched cells without a comparable rate or p95 score.

```sh
python3 quarantine.py full.json --csv new-quarantine.csv
python3 quarantine_report.py full.json --output new-quarantine.md
python3 test_quarantine.py
```

The reference private raw SHA-256 is `8b83fad116653b665a7c929ae11fca5ea0520b4a7c7480ea96408b4948ca6bc3`. Access to the private file is not needed to regenerate the public status ledger.

### Reproduce the separate follow-up

The separate [manifest](followup-manifest.json) fixes the original swapped guest placement and preloaded table size. Three distinct allowed guest cores numbered 0,1,2 are required for this exact placement. Use fresh outputs; the original files and strict criteria are not changed.

```sh
python3 followup_run.py --trishul "$T_PYTHON" --pysnmp "$P_PYTHON" --cpus 0,1,2 --output new-followup.jsonl.gz
python3 followup_replay.py new-followup.jsonl.gz --public new-followup.json --csv new-followup.csv
python3 followup_report.py new-followup.json --output new-followup.md
```
