# Sustained mixed collector (bounded, configurable)

[Measured 180-second T→E pair](RESULTS-180.md) · [Raw evidence](full-180-te.json) · [CSV](full-180-te.csv)

This complementary experiment uses one uninterrupted, already-open worker/peer pair during each **180–300-second** measured mixed window, rather than repeating the [original 30-second study](../RESULTS.md). It deliberately remains a bounded localhost workload, not a production endurance/soak claim. The original collector files, manifest, results and its one missed T polling deadline are unchanged.

## Workload and resource contract

[Portable manifest](workload.json) defines this profile. Every trial has one 1-second mixed warm-up, then one sustained mixed phase without a session restart or evidence-buffer reset during that phase. Ten concrete GETs/s are serially scheduled against independently validated numeric OIDs and exact INTEGER replies, while an independent peer sends a four-trap burst at 200 ms of each second. For 180 s that means **1,800 GETs and 720 traps per arm**; for 300 s, **3,000 and 1,200**. Bounded, retries disabled, localhost only. The same typed value, request shape, notification fields and counter semantics as the original apply. No intentional overload, device traffic, crypto or standalone codec measurements.

T uses the public manager and async notification listener on two sockets; E uses the public v3arch GET and NotificationReceiver with a shared engine/UDP socket (wire protocol is v2c). D's dispatcher-only integration remains unsupported. Original peer, worker, clock, validation, wheel hashes, isolated HOME and distinct single-CPU, 1 GiB soft/hard RLIMIT_AS checks all carry over.

The adapter verifies the original collector source files against the exact hashes recorded in the original full study, then copies their bytes to a fresh temporary directory. It regenerates **only a staged workload manifest** for the selected duration, order and mixed-only phase. The original source modules execute unmodified, without modifying candidate APIs or injecting code into the package. The adapter and generated manifest are stamped in the new raw evidence. The adapter itself is the controller and receives the original controller's kernel limit proofs; no auxiliary controller is running concurrently. No repository originals are overwritten.

Choose `TE` or `ET` ahead of time for one same-placement descriptive matched pair, or `swapped` for two pairs (TE, then ET on swapped worker/peer cores). There is no same-build noise control in this profile. A single pair does not disentangle run order, host variation and architecture differences. Do not interpret it as a tail SLA or use it in place of the original study's isolated controls, swapped placements and same-build controls. Even a five-minute run cannot establish long-run stable memory or absence of leaks.

## Reproduce

Linux, Python 3.12, the [locked installed wheels from parent preparation](../../README.md), three allowed distinct physical cores' logical CPUs (or distinct logical guest CPUs if physical topology is not exposed). Schedule tests serially, with no competing benchmark or build jobs. Set `ENV` to the directory containing the locked T/P virtualenvs and wheels. From the parent study directory:

```sh
python -B collector/sustained/sustain.py run --trishul "$ENV/T/bin/python" \
  --pysnmp "$ENV/P/bin/python" --wheels "$ENV/wheels" \
  --cpus 0,1,2 --seconds 2 --order TE --output /tmp/sustained-smoke.json
python -B collector/sustained/sustain.py replay /tmp/sustained-smoke.json
SUSTAINED_EVIDENCE=/tmp/sustained-smoke.json python -B -m unittest discover \
  -s collector/sustained -p test_sustain.py

python -B collector/sustained/sustain.py run --trishul "$ENV/T/bin/python" \
  --pysnmp "$ENV/P/bin/python" --wheels "$ENV/wheels" \
  --cpus 0,1,2 --seconds 180 --order TE --output /tmp/sustained-180.json
python -B collector/sustained/sustain.py replay /tmp/sustained-180.json \
  --csv /tmp/sustained-180.csv
```

Use CPUs permitted on your host. `--seconds` is constrained to 180..300 for a sustained run or exactly 2 for smoke; arbitrary rates and targets are not exposed. The default is intentionally not a long run; duration and order must be provided. 180s TE takes just over six minutes; `swapped` about twelve. The output and attempt journal must not exist yet. Strict validation fails rather than quietly averaging lost, duplicate or incorrectly typed data. Keep partial attempts; never count an unsuccessful run as successful or silently replace it. Deadline misses alone do not invalidate a completed typed request and are reported.

Replay needs only the checked-in source files and Python standard library, not the wheels or a network. Run `python -B collector/sustained/check_payload.py` from the parent study folder to verify the recorded artifact hashes and exact regeneration of both CSV and results Markdown. It first runs the original exact evidence validator against an independently reconstructed ephemeral workload manifest, then adds minute blocks. CSV "whole" rows contain full-window totals, p50/p95, elapsed, process CPU, sampled RSS and lifetime peak, steal and available public drop counters. Each "scheduled-minute" row groups records by their **scheduled** request/burst slot (60-second blocks, including any shorter last block), computes p50/p95 public GET wall/process CPU, dispatch lateness, trap sender/receiver latency and independent offer jitter. Actual completion and receipt counts within that clock bucket are separate from eventually completed/delivered scheduled cohorts. Counts after the bucket and deadline misses remain visible. Full-window process CPU and lifetime max/steal are not minute-resolved; blank minute columns mean not measured, not zero. Poll process CPU includes concurrent event-loop work in the public-call interval; not request-exclusive CPU.

Fixed 1-second RSS readings and their actual sample timestamps are preserved. Adjacent minute summaries share the boundary sample; each block reports start/end/max/delta and largest sampling lag. RSS includes retained observation buffers and prepared input objects. None of the time-window RSS values establish a leak, absence of a leak, or memory capacity. End-to-end trap delay is send-start to callback/receive boundary, not time to UDP send return. All exact typed receipts are checked; a public T-only drop counter is null for E, not invented zero.

The 2-second smoke executes exactly the same real APIs, staging, controller/peer proof and replay as the configured sustained profile at short duration; it is functional evidence, not a sustained performance result.
