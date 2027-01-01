# One 180-second mixed pair (descriptive)

One predeclared T→E comparison; 2027-01-01T12:01:58+00:00 to 2027-01-01T12:08:03+00:00.
Each worker opened once and completed a one-second mixed warm-up before one uninterrupted measured 180-second window. One distinct CPU per worker, fixed independent fixture and controller, each ≤1 GiB address space. Both used the same CPU placement; there was no swapped or same-build control in this separate run. The four-trap-per-second workload is intentionally moderate.

## Full measured window

| Measure | T | E |
|---|---:|---:|
| GETs scheduled | 1,800 | 1,800 |
| Peer GETs received/replied | 1,800 | 1,800 |
| Typed successful public GETs | 1,800 | 1,800 |
| Completed within clock window | 1,800 | 1,800 |
| Completion deadline misses | 15 | 14 |
| Dispatch slot misses | 12 | 13 |
| Traps scheduled | 720 | 720 |
| Traps sent | 720 | 720 |
| Typed public traps delivered | 720 | 720 |
| Traps delivered within clock window | 720 | 720 |
| Traps missing | 0 | 0 |
| Duplicate traps | 0 | 0 |
| Out-of-order traps | 0 | 0 |
| T public drop counter | 0 | N/A |
| T UDP queue drops | 0 | N/A |
| Poll wall p50 (µs) | 1,420.1 | 4,473.7 |
| Poll wall p95 (µs) | 4,704.3 | 16,104.9 |
| Poll process CPU p50 (µs) | 741.6 | 3,592.1 |
| Poll process CPU p95 (µs) | 2,983.6 | 13,614.7 |
| Poll dispatch lateness p95 (µs) | 2,541.0 | 2,979.8 |
| Trap delivery p50 (µs) | 1,214.3 | 6,341.3 |
| Trap delivery p95 (µs) | 4,941.8 | 18,874.2 |
| Trap offer lateness p95 (µs) | 2,452.6 | 2,382.3 |
| Trap delivery windows intersecting a poll | 648 | 672 |
| Observed elapsed (ms) | 179,998.7 | 180,001.3 |
| Whole process CPU (ms) | 3,808.5 | 11,775.4 |
| Current RSS start (KiB) | 24,408 | 31,388 |
| Current RSS end (KiB) | 26,092 | 35,012 |
| Sampled RSS maximum (KiB) | 26,092 | 35,280 |
| Lifetime peak RSS (KiB) | 25,968 | 35,064 |
| RSS samples | 181 | 181 |
| Worker-core steal (%) | 2.34 | 5.09 |
| Peer-core steal (%) | 1.60 | 2.02 |
| Controller-core steal (%) | 0.86 | 1.15 |

E does not expose the T public drop counters; N/A is not zero. Exact typed public notification sequence and independent sent sequence are validated for both. Reported CPU is process CPU, including concurrent callbacks during public calls; not request-exclusive CPU. Percentiles are within each trial, not pooled across engines or placements.

## One-minute scheduled cohorts

Each interval groups work by its scheduled slots and preserves late completions. Actual completion/receipt clock-bucket counts and scheduling jitter are separate fields in the CSV.

| Arm / window (s) | Typed GETs | Typed trap deliveries | Deadline misses | Poll p50 / p95 (µs) | Trap p50 / p95 (µs) | RSS start / end / max (KiB) |
|---|---:|---:|---:|---:|---:|---:|
| T 0–60 | 600 | 240 | 0 | 1,192.7 / 3,640.7 | 911.9 / 3,317.2 | 24,408 / 24,992 / 24,992 |
| T 60–120 | 600 | 240 | 2 | 1,595.6 / 4,929.7 | 1,551.9 / 5,401.2 | 24,992 / 25,548 / 25,548 |
| T 120–180 | 600 | 240 | 13 | 1,563.0 / 7,097.1 | 1,317.1 / 11,324.1 | 25,548 / 26,092 / 26,092 |
| E 0–60 | 600 | 240 | 5 | 4,348.3 / 19,037.8 | 5,568.5 / 18,237.3 | 31,388 / 32,864 / 32,864 |
| E 60–120 | 600 | 240 | 0 | 4,211.8 / 13,114.9 | 6,268.4 / 16,189.3 | 32,864 / 34,108 / 34,108 |
| E 120–180 | 600 | 240 | 9 | 4,797.9 / 15,004.4 | 7,229.8 / 27,707.0 | 34,108 / 35,012 / 35,280 |

## Every completed request that missed its next slot

| Arm | GET sequence | Dispatch lateness (ms) | Public wall (ms) | Completion lateness (ms) |
|---|---:|---:|---:|---:|
| T | 740 | 65.897 | 135.349 | 101.247 |
| T | 741 | 101.259 | 4.390 | 5.650 |
| T | 1403 | 43.324 | 189.158 | 132.482 |
| T | 1404 | 132.498 | 317.475 | 349.973 |
| T | 1405 | 350.506 | 150.562 | 401.068 |
| T | 1406 | 401.092 | 145.010 | 446.102 |
| T | 1407 | 446.144 | 125.173 | 471.317 |
| T | 1408 | 471.336 | 101.669 | 473.005 |
| T | 1409 | 473.022 | 124.394 | 497.416 |
| T | 1410 | 501.949 | 23.539 | 425.488 |
| T | 1411 | 425.504 | 18.170 | 343.674 |
| T | 1412 | 343.693 | 19.170 | 262.863 |
| T | 1413 | 262.886 | 13.365 | 176.250 |
| T | 1414 | 176.264 | 12.648 | 88.912 |
| T | 1415 | 88.924 | 22.600 | 11.525 |
| E | 151 | 315.634 | 164.407 | 380.041 |
| E | 152 | 380.050 | 18.007 | 298.057 |
| E | 153 | 298.067 | 36.018 | 234.085 |
| E | 154 | 234.094 | 6.049 | 140.143 |
| E | 155 | 140.151 | 5.105 | 45.256 |
| E | 1529 | 0.653 | 286.099 | 186.752 |
| E | 1530 | 186.765 | 23.747 | 110.512 |
| E | 1531 | 110.525 | 206.626 | 217.152 |
| E | 1532 | 217.166 | 406.917 | 524.082 |
| E | 1533 | 524.097 | 3.355 | 427.452 |
| E | 1534 | 427.468 | 3.762 | 331.230 |
| E | 1535 | 331.247 | 6.134 | 237.381 |
| E | 1536 | 237.394 | 5.004 | 142.398 |
| E | 1537 | 142.410 | 2.030 | 44.439 |

No causal explanation for a rare deadline miss or tail outlier is inferred from this run. Both arms receive identical offered work; equal offered-rate completion is not evidence of equal or maximum throughput.

## Limits

One sequential pair is descriptive only. It does not independently measure order effects, run-to-run variation, a latency SLA, overload recovery, memory leaks, long-run steady state, or endurance. RSS includes input preallocation and retained observation buffers; current RSS samples and lifetime peak are measured separately. Do not fit a leak rate to these three minutes. There is no new isolated polling control; refer to the unchanged [short, swapped and controlled collector study](../RESULTS.md), including T's one missed deadline in that separate study. Do not pool those samples with this run.

The [configurable method and smoke](README.md), [raw matrix](full-180-te.json), [per-trial and minute CSV](full-180-te.csv), and [checksums](evidence.sha256.json) support offline exact replay.
