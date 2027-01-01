# Responder capacity: original strict study failed

**Do not treat the original 144-cell schedule as a passed benchmark.** Every one of its 2,354,064 admitted requests returned the expected typed value; there were zero timeouts, SNMP errors, incorrect replies, or other client exceptions. Separately, the fixed poller for trial 27 failed a resource-evidence gate. Its final Linux VmHWM snapshot changed from 25,232 to 25,188 KiB, while sampled rusage maxrss remained 28,800 KiB. No cause is inferred. All recorded hard/soft limits were 1 GiB, individual sampled footprints were within that bound, and cumulative CPU/rusage peak were monotonic. Those other checks do not undo the failed gate.

**Post-hoc diagnostic below:** the three cells in trial 27 (P, swapped placement, preloaded 65,536 leaves) are resource-rejected. Trial 33 (T) is their matched counterpart and is excluded from comparisons. This leaves 141/144 individually resource-valid cells and 138/144 comparison-eligible cells. The original strict replay still rejects the entire schedule. No replacement or follow-up measurement is pooled. The CSV retains all 144 status rows, with no comparative score for either excluded trial.

The clean diagnostic pairs contain 2,251,961 checked GETs. T = Trishul responder, P = PySNMP engine GET responder; identical fixed single-core poller. Rates are medians of the eligible cells per arm; p95 is the median of their within-cell nearest-rank p95 latencies, not a pooled percentile. T/P gives the range of matched block rate ratios. One block contains other table/level windows between matching arm measurements.

| Source | Accessible | In flight | Pairs | T valid req/s | P valid req/s | Matched T/P range | T p95 ms | P p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| preloaded | 128 | 1 | 4 | 3,155.5 | 779.3 | 3.46–7.75 | 0.384 | 2.519 |
| preloaded | 128 | 8 | 4 | 7,970.1 | 960.7 | 7.17–16.15 | 1.176 | 16.486 |
| preloaded | 128 | 32 | 4 | 6,951.3 | 972.3 | 4.46–24.86 | 5.210 | 56.167 |
| preloaded | 4,096 | 1 | 4 | 3,275.8 | 797.1 | 3.31–10.78 | 0.369 | 2.547 |
| preloaded | 4,096 | 8 | 4 | 8,225.7 | 1,168.3 | 6.90–11.82 | 1.128 | 10.041 |
| preloaded | 4,096 | 32 | 4 | 6,823.9 | 1,205.3 | 3.44–9.50 | 5.442 | 38.051 |
| preloaded | 65,536 | 1 | 3 | 3,820.9 | 754.6 | 3.68–7.91 | 0.314 | 2.704 |
| preloaded | 65,536 | 8 | 3 | 6,629.5 | 1,058.3 | 5.24–30.49 | 1.395 | 12.548 |
| preloaded | 65,536 | 32 | 3 | 5,652.7 | 1,137.1 | 4.84–12.84 | 6.312 | 37.392 |
| generated | 128 | 1 | 4 | 3,138.8 | 816.7 | 3.55–4.46 | 0.378 | 2.246 |
| generated | 128 | 8 | 4 | 7,906.8 | 1,105.1 | 6.57–12.47 | 1.237 | 11.012 |
| generated | 128 | 32 | 4 | 6,412.1 | 1,079.2 | 5.37–10.75 | 6.332 | 41.729 |
| generated | 4,096 | 1 | 4 | 3,109.7 | 761.2 | 2.92–4.39 | 0.390 | 2.632 |
| generated | 4,096 | 8 | 4 | 8,145.7 | 1,077.0 | 6.46–7.84 | 1.163 | 11.089 |
| generated | 4,096 | 32 | 4 | 6,042.6 | 1,021.0 | 4.80–21.52 | 7.278 | 49.544 |
| generated | 65,536 | 1 | 4 | 2,542.2 | 766.5 | 1.75–4.57 | 0.872 | 2.557 |
| generated | 65,536 | 8 | 4 | 6,121.6 | 947.9 | 4.20–8.45 | 2.431 | 13.726 |
| generated | 65,536 | 32 | 4 | 6,530.1 | 947.7 | 5.77–9.81 | 6.849 | 55.918 |

## Startup and memory in the eligible paired subset

Median setup (from import to bound/ready; not process launch), median ready RSS and maximum observed Linux high-water RSS. Startup and readiness are recorded once per process; values are not tripled across concurrency levels.

| Source | Accessible | T/P setup ms | T/P ready RSS MiB | T/P peak RSS MiB |
|---|---:|---:|---:|---:|
| preloaded | 128 | 47.6 / 160.6 | 22.3 / 29.4 | 22.4 / 29.4 |
| preloaded | 4,096 | 53.8 / 199.0 | 23.5 / 31.8 | 23.6 / 31.9 |
| preloaded | 65,536 | 122.2 / 505.2 | 40.0 / 71.3 | 40.1 / 71.3 |
| generated | 128 | 39.7 / 150.7 | 22.3 / 29.1 | 22.4 / 29.4 |
| generated | 4,096 | 47.7 / 159.9 | 22.3 / 29.1 | 22.4 / 29.4 |
| generated | 65,536 | 46.4 / 159.8 | 22.3 / 29.1 | 22.4 / 29.4 |

## Interpretation

Repeated same-build/same-placement rates differed by a median factor of 1.309× and up to 6.029× (larger/smaller). Guest per-CPU steal ranged 0.4–71.9% across eligible cells. Only 1, 8 and 32 in-flight requests were tested. A flat response between two points is not a proven saturation knee or device capacity: the common poller/validation, responder, datagram path and host scheduler all contribute.

See [summary.csv](summary.csv) for all observations, including keys actually touched, drain, errors, CPU and RSS, and [README.md](README.md) for the fixture/workload and private-vs-public evidence boundary.
