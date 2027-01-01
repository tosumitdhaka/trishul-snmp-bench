# Native Python BER encode/decode under fixed resource limits

**Scope-specific native codec result:** all eight valid BER vectors (including both native v1 traps) were byte-identical across both stacks and decoded to the exact typed ordered oracle. For a 25-binding RESPONSE, T normalized median encode took 95.674 / 97.846 µs versus P 463.820 / 586.078 µs; decode took 144.182 / 120.471 µs versus P 2,899.684 / 3,439.331 µs. Both placements favored T in every matched worker p50 for every native vector/operation. This is the prebuilt native codec boundary, not a whole network request speedup. P's native ASN.1 model and decoder materialization do different implementation work, which is part of this narrowly defined native path. Shared-VM steal varied; all samples and same-build variation are retained.

<!-- tables:start -->
24 fresh workers; 221,184 timed native encodes, 221,184 timed native decodes; 9,216 timed batches, 73,728 verified warmup messages excluded. Every encode matched the fixed wire bytes; every decode native result matched the typed semantic oracle. Collection 2027-01-01T11:23:20+00:00 – 2027-01-01T11:26:47+00:00 UTC.

All cells are placement 1 / placement 2. Native batch elapsed or CPU time divided by the number of operations, in microseconds/message. P95 is a normalized **batch** p95, not individual-message latency. Ratios use paired worker medians, above 1 means T took less time.

### Native encode

| Vector | T wall p50 | P wall p50 | T wall p95 | P wall p95 | T CPU p50 | P CPU p50 | P/T p50 | P slower |
|---|---|---|---|---|---|---|---|---|
| get1 | 5.047 / 4.807 | 52.424 / 47.358 | 11.875 / 10.173 | 89.153 / 85.511 | 5.056 / 4.815 | 52.468 / 47.384 | 10.87 / 9.76 | 4/4 / 4/4 |
| get25 | 49.096 / 52.064 | 383.511 / 385.178 | 107.110 / 79.100 | 570.039 / 595.940 | 49.131 / 52.564 | 383.634 / 385.302 | 7.91 / 7.76 | 4/4 / 4/4 |
| response1 | 6.032 / 5.024 | 61.416 / 58.868 | 11.240 / 9.547 | 86.155 / 93.913 | 6.041 / 5.027 | 61.449 / 58.900 | 9.88 / 10.91 | 4/4 / 4/4 |
| response25 | 95.674 / 97.846 | 463.820 / 586.078 | 183.050 / 131.268 | 603.121 / 747.232 | 95.736 / 97.906 | 463.923 / 586.157 | 4.78 / 6.20 | 4/4 / 4/4 |
| trap_small | 10.712 / 10.880 | 93.819 / 100.295 | 20.217 / 16.641 | 125.241 / 163.265 | 10.720 / 10.889 | 93.862 / 100.541 | 8.76 / 9.24 | 4/4 / 4/4 |
| trap_large | 98.851 / 112.553 | 508.196 / 502.051 | 163.032 / 149.191 | 615.600 / 660.728 | 98.903 / 112.628 | 508.314 / 502.189 | 4.88 / 4.57 | 4/4 / 4/4 |
| v1_small | 12.287 / 12.700 | 57.866 / 63.605 | 36.401 / 29.035 | 75.893 / 119.772 | 12.308 / 12.721 | 57.906 / 63.659 | 4.71 / 5.03 | 4/4 / 4/4 |
| v1_large | 99.785 / 107.271 | 437.388 / 423.424 | 145.597 / 160.438 | 614.107 / 501.182 | 99.842 / 107.327 | 437.489 / 423.508 | 4.46 / 3.79 | 4/4 / 4/4 |

| Vector | T/T same-build max | P/P same-build max | T CPU p95 | P CPU p95 |
|---|---|---|---|---|
| get1 | 1.01 / 1.46 | 1.02 / 1.07 | 11.894 / 10.193 | 89.215 / 85.534 |
| get25 | 1.21 / 1.25 | 1.01 / 1.20 | 107.611 / 79.141 | 570.158 / 596.044 |
| response1 | 1.11 / 1.33 | 1.20 / 1.14 | 11.273 / 9.558 | 86.214 / 93.954 |
| response25 | 1.06 / 1.17 | 1.06 / 1.00 | 183.161 / 131.343 | 603.223 / 747.333 |
| trap_small | 1.05 / 1.18 | 2.01 / 1.17 | 20.247 / 16.667 | 125.302 / 163.306 |
| trap_large | 1.13 / 1.01 | 1.22 / 1.03 | 163.137 / 149.254 | 615.704 / 660.817 |
| v1_small | 1.49 / 1.16 | 1.08 / 1.09 | 36.446 / 29.064 | 75.920 / 119.811 |
| v1_large | 1.25 / 1.07 | 1.15 / 1.23 | 145.683 / 160.519 | 613.818 / 501.259 |

### Native decode

| Vector | T wall p50 | P wall p50 | T wall p95 | P wall p95 | T CPU p50 | P CPU p50 | P/T p50 | P slower |
|---|---|---|---|---|---|---|---|---|
| get1 | 10.498 / 10.635 | 231.735 / 240.613 | 20.058 / 17.101 | 372.402 / 549.097 | 10.509 / 10.646 | 231.775 / 240.640 | 21.36 / 24.40 | 4/4 / 4/4 |
| get25 | 107.073 / 107.826 | 1919.244 / 1949.506 | 188.688 / 153.121 | 2435.534 / 2843.875 | 107.144 / 107.659 | 1906.686 / 1949.403 | 18.17 / 18.13 | 4/4 / 4/4 |
| response1 | 11.367 / 10.406 | 260.303 / 322.802 | 17.808 / 14.112 | 335.763 / 483.163 | 11.376 / 10.419 | 260.349 / 322.839 | 24.37 / 32.69 | 4/4 / 4/4 |
| response25 | 144.182 / 120.471 | 2899.684 / 3439.331 | 227.463 / 156.547 | 3909.057 / 4951.215 | 144.255 / 120.508 | 2899.271 / 3438.612 | 20.10 / 30.20 | 4/4 / 4/4 |
| trap_small | 18.051 / 18.752 | 497.805 / 580.013 | 31.681 / 30.108 | 632.308 / 835.762 | 18.064 / 18.770 | 497.534 / 580.021 | 28.08 / 31.84 | 4/4 / 4/4 |
| trap_large | 148.873 / 144.768 | 2990.973 / 3055.508 | 254.820 / 227.105 | 3794.339 / 3955.762 | 148.965 / 144.906 | 2990.732 / 3046.962 | 20.21 / 22.16 | 4/4 / 4/4 |
| v1_small | 15.116 / 15.754 | 301.145 / 333.894 | 35.662 / 42.133 | 399.138 / 524.156 | 15.131 / 15.768 | 300.951 / 333.928 | 20.28 / 20.98 | 4/4 / 4/4 |
| v1_large | 141.124 / 133.421 | 2459.147 / 2307.226 | 246.677 / 205.616 | 2799.988 / 2867.012 | 141.186 / 133.477 | 2456.223 / 2306.839 | 17.77 / 17.41 | 4/4 / 4/4 |

| Vector | T/T same-build max | P/P same-build max | T CPU p95 | P CPU p95 |
|---|---|---|---|---|
| get1 | 1.14 / 1.22 | 1.08 / 1.13 | 20.093 / 17.117 | 372.433 / 548.954 |
| get25 | 1.04 / 1.08 | 1.02 / 1.06 | 188.756 / 153.168 | 2435.523 / 2843.874 |
| response1 | 1.08 / 1.09 | 1.10 / 1.12 | 17.832 / 14.131 | 335.809 / 483.200 |
| response25 | 1.11 / 1.00 | 1.14 / 1.11 | 227.562 / 156.570 | 3908.945 / 4937.799 |
| trap_small | 1.04 / 1.11 | 1.20 / 1.38 | 31.709 / 30.117 | 632.318 / 835.775 |
| trap_large | 1.00 / 1.03 | 1.01 / 1.00 | 254.879 / 227.176 | 3794.270 / 3951.430 |
| v1_small | 1.43 / 1.05 | 1.03 / 1.09 | 35.687 / 42.145 | 399.186 / 524.192 |
| v1_large | 1.04 / 1.31 | 1.01 / 1.07 | 246.737 / 205.679 | 2798.609 / 2866.970 |

Process high-water RSS at baseline, post-native API import and completed workload, MiB. CPU s includes harness, warmup and output verification, not just native calls.

| Arm | Baseline RSS | API-setup RSS | Active RSS | Process CPU s |
|---|---|---|---|---|
| T | 10.12 / 10.22 | 12.62 / 12.62 | 13.12 / 13.12 | 1.26 / 1.08 |
| P | 10.12 / 10.12 | 13.75 / 13.75 | 17.25 / 17.25 | 14.78 / 16.55 |

Placement 1: client CPU 0, per-worker guest steal 17.2–25.0%.

Placement 2: client CPU 1, per-worker guest steal 10.4–29.6%.
<!-- tables:end -->

## What is actually measured

T = trishul-snmp Python 0.7.4 from exact merged main [fedcf83](https://github.com/tosumitdhaka/trishul-snmp/commit/fedcf83afed976cf80379afeb160986eb4b8f92f). P = the **one shared** PySNMP 7.1.38 native ASN.1 message representation and pyasn1 0.6.5 BER codec. The PySNMP dispatcher and full-engine HLAPI use this shared codec; neither is a second isolated codec arm. The same [wheel lock](../wheels.lock), CPython interpreter and installed-distribution payload checks as the earlier [capped localhost study](../README.md) apply. This is separate from the actual [notification integration benchmark](../notifications/README.md), not a claim about a public manager API or whole application protocol path.

Every fresh worker has one logical CPU affinity and hard **and** soft RLIMIT_AS = 1,073,741,824 bytes applied before exec. Its start/end guard checks include all observed thread affinity masks and the extra inaccessible 1 GiB mapping rejected with ENOMEM. A separate capped controller uses a third logical CPU and client placements swap between two guest CPUs. This is an address-space ceiling, not a physical RAM quota or reserved physical core. No network/fixture responder, real devices, authentication, encryption, invalid BER inputs, fault tests, cryptanalysis or attack-related work is involved; only ordinary valid synthetic SNMP packets. CPU and wall clocks sampled separately; on a shared VM accounting and scheduling may differ. Timing and memory claims are for this measured host, not deterministic behavior in production.

## Workload and exact parity

| Vector | Wire protocol and PDU | Bindings |
|---|---|---:|
| get1 / get25 | SNMPv2c GET, numeric OIDs, NULL values | 1 / 25 |
| response1 / response25 | SNMPv2c RESPONSE, matching status/index, numeric typed values | 1 / 25 |
| trap_small / trap_large | SNMPv2c TRAP, fixed mandatory uptime/notification OID plus synthetic values | 3 / 26 |
| v1_small / v1_large | Native SNMPv1 TRAP-PDU, fixed enterprise/agent-address/generic/specific/timestamp | 1 / 24 |

All OIDs use a documentation enterprise number except mandated notification standard OIDs. Typed values include signed INTEGER, OctetString, ObjectIdentifier, Counter32, Gauge32, TimeTicks, IpAddress; Counter64 is only in the larger v2c response, not the native v1 trap. Agent/IP-valued payload fields are synthetic documentation addresses, no traffic destinations. Exact fixed request ID/status/index, version, community, order and all typed OID/value pairs are checked. Native v1 Trap-PDU has its own fixed typed header, not an emulated v2c notification. The [canonical wire vectors](vectors.json) contain only these valid synthetic packets and were independently byte/semantic-checked with each installed implementation.

### Timing boundary

For each vector, construct both equivalent native message/PDU/value forms outside measurements. Trishul uses its wire SnmpMessage/Pdu/RawVarBind and exposes its native encoder/decoder. PySNMP uses the native message/PDU layouts from its protocol API and pyasn1 BER encode/decode with a prebuilt message schema. Neither arm constructs a request model within its encode-only timing. Both decode the **identical fixed wire bytes**, including complete native returned message allocation/materialization. Every output in every warmup and measured batch is checked after the clocks: encode must match the exact canonical bytes, decode is normalized to the same typed semantic oracle (including no trailing bytes where the decoder returns a remainder). Native semantic normalization, model construction, digest checks, and output deletion are outside the timed batch. Both arms retain only a bounded batch of native outputs.

The clocks enclose native calls and identical list comprehension work; no user-facing type formatting, symbolic MIB resolution, package import or transport operations are charged to native encode/decode. This is specifically BER message codec cost for a **prebuilt valid native form**, not end-to-end public operation cost. Differences in each native decoded representation and implementation allocations are genuine native path differences, not hidden typed conversion claims.

### Sampling and observations

Each placement uses four balanced T/P comparison pairs and one T/T, one P/P control pair, in a fixed interleaved order, 24 independent workers total. Vector order rotates by block. Each encode-only or decode-only vector has 4 excluded warmup batches + 24 measured batches. Small messages (GET1, RESPONSE1, small traps) use 64 messages per batch; larger examples use 32. Wall and process CPU measured per batch. Published p50 and nearest-rank p95 use per-worker batch statistics divided by message count, then median across comparison workers. They are **batch-normalized** durations, not individual-message p95. Throughput in CSV is reciprocal of typical normalized latency, not sustained UDP throughput. Ratios are medians of matched within-block values; same-build maximum symmetric ratios are noise checks, not confidence intervals. RSS is Linux process high-water MiB, client process usage includes verification and harness overhead, though native timing excludes them.

The [versioned workload contract](workloads.json) records valid vectors, units, schedule and checks for future equivalent implementations.

## Reproduce or verify

Prepare the exact source and wheel environments with [the baseline setup](../README.md#reproduce-or-audit). Offline measurement requires Linux and three allowed logical CPUs (two possible client CPUs and controller).

```bash
bench="$PWD/docs/benchmarks/trishul-snmp-0.7.4"
codec="$bench/codec"
work="$(mktemp -d)"
git clone --no-checkout https://github.com/tosumitdhaka/trishul-snmp.git "$work/source"
git -C "$work/source" checkout --detach fedcf83afed976cf80379afeb160986eb4b8f92f
python3 "$bench/prepare.py" "$work/source" "$work/env"
python3 "$codec/run.py" --profile codec --smoke --trishul "$work/env/T/bin/python" \
  --pysnmp "$work/env/P/bin/python" --output "$work/preflight.json"
python3 "$codec/run.py" --profile codec --trishul "$work/env/T/bin/python" \
  --pysnmp "$work/env/P/bin/python" --output "$work/new.json"
```

Fresh timings may differ. The runner refuses to overwrite outputs and retains a local attempt ledger until completion. Raw [measured observations](results.json), [complete parity preflight](preflight.json), [CSV](summary.csv) and the [evidence hash manifest](evidence.sha256.json) are all plain text. Replay from the standalone exported parent benchmark package without network or SNMP imports:

```bash
python3 codec/replay.py --reference
python3 codec/report_tables.py --check
python3 codec/test_replay.py
```

The verifier confirms source/wheel identities, exact vector bytes and typed oracle proofs, declared caps, schedule and complete sample counts, and reproduces the CSV and report tables. The checksums verify relative to the frozen repository revision, not hardware attestation.
