# Capability decisions and `v0.2.0` scope

In `v0.2.0`, the harness expands beyond the initial lean GET/compile pilot to
standardized `<domain>-<runtime>[-<variant>]` cohorts, `steady-state` timing,
full SNMP wire operations (v1, v2c GET/mixed-typed/mixed-values/batch20/concurrent32/toobig,
GETNEXT, row-major GETBULK, SET readback, traps, informs, agent capacity, and
optional SNMPv3 USM / `udp6` / `tcp`), and disk-verified SMI suites (local
dependency, corpus, strict-permissive parity, cold determinism, and IR
validation). See the matrices in [`README.md`](../README.md) and active
adapter descriptors in `adapters/snmp/` and `adapters/smi/`.

| Pilot proof boundary (baseline `v0.1.0`) | What qualifies | What does **not** follow |
|---|---|---|
| SNMP, numeric IPv4 loopback, v2c GET | A fresh client session performs two GETs. A suite-owned fixture checks the request and response and the returned OID/value. Scalar: two Python TSNMP versions, two PySNMP dispatcher versions, one synchronous Rust-backed Python client. | No request percentile, network-device, v1/v3, walk, SET, saturation or native Cargo claim from the baseline pilot alone. Different cohorts are not one timing tier. |
| SNMP, mixed-typed v2c GET | Pure-Python typed arms return a public ASN.1-tagged INTEGER and binary OCTET STRING in one PDU per request. | PyO3 bindings return primitives, not public ASN.1 tags; strict-typed exclusion is not a multi-GET limitation. |
| SNMP, mixed-values v2c GET | Ordered values with independently verified wire tags, including PyO3 `get_many` per PDU and primitive-returning `puresnmp`. | Not the strict typed-wrapper profile, and two bindings are not a wide table. |
| SMIv2, target plus local dependency | Builds receive the same two original modules and three checked external standards files. Their emitted target/dependency must match an independently specified four-symbol OID, kind, scalar syntax/access/status and local-import projection. | Observed baseline arms emitted **2, 2, 3 and 5** module artifacts. Same inputs and semantic result do not make identical compile work. |

Participants are named with their actual interfaces and explicit cohorts. A new
compatible version uses a new manifest arm; adding an unrelated API may require
an adapter. Functional checks, resource diagnostics and comparable repeated
timing are separate claims. No cross-cohort ranking is ever emitted.

## Disposition of the earlier audit

The nine scopes below cover **1,293 observations** (999 SNMP; 294 SMI) tied to
169 source references. Rows overlap across scopes. These counts are not unique
features, pass counts, or a coverage percentage. The original evidence remains
unchanged. The ZIP digest identifies the optional audit snapshot:
`9c34104014a9f2248b8f325daf5832b9489ffddb9089c4e64a50fc45d3b342d6`.
No audit file is needed to run, test or replay this harness.

| Audit scope (observations) | Decision now | Next evidence required |
|---|---|---|
| N1 · suite/participant registration (19) | Replace package/version and 84-slot admission rules with external manifests, capability descriptors and material locks. | For a new platform or runtime interface, demonstrate the actual launch and mismatch paths. |
| N2 · Python clients (207) | Admit multiple TSNMP and PySNMP dispatcher builds to the scalar, strict mixed and mixed-values profiles. | Distinguish engine vs dispatcher, values-only puresnmp vs typed output and session ownership; add workload-specific conformance before timings. |
| N3 · Rust and CLI roles (45) | Exercise the installed PyO3 client as a binding, including same-PDU multi-GET; see the [historical correction](history.md#erratum-pyo3-multi-get). Historical Net-SNMP authority and Rust fixture remain fixture roles. | Native TSNMP, snmp2, async-snmp and Net-SNMP CLI need independent participant drivers and matched lifetime boundaries. |
| N4 · width and operations (696) | Ship narrowly verified GETs. Preserve previous wide/capacity/notification results as historical, not active cells. | Exercise sparse multi-root BULK, bounded replies, v1/v3, IPv6, SET with readback, INFORM receipt/ACK and retry/timeout separately. |
| N5 · measurement (32) | Keep per-slot identity, validation, process scope and controls; distinguish incomplete, ineligible and unlike work. | Require matched lifecycle, timing boundaries, serial balanced blocks, same-build drift and distribution evidence before a ranking. |
| M1 · Python compilers (56) | Compare the two real compiler APIs on pinned local sources; an output index alone cannot pass. | Expand beyond the two-module SMIv2 case; record diagnostic and failure outcomes for every attempted target. |
| M2 · Rust / other compilers (136) | Exercise PyO3, not the native Cargo API or command. | Native TSMI, mib-rs, libsmi and smidump need distinct drivers and equivalent parse/load/emit scopes. |
| M3 · grammar, corpus and consumers (84) | Prove one local import and bounded semantic projection; lock sources, not a vendor corpus. | SMIv1, tables/INDEX/AUGMENTS, TCs, permissive errors, lint/SARIF, IR sidecars, determinism and downstream consumers need their own profiles. |
| M4 · oracle and modularity (18) | Check neutral semantics rather than requiring a Trishul producer marker or identical serialization. | Separate optional IR validation; record standard modules actually produced vs supplied and avoid assuming identical bootstrap work. |

For a row-level crosswalk with the exact audit on hand, run
`python tools/audit_disposition.py /path/to/audit.zip`. Use `--rows` to
write a CSV to stdout, e.g. redirect it to a file **outside this checkout**.
The crosswalk retains the original participant, feature and evidence status;
its new decision concerns this pilot only. Unchanged measured or functional
rows stay archival, missing profiles stay deferred, and unsupported, mismatched
or unknown rows are never silently converted into passes.
