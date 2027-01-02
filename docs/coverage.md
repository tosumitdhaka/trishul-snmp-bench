# Capability decisions and `v0.2.0` scope

In `v0.2.0`, the harness expands beyond the initial `v0.1.0` lean GET/compile
pilot to **3 symmetric use-case cohort classes** for both SNMP and SMI
(`*-python`, `*-rust`, `*-cli`, plus the two optional `snmp-python-typed` and
`snmp-python-values` sub-branches under `snmp-python`, with explicit `runtime`
and `value_contract` metadata per adapter), `steady-state` timing ([`docs/evidence.md`](evidence.md)),
**18 SNMP suite capabilities**, and **5 SMI suite capabilities**, plus
standalone helper modules (`core/quiet.py` and `core/memory_floor.py`),
distinct Python and Rust CLI adapters (`tsnmp-py-cli`, `tsnmp-rust-cli`,
`tsmi-py-cli`, `tsmi-rust-cli`, `pysmi-cli`), and the Rust `snmp-peer` target
(`runners/snmp-native/src/peer.rs`). See the matrices in
[`README.md`](../README.md) and active adapter descriptors in `adapters/snmp/`
and `adapters/smi/`.

- **SNMP suite (`suites/snmp/suite.json`, 18 capabilities):**
  `snmp.v1.get.integer`, `snmp.v2c.get.integer`, `snmp.v2c.get.mixed`
  *(retained legacy alias)*, `snmp.v2c.get.mixed-typed`,
  `snmp.v2c.get.mixed-values`, `snmp.v2c.get.batch20`,
  `snmp.v2c.get.concurrent32`, `snmp.v2c.get.toobig`, `snmp.v2c.walk.getnext`,
  `snmp.v2c.walk.bulk200`, `snmp.v2c.set.readback`, `snmp.v1.trap.send`,
  `snmp.v2c.trap.send`, `snmp.v2c.trap.receive`, `snmp.v2c.inform.send`,
  `snmp.v2c.inform.receive`, `snmp.v2c.agent.capacity`, `snmp.v3.usm.get`
  (optional `transport` `"udp" | "udp6" | "tcp"` and `allow_ephemeral_ports`).
- **SMI suite (`suites/smi/suite.json`, 5 capabilities):**
  `smi.v2.compile.local-dependency`, `smi.v2.compile.corpus`,
  `smi.v2.parity.strict-permissive`, `smi.v2.determinism.cold`,
  `smi.v2.ir.validate`.

| Pilot proof boundary (baseline `v0.1.0`) | What qualifies | What does **not** follow |
| --- | --- | --- |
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

| Audit scope (observations) | Status in `v0.2.0` | Remaining deferred work |
| --- | --- | --- |
| N1 · suite/participant registration (19) | External manifests, canonical capability descriptors (`adapters/{snmp,smi}/*.json`), and material locks (`bench.py lock`). | Demonstrate launch and mismatch paths when onboarding a new platform or runtime interface. |
| N2 · Python clients (207) | Unified `snmp-python` cohort with explicit `value_contract` (`typed` vs `values`) and optional `snmp-python-typed`/`snmp-python-values` sub-branches; `trishul-snmp` wired across 14 capabilities (including live pure-stdlib `snmp.v3.usm.get`) (`v1`, `v2c` GET/batch20/concurrent32, `walk.{getnext,bulk200}`, `set.readback`, traps/informs) alongside `pysnmp` (`v1arch`/`v3arch`) and `puresnmp`. | Expand `pysnmp` and `puresnmp` descriptors beyond GET profiles (`walk`, `set`, traps/informs) as client APIs align. |
| N3 · Rust and CLI roles (45) | Added `tsnmp_py_cli.json`, `tsnmp_rust_cli.json`, `netsnmp_cli.json` (`snmp-cli`), `trishul_snmp_rust_py.json` (`snmp-python`), `rust_native.json` (`snmp-rust`), `runners/snmp-native`, and `snmp-peer` (`src/peer.rs`); see [historical correction](history.md#erratum-pyo3-multi-get). | Publish live multi-repeat `snmp-rust` and `tsnmp-rust-cli` receipts from CI `native-smoke`. |
| N4 · width and operations (696) | Suite supports all 18 SNMP capabilities (`v1`, `v2c` GET/batch20/concurrent32/toobig, `walk.{getnext,bulk200}`, `set.readback`, traps, informs, `agent.capacity`, `v3.usm.get`, `udp6`/`tcp`), with live replay-verified runs across `v1.get`, `v2c.get`, `mixed-typed`, `batch20`, `walk.getnext`, `walk.bulk200`, and `set.readback`. | Live multi-client runs for `toobig`, traps/informs, `agent.capacity`, and `v3.usm.get` beyond unit tests. |
| N5 · measurement (32) | Added `schema: 2` balanced AB/BA repeats, `--drift-control`, `steady-state` timing, `aux_proofs`, and standalone `core/quiet.py` / `core/memory_floor.py` helpers. | Wire `core/quiet.py` and `core/memory_floor.py` directly into `bench.py run` receipts and collect `n >= 20` tail samples. |
| M1 · Python compilers (56) | `trishul-smi` and `pysmi` share `smi-python` with all 5 SMI capabilities declared and live `steady-state` results. | Add corpus-scale multi-vendor diagnostic receipts beyond `local-dependency`. |
| M2 · Rust / other compilers (136) | Added `trishul_smi_rust_py.json` (`smi-python`), `mib_rs.json` (`smi-rust`), and `tsmi_py_cli.json`, `tsmi_rust_cli.json`, `pysmi_cli.json`, `smidump.json` (`smi-cli`), with live `tsmi-py-cli` vs `pysmi-cli` receipts. | Publish live `smi-rust` (`mib-rs`) and native `tsmi-rust-cli` / `smidump` receipts. |
| M3 · grammar, corpus and consumers (84) | Added `smi.v2.compile.corpus`, `smi.v2.parity.strict-permissive`, `smi.v2.determinism.cold`, and `smi.v2.ir.validate` suite profiles. | Vendor MIB corpora, full SMIv1/table/TC/SARIF lint profiles, and downstream SNMP consumer integration. |
| M4 · oracle and modularity (18) | Neutral semantic projection and optional IR validation; records emitted vs supplied-but-not-emitted standards. | Preserve separate-work accounting as new SMI adapters are added. |

For a row-level crosswalk with the exact audit on hand, run
`python3 -B tools/audit_disposition.py /path/to/audit.zip`. Use `--rows` to
write a CSV to stdout, e.g. redirect it to a file **outside this checkout**.
The crosswalk retains the original participant, feature and evidence status;
unchanged measured or functional rows stay archival, missing profiles stay
deferred, and unsupported, mismatched or unknown rows are never silently
converted into passes.
