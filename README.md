# trishul-snmp-bench

**Reproducible, apples-to-apples SNMP & SMI benchmarking across Pure-Python, PyO3, Native Rust, and CLI runtimes.**

`trishul-snmp-bench` (`v0.2.0`) runs isolated local participants against independent pure-stdlib loopback SNMP fixtures and offline SMIv2 compilers, writing cryptographically replayable receipts (`dependencies = []`, Python `3.11–3.15`).

---

## Headline Live Results (`v0.2.0`)

Measured on **Linux 6.12.105+ x86_64**, **Python 3.11.2**, 2 vCPUs, CPU-pinned `controlled` mode (`cpu=0`, `RLIMIT_AS=1 GiB`), `--order balanced-serial`, `--warmup 1`, `steady-state` timing, with every receipt verified offline via `bench.py replay` (`p95`/`p99` suppressed for `n < 20`). **Rankings apply strictly within each cohort.**

### SNMP — `snmp.v2c.get.integer` (Steady-State)

| Cohort | Arm | Branch / Runtime | `n` | Batch Median | Per-Op Latency | Within-Cohort Relative |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `snmp-python-native` | `trishul-snmp 0.7.4` | `typed` (ASN.1 wrappers) | 5 | 2.222 ms (20 ops) | 111.1 µs | **1.00x** |
| `snmp-python-native` | `puresnmp 2.0.2` | `values` (plain primitives) | 5 | 5.363 ms (20 ops) | 268.2 µs | 2.41x |
| `snmp-python-native` | `pysnmp 7.1.32` (v1arch) | `typed` (`SnmpDispatcher`) | 5 | 8.380 ms (20 ops) | 419.0 µs | 3.77x |
| `snmp-python-native` | `pysnmp 7.1.32` (v3arch) | `typed` (`SnmpEngine`) | 5 | 10.241 ms (20 ops) | 512.1 µs | 4.61x |
| `snmp-python-pyo3` | `trishul-snmp-rust 0.2.4` | `values` (Rust PyO3 FFI) | 5 | 0.632 ms (20 ops) | 31.6 µs | 1.00x |
| `snmp-cli` | `netsnmp-cli 5.9.3` (`snmpget`) | C subprocess CLI | 3 | 23.301 ms (5 ops) | 4.66 ms | **1.00x** |
| `snmp-cli` | `tsnmp-py-cli 0.7.4` (`tsnmp`) | Python subprocess CLI | 3 | 597.505 ms (5 ops) | 119.50 ms | 25.64x |

*Note on `snmp-cli`: `tsnmp-py-cli` pays CPython interpreter startup on every subprocess invocation; native Rust `tsnmp-rust-cli` (`adapters/snmp/tsnmp_rust_cli.json`) avoids Python boot overhead.*

### SNMP — Operational Breadth (`v1`, `mixed`, `batch20`, `GETNEXT`, `GETBULK`, `SET`)

| Operation | Cohort | Arm | `n` | Ops/Batch | Batch Median | Per-Op Latency |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `snmp.v1.get.integer` | `snmp-python-native` | `trishul-snmp 0.7.4` (`typed`) | 3 | 20 | 2.096 ms | 104.8 µs |
| `snmp.v2c.get.mixed-typed` | `snmp-python-native` | `trishul-snmp 0.7.4` (`typed`) | 5 | 20 | 2.407 ms | 120.4 µs |
| `snmp.v2c.get.mixed-typed` | `snmp-python-native` | `pysnmp 7.1.32` (v1arch) | 5 | 20 | 10.008 ms | 500.4 µs |
| `snmp.v2c.get.mixed-typed` | `snmp-python-native` | `pysnmp 7.1.32` (v3arch) | 5 | 20 | 11.851 ms | 592.5 µs |
| `snmp.v2c.get.batch20` (20 OIDs/PDU) | `snmp-python-pyo3` | `trishul-snmp-rust 0.2.4` | 5 | 20 | 3.524 ms | 176.2 µs |
| `snmp.v2c.get.batch20` (20 OIDs/PDU) | `snmp-python-native` | `trishul-snmp 0.7.4` (`typed`) | 5 | 20 | 7.415 ms | 370.7 µs |
| `snmp.v2c.get.batch20` (20 OIDs/PDU) | `snmp-python-native` | `puresnmp 2.0.2` (`values`) | 5 | 20 | 15.840 ms | 792.0 µs |
| `snmp.v2c.walk.getnext` (200 OIDs) | `snmp-python-native` | `trishul-snmp 0.7.4` (`typed`) | 3 | 5 | 402.766 ms | 80.55 ms/walk |
| `snmp.v2c.walk.bulk200` (200 OIDs) | `snmp-python-native` | `trishul-snmp 0.7.4` (`typed`) | 3 | 5 | 32.188 ms | 6.44 ms/walk |
| `snmp.v2c.walk.bulk200` (200 OIDs) | `snmp-cli` | `netsnmp-cli 5.9.3` (`snmpbulkwalk`) | 3 | 5 | 73.682 ms | 14.74 ms/walk |
| `snmp.v2c.walk.bulk200` (200 OIDs) | `snmp-cli` | `tsnmp-py-cli 0.7.4` (`tsnmp bulkwalk`) | 3 | 5 | 528.889 ms | 105.78 ms/walk |
| `snmp.v2c.set.readback` | `snmp-python-native` | `trishul-snmp 0.7.4` (`typed`) | 3 | 5 | 0.809 ms | 161.8 µs |
| `snmp.v2c.set.readback` | `snmp-cli` | `netsnmp-cli 5.9.3` (`snmpset`) | 3 | 5 | 22.442 ms | 4.49 ms |

### SMI — `smi.v2.compile.local-dependency` (Offline Compile)

Compiles `COUNTER-READOUT` + `COUNTER-BASE` offline against pinned RFC `SNMPv2-SMI`, `SNMPv2-TC`, and `SNMPv2-CONF` sources.

| Cohort | Arm | `n` | Batch Median | Per-Compile Latency | Within-Cohort Relative |
| --- | --- | ---: | ---: | ---: | ---: |
| `smi-python-native` | `trishul-smi 0.6.3` | 5 | 24.637 ms (10 compiles) | 2.46 ms | **1.00x** |
| `smi-python-native` | `pysmi 2.0.2` | 5 | 2083.091 ms (10 compiles) | 208.31 ms | 84.55x |
| `smi-python-pyo3` | `trishul-smi-rust 0.1.2` | 5 | 3.525 ms (10 compiles) | 352.5 µs | 1.00x |
| `smi-cli` | `tsmi-py-cli 0.6.3` (`tsmi compile`) | 3 | 791.503 ms (3 compiles) | 263.8 ms | **1.00x** |
| `smi-cli` | `pysmi-cli 2.0.2` (`mibdump`) | 3 | 1100.172 ms (3 compiles) | 366.7 ms | 1.39x |

*Emitted module counts differ by compiler design (`trishul-smi`: 2 target/dependency modules using built-in bases; `trishul-smi-rust`: 3 including `SNMPv2-SMI`; `pysmi`: 5 including all three RFC standards).*

---

## Cohort Architecture (4 Symmetric Classes)

Both SNMP and SMI use the same **4 runtime-boundary classes** (`core/cohort.py`). Library variants (such as `pysnmp-v1arch` vs `pysnmp-v3arch`, or `tsnmp-py-cli` vs `tsnmp-rust-cli`) are distinct **arms** inside their shared class, not separate library-branded cohorts.

| Class | SNMP Cohort | SMI Cohort | Execution Boundary |
| --- | --- | --- | --- |
| **Pure Python** | `snmp-python-native` *(branches: `snmp-python-typed` vs `snmp-python-values`)* | `smi-python-native` | Pure-Python libraries. `trishul-snmp`, `pysnmp`, and `puresnmp` compete head-to-head in `snmp-python-native` on shared profiles, with `value_contract: "typed"` vs `"values"` clearly flagged (`snmp-python-typed` / `snmp-python-values` are also available as isolated sub-branch cohorts). |
| **Python FFI / PyO3** | `snmp-python-pyo3` | `smi-python-pyo3` | Compiled native core called in-process from Python (`trishul-snmp-rust`, `trishul-smi-rust`). Pays Python + FFI boundary. |
| **Native Rust** | `snmp-rust-native` | `smi-rust-native` | Standalone compiled Rust binaries/libraries (`runners/snmp-native`, `runners/smi-native`). Zero Python or FFI in the hot path. |
| **CLI** | `snmp-cli` | `smi-cli` | External OS subprocess CLIs (`tsnmp-py-cli`, `tsnmp-rust-cli`, `netsnmp-cli`, `tsmi-py-cli`, `tsmi-rust-cli`, `smidump`, `pysmi-cli`). Pays process spawn + stdout/file overhead. |

---

## Capability Coverage Matrix

### SNMP (`adapters/snmp/` — 18 Suite Capabilities in `suites/snmp/suite.json`)

| Tool / Adapter | Cohort (`value_contract`) | v1 GET | v2c GET / Batch / Conc32 | Mixed Typed | Mixed Values | Walk (GETNEXT / BULK200) | SET | Traps / Inform | v3 USM |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `trishul-snmp` (`trishul_snmp.json`) | `snmp-python-native` (`typed`) | ✓ | ✓ | ✓ | ✓ | ✓ / ✓ | ✓ | ✓ / ✓ | — |
| `pysnmp-v1arch` (`pysnmp_v1arch.json`) | `snmp-python-native` (`typed`) | ✓ | ✓ | ✓ | ✓ | — | — | — | — |
| `pysnmp-v3arch` (`pysnmp_v3arch.json`) | `snmp-python-native` (`typed`) | ✓ | ✓ | ✓ | ✓ | — | — | — | — |
| `puresnmp` (`puresnmp.json`) | `snmp-python-native` (`values`) | — | ✓ | — | ✓ | — | — | — | — |
| `trishul-snmp-rust` (`trishul_snmp_rust_py.json`) | `snmp-python-pyo3` (`values`) | — | ✓ | — | ✓ | ✓ / ✓ | — | — | — |
| `rust-native` (`rust_native.json`, `runners/snmp-native`) | `snmp-rust-native` | — | ✓ | — | — | — / ✓ | — | — | ✓ |
| `tsnmp-py-cli` (`tsnmp_py_cli.json`) | `snmp-cli` | ✓ | ✓ *(no conc32)* | ✓ | ✓ | ✓ / ✓ | — | — | — |
| `tsnmp-rust-cli` (`tsnmp_rust_cli.json`) | `snmp-cli` | ✓ | ✓ *(no conc32)* | ✓ | ✓ | ✓ / ✓ | — | — | — |
| `netsnmp-cli` (`netsnmp_cli.json`) | `snmp-cli` | ✓ | ✓ *(no conc32)* | ✓ | — | ✓ / ✓ | ✓ | — | — |

### SMI (`adapters/smi/` — 5 Suite Capabilities in `suites/smi/suite.json`)

| Tool / Adapter | Cohort | Local Dep | Corpus | Strict/Permissive Parity | Cold Determinism | IR Validate | Stage (`parse`/`load`/`emit`) |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `trishul-smi` (`trishul_smi.json`) | `smi-python-native` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `pysmi` (`pysmi.json`) | `smi-python-native` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `trishul-smi-rust` (`trishul_smi_rust_py.json`) | `smi-python-pyo3` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `mib-rs` (`mib_rs.json`, `runners/smi-native`) | `smi-rust-native` | ✓ | — | — | — | — | ✓ |
| `tsmi-py-cli` (`tsmi_py_cli.json`) | `smi-cli` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `tsmi-rust-cli` (`tsmi_rust_cli.json`) | `smi-cli` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `smidump` (`smidump.json`) | `smi-cli` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `pysmi-cli` (`pysmi_cli.json`, `mibdump`) | `smi-cli` | ✓ | ✓ | — | ✓ | — | — |

---

## 3-Step Quickstart

```sh
# 1. Lock each isolated local installation (records interpreter & package SHA-256 hashes)
python3 -B bench.py lock identity-draft.json > "$RUN_DIR/identity-locked.json"

# 2. Validate plan, run balanced AB/BA repeats, and verify receipt offline
python3 -B bench.py plan "$RUN_DIR/manifest.json"
python3 -B bench.py run "$RUN_DIR/manifest.json" --out "$RUN_DIR/receipt.json" \
  --warmup 1 --repeats 5 --order balanced-serial
python3 -B bench.py replay "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json"

# 3. Compare strictly within cohorts and render Markdown summary tables
python3 -B bench.py compare "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json" > "$RUN_DIR/compare.json"
python3 -B tools/render_summary.py "$RUN_DIR/compare.json"
```

See [`docs/usage-python-and-rust.md`](docs/usage-python-and-rust.md) for isolated venv setup, `steady-state` controls, native Rust builds, and reusable GitHub Actions (`workflow_call` via `.github/workflows/reusable-bench.yml@v0.2.0`).

---

## Documentation & Attribution

- [Python, Rust & CLI usage guide](docs/usage-python-and-rust.md) — venv isolation, locking, cohorts, `steady-state`, Rust runners, and `workflow_call`
- [SNMP profile staging](profiles/snmp/README.md) & [SMI profile staging](profiles/smi/README.md) — staging local wheels & pinned RFC standards
- [Controls, receipts & strict replay](docs/evidence.md) — `schema: 1`/`schema: 2`, `steady-state`, `aux_proofs`, and replay invariants
- [Capability decisions & audit disposition](docs/coverage.md) — proof boundaries and deferred scopes
- [Agent & contributor instructions](AGENTS.md) — engineering contracts and verification commands
- [Historical archive & errata](docs/history.md) · [Changelog](CHANGELOG.md) · [Attribution notices](NOTICE.md) · [Upstream MIT notice](LICENSES/trishul-snmp-MIT.txt)

## Development Checks & License

```sh
ruff check .
python3 -B -m unittest discover -s tests -v
```

Distributed under the [MIT license](LICENSE).
