# trishul-snmp-bench

Independent, zero-dependency, replay-verifiable benchmark harness for **SNMP** and **SMI / MIB** libraries, PyO3 bindings, native Rust crates, and CLI tools.

- **Pure Python 3.11–3.15 stdlib core** (`dependencies = []`) — zero third-party packages in the harness or local loopback SNMPv1/v2c/v3-USM responder.
- **Cryptographic lock, 5-state verdicts & offline replay** — every receipt pins interpreter, package tree/binary, suite (including transitive helpers), oracle, and input SHA-256 digests (`bench.py replay`, `bench.py pack`), failing closed with `HOLD` when required arms or OIDs are missing.
- **Controlled isolation** — Linux CPU pinning (`cpu=0`), `RLIMIT_AS` (1 GiB), `steady-state` per-op timing, and `balanced-serial` scheduling.
- **Symmetric 3-class cohorts** — use-case–based classes (`*-python`, `*-rust`, `*-cli`) with explicit `runtime` (`pure-python` / `pyo3` / `rust-native` / `cli`) and `value_contract` (`typed` / `values`) metadata; unsupported features appear as `—` in unified matrices.

---

## Live Verified Results (`v0.2.0`)

Measured on Linux x86_64 (`cpu=0`, `RLIMIT_AS=1 GiB`, `steady-state`, `balanced-serial`); every receipt verified offline via `bench.py replay` (`PASS`).

> **Disclosure & Reading Notes:** `trishul-snmp-bench` is maintained by the Trishul author; every measurement below is reproducible offline via `bench.py replay`. Ratios are computed from raw `elapsed_ns` against the fastest arm in each cohort (`pyo3` for `*-python`). Against a pure-Python `1.00x` baseline, `trishul-snmp 0.7.4` is `1.00x` (`v2c`: `pysnmp` v1arch `3.29x`, v3arch `4.62x`, `puresnmp` `4.99x`; `v3`: `pysnmp` v3arch `6.20x`), and `trishul-smi 0.6.3` is `1.00x` (`pysmi` `84.55x`). `profiles/snmp/arms.json` is an example pin template whose versions can be updated for your local wheelhouse; native `snmp-rust` / `smi-rust` tables will be added once live `runners/*-native` receipts are published.

### SNMP — `snmp-python` & `snmp-cli`

#### Single-OID GET (`snmp.v2c.get.integer`) & SNMPv3 USM (`snmp.v3.usm.get`, `authNoPriv` HMAC-SHA-256)

| Cohort | Tool | Runtime / Contract | `v2c.get.integer` (20 ops, n=5) | `v2c` Ratio | `v3.usm.get` SHA-256 (20 ops, n=5) | `v3` Ratio |
|---|---|---|---:|---:|---:|---:|
| `snmp-python` | `trishul-snmp-rust 0.2.4` | `pyo3` / `values` | **0.722 ms** (36.1 µs/op) | **1.00x** | **1.378 ms** (68.9 µs/op) | **1.00x** |
| `snmp-python` | `trishul-snmp 0.7.4` | `pure-python` / `typed` | 2.271 ms (113.6 µs/op) | 3.14x | 3.087 ms (154.3 µs/op) | 2.24x |
| `snmp-python` | `pysnmp 7.1.32` (v1arch) | `pure-python` / `typed` | 7.468 ms (373.4 µs/op) | 10.34x | — | — |
| `snmp-python` | `pysnmp 7.1.32` (v3arch) | `pure-python` / `typed` | 10.490 ms (524.5 µs/op) | 14.52x | 19.140 ms (957.0 µs/op) | 13.89x |
| `snmp-python` | `puresnmp 2.0.2` | `pure-python` / `values` | 11.342 ms (567.1 µs/op) | 15.70x | — | — |
| `snmp-cli` | `netsnmp-cli 5.9.3` (`snmpget`) | `cli` / `typed` | **23.301 ms** (5 ops, n=3) | **1.00x** | **41.117 ms** (5 ops, n=3) | **1.00x** |
| `snmp-cli` | `tsnmp-py-cli 0.7.4` (`tsnmp`) | `cli` / `typed` | 597.505 ms (5 ops, n=3) | 25.64x | 629.751 ms (5 ops, n=3) | 15.32x |

#### Extended SNMP Workloads (`snmp-python` & `snmp-cli`)

| Profile | Cohort | Tool (Runtime / Contract) | Repeats | Ops | Median | Per-Op | Ratio |
|---|---|---|---:|---:|---:|---:|---:|
| `snmp.v2c.walk.getnext` (200 OIDs) | `snmp-python` | `trishul-snmp-rust 0.2.4` (`pyo3`/`values`) | 3 | 5 | **375.753 ms** | 75.15 ms/walk | **1.00x** |
| `snmp.v2c.walk.getnext` (200 OIDs) | `snmp-python` | `trishul-snmp 0.7.4` (`pure-python`/`typed`) | 3 | 5 | 467.114 ms | 93.42 ms/walk | 1.24x |
| `snmp.v2c.walk.bulk200` (200 OIDs) | `snmp-python` | `trishul-snmp-rust 0.2.4` (`pyo3`/`values`) | 3 | 5 | **26.707 ms** | 5.34 ms/walk | **1.00x** |
| `snmp.v2c.walk.bulk200` (200 OIDs) | `snmp-python` | `trishul-snmp 0.7.4` (`pure-python`/`typed`) | 3 | 5 | 35.055 ms | 7.01 ms/walk | 1.31x |
| `snmp.v2c.get.batch20` (20 OIDs/PDU) | `snmp-python` | `trishul-snmp-rust 0.2.4` (`pyo3`/`values`) | 5 | 20 | **3.524 ms** | 176.2 µs | **1.00x** |
| `snmp.v2c.get.batch20` (20 OIDs/PDU) | `snmp-python` | `trishul-snmp 0.7.4` (`pure-python`/`typed`) | 5 | 20 | 7.415 ms | 370.7 µs | 2.10x |
| `snmp.v2c.get.batch20` (20 OIDs/PDU) | `snmp-python` | `puresnmp 2.0.2` (`pure-python`/`values`) | 5 | 20 | 15.840 ms | 792.0 µs | 4.49x |
| `snmp.v2c.get.mixed-typed` | `snmp-python` | `trishul-snmp 0.7.4` (`pure-python`/`typed`) | 5 | 20 | **2.407 ms** | 120.4 µs | **1.00x** |
| `snmp.v2c.get.mixed-typed` | `snmp-python` | `pysnmp 7.1.32` v1arch (`pure-python`/`typed`) | 5 | 20 | 10.008 ms | 500.4 µs | 4.16x |
| `snmp.v2c.get.mixed-typed` | `snmp-python` | `pysnmp 7.1.32` v3arch (`pure-python`/`typed`) | 5 | 20 | 11.851 ms | 592.5 µs | 4.92x |
| `snmp.v1.get.integer` | `snmp-python` | `trishul-snmp 0.7.4` (`pure-python`/`typed`) | 3 | 20 | 2.096 ms | 104.8 µs | 1.00x |
| `snmp.v2c.set.readback` | `snmp-python` | `trishul-snmp 0.7.4` (`pure-python`/`typed`) | 3 | 5 | 0.809 ms | 161.8 µs | 1.00x |
| `snmp.v2c.walk.bulk200` (200 OIDs) | `snmp-cli` | `netsnmp-cli 5.9.3` (`snmpbulkwalk`) | 3 | 3 | **15.884 ms** | 5.29 ms/walk | **1.00x** |
| `snmp.v2c.walk.bulk200` (200 OIDs) | `snmp-cli` | `tsnmp-py-cli 0.7.4` (`tsnmp bulkwalk`) | 3 | 3 | 380.233 ms | 126.74 ms/walk | 23.94x |

### SMI / MIB Compilation — `smi-python` & `smi-cli` (`smi.v2.compile.local-dependency`)

| Cohort | Tool | Runtime | Repeats | Median | Per-Compile | Ratio |
|---|---|---|---:|---:|---:|---:|
| `smi-python` | `trishul-smi-rust 0.1.2` | `pyo3` | 5 | **3.525 ms** (10 compiles) | 352.5 µs | **1.00x** |
| `smi-python` | `trishul-smi 0.6.3` | `pure-python` | 5 | 24.637 ms (10 compiles) | 2.46 ms | 6.99x |
| `smi-python` | `pysmi 2.0.2` | `pure-python` | 5 | 2083.091 ms (10 compiles) | 208.31 ms | 590.95x |
| `smi-cli` | `tsmi-py-cli 0.6.3` (`tsmi`) | `cli` | 3 | **791.503 ms** (3 compiles) | 263.83 ms | **1.00x** |
| `smi-cli` | `pysmi-cli 2.0.2` (`mibdump`) | `cli` | 3 | 1100.172 ms (3 compiles) | 366.72 ms | 1.39x |

---

## Cohort Taxonomy (3 Symmetric Classes)

Both SNMP and SMI use the same **3 use-case classes** in [`core/cohort.py`](core/cohort.py). `bench.py compare` groups strictly by `(cohort, timing_scope)` and refuses cross-cohort rankings:

| Class | SNMP Cohort | SMI Cohort | What Competes Here |
|---|---|---|---|
| **Python** | `snmp-python` *(sub-branches: `snmp-python-typed`, `snmp-python-values`)* | `smi-python` | All in-process Python API libraries — both `pure-python` and `pyo3` bindings — compete head-to-head on shared profiles, with `runtime` and `value_contract` (`typed` vs `values`) flagged explicitly. Unsupported features show as `—`. |
| **Rust** | `snmp-rust` | `smi-rust` | Compiled standalone Rust binaries/crates (`runners/snmp-native`: `trishul-snmp` vs `snmp2` vs `async-snmp`; `runners/smi-native`: `trishul-smi` vs `mib-rs`). Zero Python or FFI in the hot path. |
| **CLI** | `snmp-cli` | `smi-cli` | External OS CLI executables (`netsnmp-cli`, `tsnmp-py-cli`, `tsnmp-rust-cli`; `smidump`, `tsmi-py-cli`, `tsmi-rust-cli`, `pysmi-cli`). Includes process spawn + CLI parsing. |

---

## Capability Matrices

### SNMP Adapters (`adapters/snmp/`)

| Adapter | Cohort | Runtime / Contract | v1 GET | v2c GET / Batch20 / Conc32 | Walk (Next / Bulk200) | SET | Traps / Informs (Send) | v3 USM GET |
|---|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| `trishul-snmp` (`trishul_snmp.json`) | `snmp-python` | `pure-python` / `typed` | ✓ | ✓ / ✓ / ✓ | ✓ / ✓ | ✓ | ✓ / ✓ | ✓ |
| `trishul-snmp-rust` (`trishul_snmp_rust_py.json`) | `snmp-python` | `pyo3` / `values` | — | ✓ / ✓ / ✓ | ✓ / ✓ | — | — | ✓ |
| `pysnmp-v1arch` (`pysnmp_v1arch.json`) | `snmp-python` | `pure-python` / `typed` | ✓ | ✓ / ✓ / ✓ | — | — | — | — |
| `pysnmp-v3arch` (`pysnmp_v3arch.json`) | `snmp-python` | `pure-python` / `typed` | ✓ | ✓ / ✓ / ✓ | — | — | — | ✓ |
| `puresnmp` (`puresnmp.json`) | `snmp-python` | `pure-python` / `values` | — | ✓ / ✓ / ✓ | — | — | — | — |
| `rust-native` (`rust_native.json`, `runners/snmp-native`) | `snmp-rust` | `rust-native` | — | ✓ / ✓ / ✓ | — / ✓ | — | — | ✓ |
| `netsnmp-cli` (`netsnmp_cli.json`) | `snmp-cli` | `cli` | ✓ | ✓ / ✓ / — | ✓ / ✓ | ✓ | — | ✓ |
| `tsnmp-py-cli` (`tsnmp_py_cli.json`) | `snmp-cli` | `cli` | ✓ | ✓ / ✓ / — | ✓ / ✓ | — | — | ✓ |
| `tsnmp-rust-cli` (`tsnmp_rust_cli.json`) | `snmp-cli` | `cli` | ✓ | ✓ / ✓ / — | ✓ / ✓ | — | — | ✓ |

### SMI Adapters (`adapters/smi/`)

| Adapter | Cohort | Runtime | Local Dep | Corpus / Std | Lint | JSON IR | Codegen | Native Binary |
|---|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| `trishul-smi` (`trishul_smi.json`) | `smi-python` | `pure-python` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `trishul-smi-rust` (`trishul_smi_rust_py.json`) | `smi-python` | `pyo3` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `pysmi` (`pysmi.json`) | `smi-python` | `pure-python` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `trishul-smi-native` (`trishul_smi_native.json`, `runners/smi-native`) | `smi-rust` | `rust-native` | ✓ | ✓ | — | ✓ | — | ✓ |
| `mib-rs` (`mib_rs.json`, `runners/smi-native`) | `smi-rust` | `rust-native` | ✓ | — | — | — | — | ✓ |
| `tsmi-py-cli` (`tsmi_py_cli.json`) | `smi-cli` | `cli` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `tsmi-rust-cli` (`tsmi_rust_cli.json`) | `smi-cli` | `cli` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `pysmi-cli` (`pysmi_cli.json`) | `smi-cli` | `cli` | ✓ | ✓ | — | — | — | — |
| `smidump` (`smidump.json`) | `smi-cli` | `cli` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

---

## Quick Start

```bash
# 1. Verify the pure-stdlib test suite (zero third-party deps)
python3 -B -m unittest discover -s tests -v

# 2. Generate a locked manifest for SNMP or SMI
python3 -B profiles/snmp/make_manifest.py --help
python3 -B profiles/smi/make_manifest.py --help

# 3. Run controlled steady-state benchmarks with balanced-serial scheduling
python3 -B bench.py run --out receipt.json --repeats 5 --order balanced-serial manifest.json

# 4. Replay-verify every receipt offline & render cohort-grouped comparisons
python3 -B bench.py replay manifest.json receipt.json
python3 -B bench.py compare manifest.json receipt.json
```

---

## Documentation Map

- [`docs/usage-python-and-rust.md`](docs/usage-python-and-rust.md) — End-to-end guide for Python, Rust, and CLI cohorts, feature-gated Cargo builds, and `bench.py` commands.
- [`docs/coverage.md`](docs/coverage.md) — Full capability matrix and workload coverage tracker.
- [`docs/evidence.md`](docs/evidence.md) — Receipt schema, replay verification rules, and `steady-state` timing contract.
- [`profiles/snmp/README.md`](profiles/snmp/README.md) & [`profiles/smi/README.md`](profiles/smi/README.md) — Profile parameters, fixtures, and arm specifications.
- [`AGENTS.md`](AGENTS.md) — Repository rules and verification gates for AI coding agents and contributors.
- [`CHANGELOG.md`](CHANGELOG.md) — Release history.

## Development & License

Run `ruff check .` and `python3 -B -m unittest discover -s tests -v` before opening a pull request. Licensed under the [MIT License](LICENSE).
