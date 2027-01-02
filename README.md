# trishul-snmp-bench

Compare **specific work**, not package names. This Python `3.11–3.15` harness
runs trusted local SNMP clients, SNMP agents/simulators, or SMI compilers
against independent fixtures. Version `0.2.0` identifies the **harness**, not
any participant. The controller uses only the Python standard library
(`dependencies = []`). Participants run from separate isolated installations;
running the harness does not install packages or fetch data.

## Quickstart

Use one isolated virtual environment per Python participant inside `$VENV_DIR`
(no machine-local paths or shared installs). From the repository root:

```sh
# 1. Attest and lock a local installation (records interpreter & package SHA-256 hashes; alias: `inspect`)
python3 -B bench.py lock identity-draft.json > "$RUN_DIR/identity-locked.json"

# 2. Validate manifest, run balanced AB/BA repeats, verify offline (`replay`), and compare
python3 -B bench.py plan "$RUN_DIR/manifest.json"
python3 -B bench.py run "$RUN_DIR/manifest.json" --out "$RUN_DIR/receipt.json" \
  --warmup 1 --repeats 5 --order balanced-serial
python3 -B bench.py replay "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json"
python3 -B bench.py compare "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json" \
  --pair "$RUN_DIR/other-manifest.json" "$RUN_DIR/other-receipt.json"
```

Render Markdown tables with sample count `n`, `Median (ms)`, `p95`/`p99`
(suppressed when `n < 20`), `Min–Max (ms)`, `Ops/s`, and `Relative`:

```sh
python3 -B bench.py compare "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json" > "$RUN_DIR/compare.json"
python3 -B tools/render_summary.py "$RUN_DIR/compare.json"
```

Use `--warmup N --repeats M --order balanced-serial|serial` (where
`balanced-serial` alternates arm order AB/BA across repeats to cancel host
drift) and/or `--drift-control ARM_ID` on `run` to emit a `schema: 2` receipt
with `timing_distribution`, `samples_ns`, and optional content-addressed
`aux_proofs` artifacts (pass `--artifact-dir DIR` on `replay`/`compare`; see
[`docs/evidence.md`](docs/evidence.md)). Single-shot runs (`--warmup 0
--repeats 1` without `--drift-control`) emit `schema: 1` receipts. With
`controls.mode` set to `"controlled"` (and a nonnegative `cpu`), set
`controls.timing_scope` to `"steady-state"` for participant-reported
post-warmup hot-loop timing or `"startup-inclusive"` (default) for controller
outer wall time.

### Reusable GitHub Actions (`workflow_call`)

```yaml
jobs:
  benchmark:
    needs: prepare
    uses: tosumitdhaka/trishul-snmp-bench/.github/workflows/reusable-bench.yml@v0.2.0
    with:
      manifest-path: manifest.json
      inputs-artifact: bench-inputs
      bench-ref: v0.2.0
      python-version: "3.13"
      warmup: 1
      repeats: 5
      order: balanced-serial
      runs-on: ubuntu-latest
      artifact-name: trishul-bench-evidence
```

## Cohort Rules (`<domain>-<runtime>[-<variant>]`)

A **cohort** is a group of implementations that perform the same work across
the same API surface, value representation, and process boundary.
`bench.py compare` strictly replays every receipt before ranking and **rejects
cross-cohort comparisons** (`core/cohort.py:require_single_cohort`). All 11
canonical cohort slugs are registered in `core/cohort.py:KNOWN_COHORTS`:

| Cohort | Domain | Meaning / Why Separated |
| --- | --- | --- |
| `snmp-python-typed` | SNMP | Pure-Python async SNMP clients preserving public ASN.1/SMI wrapper types (`Integer32`, `Counter64`, `IpAddress`, etc.) |
| `snmp-python-values` | SNMP | Pure-Python SNMP clients returning plain Python primitives (`int`, `bytes`) without ASN.1 wrapper construction |
| `snmp-python-pyo3` | SNMP | Rust core called in-process from Python via PyO3 FFI (Foreign Function Interface; pays Python + FFI boundary) |
| `snmp-python-v1arch` | SNMP | `pysnmp` `v1arch` (`SnmpDispatcher`) — lightweight v1/v2c packets without SNMPv3 USM/LCD engine state |
| `snmp-python-v3arch` | SNMP | `pysnmp` `v3arch` (`SnmpEngine`) — full RFC 3411 engine lifecycle including USM and LCD even on v1/v2c |
| `snmp-rust-native` | SNMP | Pure compiled Rust SNMP binaries built via `runners/snmp-native` (no Python interpreter or FFI in the hot path) |
| `snmp-cli` | SNMP | External OS subprocess SNMP CLI tools (`snmpget`, `snmpbulkwalk`, `snmpset`; pays process spawn + stdout parsing) |
| `smi-python` | SMI | Pure-Python SMI compilers (`trishul-smi`, `pysmi`) |
| `smi-python-pyo3` | SMI | Rust core called in-process from Python via PyO3 FFI (`trishul-smi-rust`) |
| `smi-rust-lib` | SMI | Pure compiled Rust SMI libraries built via `runners/smi-native` (no Python interpreter or FFI in the hot path) |
| `smi-cli` | SMI | External OS subprocess SMI CLI tools (`smidump`, `trishul-smi` CLI; pays process spawn + CLI flag/output overhead) |

Why these boundaries matter:
- **`typed` vs `values`:** Preserving typed ASN.1/SMI objects (`Counter64`, `IpAddress`, `ObjectIdentifier`) requires extra object construction and tag validation compared to returning raw Python `int`/`bytes`.
- **`v1arch` vs `v3arch`:** `pysnmp` ships two distinct architectures — `v1arch` (`SnmpDispatcher`) skips SNMPv3's **USM** (User-based Security Model) and **LCD** (Local Configuration Datastore) state machine, whereas `v3arch` (`SnmpEngine`) initializes and traverses the full RFC 3411 engine even for v1/v2c requests.
- **`pyo3` vs `rust-native`/`smi-rust-lib` vs `cli`:** `pyo3` runs Rust *inside* a Python process (paying Python + FFI marshalling); `rust-native` / `smi-rust-lib` are standalone compiled Rust binaries with no Python runtime; `cli` spawns a fresh OS subprocess per command and parses text stdout.

## Supported SNMP Runtime Benchmarks

Canonical descriptors live under `adapters/snmp/`. Legacy `manager.json`,
`dispatcher.json`, `binding.json`, and `client.py` are retired in `v0.2.0`.

| Runtime / Tool | Adapter Descriptor | Cohort | Declared Capabilities |
| --- | --- | --- | --- |
| `trishul-snmp` (Python) | `adapters/snmp/trishul_snmp.json` | `snmp-python-typed` | `v2c.get.{integer,mixed,mixed-typed,mixed-values,batch20,concurrent32}` |
| `trishul-snmp-rust` (PyO3) | `adapters/snmp/trishul_snmp_rust_py.json` | `snmp-python-pyo3` | `v2c.get.{integer,mixed-values,batch20}` *(value-only Python/Rust FFI; excluded from strict typed ASN.1 profiles)* |
| `pysnmp` (`v1arch` dispatcher) | `adapters/snmp/pysnmp_v1arch.json` | `snmp-python-v1arch` | `v1.get.integer`, `v2c.get.{integer,mixed,mixed-typed,mixed-values,batch20,concurrent32}` |
| `pysnmp` (`v3arch` `SnmpEngine`) | `adapters/snmp/pysnmp_v3arch.json` | `snmp-python-v3arch` | `v1.get.integer`, `v2c.get.{integer,mixed,mixed-typed,mixed-values,batch20,concurrent32}` |
| `puresnmp` (Python) | `adapters/snmp/puresnmp.json` | `snmp-python-values` | `v2c.get.{integer,mixed-values,batch20,concurrent32}` |
| Net-SNMP CLI (`snmpget`/`snmpbulkwalk`/`snmpset`) | `adapters/snmp/netsnmp_cli.json` | `snmp-cli` | `v1.get.integer`, `v2c.get.{integer,mixed,mixed-typed,batch20}`, `v2c.walk.{getnext,bulk200}`, `v2c.set.readback` *(`-m "" -On -r 0`, `MIBDIRS=""`: offline, numeric OIDs, no retries)* |
| Native Rust (`trishul-snmp`, `snmp2`, `async-snmp`) | `adapters/snmp/rust_native.json` | `snmp-rust-native` | `v2c.get.{integer,mixed,batch20,concurrent32}`, `v2c.walk.bulk200`, `v3.usm.get` via `runners/snmp-native` *(feature-gated; SNMPv3 peer via `snmp-peer` in `runners/snmp-native/src/peer.rs`; validated on CI `rust-check` / `native-smoke`)* |

Full `suites/snmp/suite.json` profile catalog (**18 capabilities**):
`snmp.v1.get.integer`, `snmp.v2c.get.integer`, `snmp.v2c.get.mixed` *(retained
legacy alias)*, `snmp.v2c.get.mixed-typed`, `snmp.v2c.get.mixed-values`,
`snmp.v2c.get.batch20`, `snmp.v2c.get.concurrent32`, `snmp.v2c.get.toobig`,
`snmp.v2c.walk.getnext`, `snmp.v2c.walk.bulk200`, `snmp.v2c.set.readback`,
`snmp.v1.trap.send`, `snmp.v2c.trap.send`, `snmp.v2c.trap.receive`,
`snmp.v2c.inform.send`, `snmp.v2c.inform.receive`, `snmp.v2c.agent.capacity`,
and `snmp.v3.usm.get` (optional `transport` `"udp" | "udp6" | "tcp"` and
`allow_ephemeral_ports` params).

## Supported SMI Benchmarks

Canonical descriptors live under `adapters/smi/`. Legacy `tsmi.json` and
`binding.json` are retired in `v0.2.0`. Full `suites/smi/suite.json` catalog
(**5 suite capabilities**): `smi.v2.compile.local-dependency`,
`smi.v2.compile.corpus`, `smi.v2.parity.strict-permissive`,
`smi.v2.determinism.cold`, and `smi.v2.ir.validate`.

| Compiler / Tool | Adapter Descriptor | Cohort | Declared Capabilities |
| --- | --- | --- | --- |
| `trishul-smi` (Python) | `adapters/smi/trishul_smi.json` | `smi-python` | All 5 suite capabilities (`smi.v2.compile.{local-dependency,corpus}`, `smi.v2.parity.strict-permissive`, `smi.v2.determinism.cold`, `smi.v2.ir.validate`) |
| `pysmi` (Python) | `adapters/smi/pysmi.json` | `smi-python` | All 5 suite capabilities |
| `trishul-smi-rust` (PyO3) | `adapters/smi/trishul_smi_rust_py.json` | `smi-python-pyo3` | All 5 suite capabilities |
| `mib-rs` (Rust native) | `adapters/smi/mib_rs.json` | `smi-rust-lib` | `smi.v2.compile.local-dependency`, plus runner-level `smi.v2.{parse,load,emit}` via `runners/smi-native` *(feature-gated)* |
| `trishul-smi` CLI | `adapters/smi/trishul_smi_rust_cli.json` | `smi-cli` | All 5 suite capabilities, plus `smi.v2.{parse,load,emit}` *(`SMIPATH=""`: disables system SMI search paths)* |
| `smidump` (libsmi CLI) | `adapters/smi/smidump.json` | `smi-cli` | All 5 suite capabilities, plus `smi.v2.{parse,load,emit}` *(`SMIPATH=""`: disables system SMI search paths)* |

## Live Benchmark Results (`v0.2.0`)

Measured on **Linux 6.12.105+ x86_64**, **Python 3.11.2**, 2 vCPUs, pinned to a
single core in `controlled` mode (`cpu=0`, 1 GiB virtual-memory cap via
`RLIMIT_AS`), `--order balanced-serial`, `--warmup 1`, with every receipt
cryptographically verified via `bench.py replay` and summarized via
`bench.py compare` + `tools/render_summary.py`. Because `n < 20` repeats per
arm, `p95`/`p99` tails are intentionally suppressed. **Cohorts are never
cross-ranked**: rows from different cohorts represent different API surfaces,
value representations, or process boundaries and are shown side-by-side for
transparency only.

### SNMP Runtime Benchmarks (`snmp.v2c.get.integer` & `snmp.v2c.get.batch20`)

Each `steady-state` repeat executes `warmup_ops=5` followed by `measure_ops=20`
sequential in-process operations (`n=5` measured repeats; `Sequential Rate` is
`1 / per-op latency`, not concurrent throughput). There is intentionally no
`Relative` column because each row belongs to a different cohort; row order is
a visual scan aid only. The `Startup-Inclusive` column is a single cold
subprocess invocation (directional order-of-magnitude context only, not
repeated for ratio ranking) — notice `net-snmp` (compiled C binary) is fastest
on a 1-shot cold run (`104.262 ms`) because it avoids Python interpreter boot
and module imports, even though spawning 20 subprocesses is slowest in
`steady-state` (`85.730 ms`).

| Cohort | Arm | Repeats (`n`) | Steady-State Batch (20 GETs) | Per-Op Latency | Sequential Rate (ops/s) | Startup-Inclusive (1 cold GET) | `batch20` Steady-State (20 × 20-OID PDU) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `snmp-python-pyo3` | `trishul-snmp-rust 0.2.4` | 5 | 0.632 ms | 31.6 µs | 31,665 | 115.224 ms | 3.524 ms (176.2 µs/op) |
| `snmp-python-typed` | `trishul-snmp 0.7.4` | 5 | 2.229 ms | 111.5 µs | 8,971 | 139.342 ms | 7.415 ms (370.7 µs/op) |
| `snmp-python-values` | `puresnmp 2.0.2` | 5 | 4.917 ms | 245.8 µs | 4,068 | 128.003 ms | 15.840 ms (792.0 µs/op) |
| `snmp-python-v1arch` | `pysnmp 7.1.32` (v1arch) | 5 | 8.402 ms | 420.1 µs | 2,380 | 141.271 ms | 39.868 ms (1.99 ms/op) |
| `snmp-python-v3arch` | `pysnmp 7.1.32` (v3arch) | 5 | 9.963 ms | 498.1 µs | 2,007 | 189.331 ms | 42.295 ms (2.11 ms/op) |
| `snmp-cli` | `net-snmp 5.9.3` (`snmpget`) | 5 | 85.730 ms | 4.29 ms | 233 | 104.262 ms | 91.555 ms (4.58 ms/op) |

### Additional SNMP Operations (`mixed`, `v1`, `GETBULK walk-200`, `SET readback`)

Measured in `steady-state` (`warmup_ops=5, measure_ops=20` for GET profiles;
`warmup_ops=2, measure_ops=5` for 200-OID `GETBULK` walk and `SET` readback,
where 1 `walk.bulk200` op is one complete 200-OID walk).

| Profile | Cohort | Arm | Repeats (`n`) | Ops/Batch | Steady-State Batch Median | Per-Op Latency |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `snmp.v2c.get.mixed-typed` | `snmp-python-typed` | `trishul-snmp 0.7.4` | 5 | 20 | 2.407 ms | 120.4 µs |
| `snmp.v2c.get.mixed-typed` | `snmp-python-v1arch` | `pysnmp 7.1.32` (v1arch) | 5 | 20 | 10.008 ms | 500.4 µs |
| `snmp.v2c.get.mixed-typed` | `snmp-python-v3arch` | `pysnmp 7.1.32` (v3arch) | 5 | 20 | 11.851 ms | 592.5 µs |
| `snmp.v2c.get.mixed-typed` | `snmp-cli` | `net-snmp 5.9.3` (`snmpget`) | 5 | 20 | 77.457 ms | 3.87 ms |
| `snmp.v2c.get.mixed-values` | `snmp-python-pyo3` | `trishul-snmp-rust 0.2.4` | 5 | 20 | 0.835 ms | 41.8 µs |
| `snmp.v2c.get.mixed-values` | `snmp-python-typed` | `trishul-snmp 0.7.4` | 5 | 20 | 2.481 ms | 124.0 µs |
| `snmp.v2c.get.mixed-values` | `snmp-python-values` | `puresnmp 2.0.2` | 5 | 20 | 5.697 ms | 284.9 µs |
| `snmp.v1.get.integer` | `snmp-python-v1arch` | `pysnmp 7.1.32` (v1arch) | 3 | 20 | 7.705 ms | 385.3 µs |
| `snmp.v1.get.integer` | `snmp-python-v3arch` | `pysnmp 7.1.32` (v3arch) | 3 | 20 | 11.723 ms | 586.1 µs |
| `snmp.v1.get.integer` | `snmp-cli` | `net-snmp 5.9.3` (`snmpget`) | 3 | 20 | 74.425 ms | 3.72 ms |
| `snmp.v2c.walk.bulk200` (200 OIDs) | `snmp-cli` | `net-snmp 5.9.3` (`snmpbulkwalk`) | 3 | 5 | 73.682 ms | 14.74 ms/walk |
| `snmp.v2c.set.readback` | `snmp-cli` | `net-snmp 5.9.3` (`snmpset`) | 3 | 5 | 22.442 ms | 4.49 ms |

### SMI Compiler Benchmarks (`smi.v2.compile.local-dependency`)

Compiles `COUNTER-READOUT` + `COUNTER-BASE` offline against pinned RFC
`SNMPv2-SMI`, `SNMPv2-TC`, and `SNMPv2-CONF` sources (`n=5` repeats;
`steady-state` runs `warmup_ops=2, measure_ops=10` compilations per repeat).
Within the shared **`smi-python`** cohort, `trishul-smi 0.6.3` is **84.55x
faster** than `pysmi 2.0.2` in steady-state (`2.46 ms` vs `208.31 ms` per
compile). Note that emitted module counts differ by compiler design:
`trishul-smi` emits 2 (target + local dependency only, using built-in base
definitions), `trishul-smi-rust` emits 3 (also emitting `SNMPv2-SMI`), and
`pysmi` emits 5 (emitting all three RFC standards alongside the two targets).

| Cohort | Arm | Repeats (`n`) | Steady-State Batch (10 compiles) | Per-Compile Latency | Within-Cohort Relative | Startup-Inclusive (1 cold compile) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `smi-python` | `trishul-smi 0.6.3` | 5 | 24.637 ms | 2.46 ms | 1.00x | 196.338 ms |
| `smi-python` | `pysmi 2.0.2` | 5 | 2083.091 ms | 208.31 ms | 84.55x | 445.830 ms |
| `smi-python-pyo3` | `trishul-smi-rust 0.1.2` | 5 | 3.525 ms | 352.5 µs | 1.00x | 106.132 ms |

## Documentation & Attribution

- [Python, Rust & CLI usage guide](docs/usage-python-and-rust.md) — setup, locking, cohorts, `steady-state`, and `workflow_call`
- [SNMP profile staging](profiles/snmp/README.md) & [SMI profile staging](profiles/smi/README.md) — staging local wheels/standards
- [Controls, receipts & strict replay](docs/evidence.md) — `schema: 1`/`schema: 2`, `steady-state`, peak RSS (`VmHWM`) & quiet-host (`core/quiet.py`) helpers, and replay invariants
- [Capability decisions & audit disposition](docs/coverage.md) — proof boundaries and deferred scopes
- [Historical archive & errata](docs/history.md) — pinned archival indices and SHA-256 digests
- [Changelog](CHANGELOG.md) — release history
- [Attribution notices](NOTICE.md) & [upstream MIT notice](LICENSES/trishul-snmp-MIT.txt)

## Development Checks & License

Run repository tests with:

```sh
python3 -B -m unittest discover -s tests -v
```

Distributed under the [MIT license](LICENSE).
