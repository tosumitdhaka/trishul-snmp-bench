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
# 1. Attest and lock a local installation (alias: `inspect`)
python3 -B bench.py lock identity-draft.json > "$RUN_DIR/identity-locked.json"

# 2. Validate manifest, run balanced AB/BA repeats, strictly replay, and compare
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

Use `--warmup N --repeats M --order balanced-serial|serial` (plus optional
`--drift-control ARM_ID`) on `run` to emit a `schema: 2` receipt with
`timing_distribution`, `samples_ns`, and optional content-addressed
`aux_proofs` artifacts (`core/artifacts.py`). Single-shot runs (`--warmup 0
--repeats 1`) emit `schema: 1` receipts. Set `controls.timing_scope` to
`"steady-state"` for participant-reported post-warmup hot-loop timing or
`"startup-inclusive"` (default) for controller outer wall time.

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

`bench.py compare` strictly replays every receipt before ranking and **rejects
cross-cohort comparisons** (`core/cohort.py:require_single_cohort`). Every
cohort slug is registered in `core/cohort.py:KNOWN_COHORTS`:

| Cohort | Domain | Meaning / Why Separated |
| --- | --- | --- |
| `snmp-python-typed` | SNMP | Pure-Python async SNMP clients preserving public ASN.1/SMI tags |
| `snmp-python-values` | SNMP | Pure-Python SNMP clients returning plain primitives (`int`, `bytes`) |
| `snmp-python-pyo3` | SNMP | Rust-backed PyO3 Python bindings (`trishul-snmp-rust`) |
| `snmp-python-v1arch` | SNMP | `pysnmp` `v1arch` `SnmpDispatcher` (no USM/LCD engine overhead) |
| `snmp-python-v3arch` | SNMP | `pysnmp` `v3arch` `SnmpEngine` (full USM/LCD engine lifecycle) |
| `snmp-rust-native` | SNMP | Native Rust SNMP binaries built via `runners/snmp-native` |
| `snmp-cli` | SNMP | External SNMP CLI executables (`snmpget`, `snmpbulkwalk`, `snmpset`) |
| `smi-python` | SMI | Pure-Python SMI compilers (`trishul-smi`, `pysmi`) |
| `smi-python-pyo3` | SMI | Rust-backed PyO3 SMI bindings (`trishul-smi-rust`) |
| `smi-rust-lib` | SMI | Native Rust SMI libraries built via `runners/smi-native` |
| `smi-cli` | SMI | External SMI CLI executables (`smidump`, `trishul-smi` CLI) |

## Supported SNMP Runtime Benchmarks

Canonical descriptors live under `adapters/snmp/`. Legacy `manager.json`,
`dispatcher.json`, `binding.json`, and `client.py` are retired in `v0.2.0`.

| Runtime / Tool | Adapter Descriptor | Cohort | Profiles |
| --- | --- | --- | --- |
| `trishul-snmp` (Python) | `adapters/snmp/trishul_snmp.json` | `snmp-python-typed` | `v1.get.integer`, `v2c.get.{integer,mixed-typed,mixed-values,batch20,concurrent32,toobig}`, `v2c.walk.{getnext,bulk200}`, `v2c.set.readback`, traps/informs/agent capacity *(per adapter caps)* |
| `trishul-snmp-rust` (PyO3) | `adapters/snmp/trishul_snmp_rust_py.json` | `snmp-python-pyo3` | `v2c.get.{integer,mixed-values,batch20}` (value-only FFI; excluded from strict typed profiles) |
| `pysnmp` (`v1arch` dispatcher) | `adapters/snmp/pysnmp_v1arch.json` | `snmp-python-v1arch` | `v1.get.integer`, `v2c.get.{integer,mixed-typed,mixed-values,batch20,concurrent32}` |
| `pysnmp` (`v3arch` `SnmpEngine`) | `adapters/snmp/pysnmp_v3arch.json` | `snmp-python-v3arch` | `v1.get.integer`, `v2c.get.{integer,mixed-typed,batch20,concurrent32}`, `v3.usm.get` *(when engine peer available)* |
| `puresnmp` (Python) | `adapters/snmp/puresnmp.json` | `snmp-python-values` | `v2c.get.{integer,mixed-values,batch20,concurrent32}` |
| Net-SNMP CLI (`snmpget`/`snmpbulkwalk`/`snmpset`) | `adapters/snmp/netsnmp_cli.json` | `snmp-cli` | `v1.get.integer`, `v2c.get.{integer,mixed-typed,batch20}`, `v2c.walk.bulk200`, `v2c.set.readback` (`-m "" -On -r 0`, `MIBDIRS=""`) |
| Native Rust (`trishul-snmp`, `snmp2`, `async-snmp`) | `adapters/snmp/rust_native.json` | `snmp-rust-native` | `v2c.get.{integer,mixed-typed,batch20,concurrent32}`, `v2c.walk.bulk200`, `v3.usm.get` via `runners/snmp-native` *(feature-gated; validated on GitHub Actions `rust-check` / `native-smoke`)* |

Full `suites/snmp/suite.json` profile catalog includes:
`snmp.v1.get.integer`, `snmp.v2c.get.integer`, `snmp.v2c.get.mixed-typed`,
`snmp.v2c.get.mixed-values`, `snmp.v2c.get.batch20`, `snmp.v2c.get.concurrent32`,
`snmp.v2c.get.toobig`, `snmp.v2c.walk.getnext`, `snmp.v2c.walk.bulk200`,
`snmp.v2c.set.readback`, `snmp.v1.trap.send`, `snmp.v2c.trap.send`,
`snmp.v2c.trap.receive`, `snmp.v2c.inform.send`, `snmp.v2c.inform.receive`,
`snmp.v2c.agent.capacity`, and `snmp.v3.usm.get` (optional `udp6`/`tcp` transport
and `allow_ephemeral_ports` params).

## Supported SMI Benchmarks

Canonical descriptors live under `adapters/smi/`. Legacy `tsmi.json` and
`binding.json` are retired in `v0.2.0`.

| Compiler / Tool | Adapter Descriptor | Cohort | Profiles |
| --- | --- | --- | --- |
| `trishul-smi` (Python) | `adapters/smi/trishul_smi.json` | `smi-python` | `smi.v2.compile.local-dependency`, `corpus`, `parity.strict-permissive`, `determinism.cold`, `ir.validate` |
| `pysmi` (Python) | `adapters/smi/pysmi.json` | `smi-python` | `smi.v2.compile.local-dependency`, `corpus`, `determinism.cold` |
| `trishul-smi-rust` (PyO3) | `adapters/smi/trishul_smi_rust_py.json` | `smi-python-pyo3` | `smi.v2.compile.local-dependency`, `corpus`, `parity.strict-permissive`, `determinism.cold`, `ir.validate` |
| `mib-rs` (Rust native) | `adapters/smi/mib_rs.json` | `smi-rust-lib` | `smi.v2.compile.local-dependency`, `corpus`, `determinism.cold` via `runners/smi-native` *(feature-gated)* |
| `trishul-smi` CLI | `adapters/smi/trishul_smi_rust_cli.json` | `smi-cli` | `smi.v2.compile.local-dependency`, `corpus`, `determinism.cold` (`SMIPATH=""`) |
| `smidump` (libsmi CLI) | `adapters/smi/smidump.json` | `smi-cli` | `smi.v2.compile.local-dependency`, `corpus`, `determinism.cold` (`SMIPATH=""`) |

## Live Benchmark Results (`v0.2.0`)

Results in this section are generated directly from `bench.py compare` +
`tools/render_summary.py` on reproducible local runs. Warning banners appear
whenever `controls.mode=functional` or `timing_scope=startup-inclusive`, and
`p95`/`p99` tails are suppressed whenever `n < 20`.

### SNMP (`snmp.v2c.get.*`)
_Live `v0.2.0` tables will be populated during final integration verification._

### SMI (`smi.v2.compile.*`)
_Live `v0.2.0` tables will be populated during final integration verification._

## Documentation & Attribution

- [Python, Rust & CLI usage guide](docs/usage-python-and-rust.md) — setup, locking, cohorts, `steady-state`, and `workflow_call`
- [SNMP profile staging](profiles/snmp/README.md) & [SMI profile staging](profiles/smi/README.md) — staging local wheels/standards
- [Controls, receipts & strict replay](docs/evidence.md) — `schema: 1`/`schema: 2`, `steady-state`, `VmHWM`, `core/quiet.py`, and replay invariants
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
