# Using `trishul-snmp-bench` with Python, Rust, and Native CLI Tools

This guide covers configuring, locking, running, replaying, and comparing Python libraries, PyO3 bindings, native Rust runner binaries, and native CLI tools using the canonical descriptors and commands in `v0.2.0`.

---

## Architecture & Cohort Rules

`trishul-snmp-bench` keeps its controller completely isolated from benchmarked libraries and tools:

- **Zero third-party dependencies**: `pyproject.toml` declares `dependencies = []` and `requires-python = ">=3.11,<3.16"` (tested on Python `3.11–3.15` in CI; pure stdlib only).
- **Process isolation**: Each participant runs in its own child process with a minimal environment allowlist (`PATH`, `LANG`, `LC_ALL`, `SYSTEMROOT`), plus explicit per-adapter `extra_env` overrides (for example, `MIBDIRS=""` or `SMIPATH=""` for CLI tools).
- **Python runtime isolation**: Python adapters launch with `-I` (isolated mode) and `-B` (no bytecode) against the arm's locked virtualenv interpreter (`{runtime}`).
- **Strict verification & replay**: Every run writes a receipt containing material locks, adapter digests, oracle digests, and verified observations. `bench.py replay` re-checks the receipt without re-running participants.

### Canonical Apples-to-Apples Cohorts (`core/cohort.py`)

Every cohort slug follows `<domain>-<runtime>[-<variant>]` and is registered in `core/cohort.py:KNOWN_COHORTS`. `infer_cohort()` fails closed on unknown combinations, and `require_single_cohort()` rejects cross-cohort rankings:

| Constant | Slug | Meaning |
| --- | --- | --- |
| `SNMP_PYTHON_TYPED` | `snmp-python-typed` | Pure-Python async SNMP clients preserving public ASN.1/SMI tags |
| `SNMP_PYTHON_VALUES` | `snmp-python-values` | Pure-Python SNMP clients returning plain primitives (`int`, `bytes`) |
| `SNMP_PYTHON_PYO3` | `snmp-python-pyo3` | Rust-backed PyO3 SNMP Python bindings (`trishul-snmp-rust`) |
| `SNMP_PYTHON_V1ARCH` | `snmp-python-v1arch` | `pysnmp` `v1arch` dispatcher |
| `SNMP_PYTHON_V3ARCH` | `snmp-python-v3arch` | `pysnmp` `v3arch` `SnmpEngine` |
| `SNMP_RUST_NATIVE` | `snmp-rust-native` | Native Rust SNMP binaries built via `runners/snmp-native` |
| `SNMP_CLI` | `snmp-cli` | External CLI SNMP tools (`snmpget`, `snmpbulkwalk`, `snmpset`) |
| `SMI_PYTHON` | `smi-python` | Pure-Python SMI compilers (`trishul-smi`, `pysmi`) |
| `SMI_PYTHON_PYO3` | `smi-python-pyo3` | Rust-backed PyO3 SMI bindings (`trishul-smi-rust`) |
| `SMI_RUST_LIB` | `smi-rust-lib` | Native Rust SMI libraries built via `runners/smi-native` |
| `SMI_CLI` | `smi-cli` | External CLI SMI tools (`smidump`, `trishul-smi` CLI) |

---

## Using with Python Tools

### 1. Create One Isolated Virtual Environment per Participant / Version

Place downloaded wheels in `$WHEELS` and install strictly with `--no-index --no-deps` inside `$VENV_DIR`:

```sh
python3 -m venv "$VENV_DIR/trishul-snmp-0.7.3"
"$VENV_DIR/trishul-snmp-0.7.3/bin/python" -m pip install --no-index --no-deps \
  "$WHEELS/trishul_snmp-0.7.3-py3-none-any.whl"

python3 -m venv "$VENV_DIR/pysnmp-7.1.38"
"$VENV_DIR/pysnmp-7.1.38/bin/python" -m pip install --no-index --no-deps \
  "$WHEELS/pysnmp-7.1.38-py3-none-any.whl" \
  "$WHEELS/pyasn1-0.6.5-py3-none-any.whl"
```

Keep each venv interpreter symlink intact; `core/identity.py` intentionally preserves the venv path.

### 2. Generate Verified Locks with `bench.py lock` (alias: `inspect`)

Create an identity draft JSON pointing to the venv interpreter and its packages (optionally including local wheel paths):

```json
{
  "runtime": "$VENV_DIR/trishul-snmp-0.7.3/bin/python",
  "packages": [
    {
      "distribution": "trishul-snmp",
      "module": "trishul_snmp",
      "wheel": { "path": "../wheels/trishul_snmp-0.7.3-py3-none-any.whl" }
    }
  ]
}
```

Run `lock` (or `inspect`) to attest installed materials and compute `runtime_sha256`, `environment_sha256`, `version`, `tree_sha256`, and wheel `sha256`:

```sh
python3 -B bench.py lock "$RUN_DIR/identity-draft.json" > "$RUN_DIR/identity-locked.json"
```

Reference pilot builders read `profiles/snmp/arms.json` and `profiles/smi/arms.json`:

```sh
# SNMP pilot (integer, mixed-typed, or mixed-values)
python3 -B profiles/snmp/make_manifest.py integer \
  --wheelhouse "$WHEELS" --venvs "$VENV_DIR" --out "$RUN_DIR/snmp-integer.json"

# SMI pilot (requires pinned standards: SNMPv2-SMI.txt, SNMPv2-TC.txt, SNMPv2-CONF.txt)
python3 -B profiles/smi/make_manifest.py \
  --venvs "$VENV_DIR" --wheelhouse "$WHEELS" --standards "$MIBS" --out "$RUN_DIR/smi-manifest.json"
```

### 3. Canonical Adapter Descriptor Mapping

Legacy `adapters/snmp/{manager,dispatcher,binding}.json`, `adapters/snmp/client.py`, and `adapters/smi/{tsmi,binding}.json` are retired in `v0.2.0`.

#### SNMP Descriptors (`adapters/snmp/*.json`)

| Descriptor | `id` | `interface` | `cohort` | Entry |
| --- | --- | --- | --- | --- |
| `trishul_snmp.json` | `trishul-snmp` | `python-api` | `snmp-python-typed` | `python_clients.py trishul_snmp` |
| `trishul_snmp_rust_py.json` | `trishul-snmp-rust-py` | `python-native-binding` | `snmp-python-pyo3` | `python_clients.py trishul_snmp_rust_py` |
| `puresnmp.json` | `puresnmp` | `python-api` | `snmp-python-values` | `python_clients.py puresnmp` |
| `pysnmp_v1arch.json` | `pysnmp-v1arch` | `python-api` | `snmp-python-v1arch` | `python_clients.py pysnmp_v1arch` |
| `pysnmp_v3arch.json` | `pysnmp-v3arch` | `python-api` | `snmp-python-v3arch` | `python_clients.py pysnmp_v3arch` |
| `rust_native.json` | `rust-native` | `native-executable` | `snmp-rust-native` | `{runtime}` |
| `netsnmp_cli.json` | `netsnmp-cli` | `native-executable` | `snmp-cli` | `netsnmp_cli.py` |

#### SMI Descriptors (`adapters/smi/*.json`)

| Descriptor | `id` | `interface` | `cohort` | Entry |
| --- | --- | --- | --- | --- |
| `trishul_smi.json` | `trishul-smi` | `python-api` | `smi-python` | `compiler.py tsmi` |
| `pysmi.json` | `pysmi` | `python-api` | `smi-python` | `compiler.py pysmi` |
| `trishul_smi_rust_py.json` | `trishul-smi-rust-py` | `python-native-binding` | `smi-python-pyo3` | `compiler.py binding` |
| `mib_rs.json` | `mib-rs` | `native-executable` | `smi-rust-lib` | `{runtime}` |
| `trishul_smi_rust_cli.json` | `trishul-smi-rust-cli` | `native-executable` | `smi-cli` | `native_smi_cli.py trishul-smi` |
| `smidump.json` | `smidump` | `native-executable` | `smi-cli` | `native_smi_cli.py smidump` |

### 4. Profile Options (`allow_ephemeral_ports`, `transport`, `timing_scope`)

- **`allow_ephemeral_ports` (`bool`, default `false`)**: Set in `profile.params` for stateless CLI adapters (`netsnmp-cli`) or per-request UDP clients (`puresnmp`) that open a fresh ephemeral UDP source port per GET.
- **`transport` (`"udp4" | "udp6" | "tcp"`, default `"udp4"`)**: Opt-in transport selector in SNMP `profile.params`.
- **`controls.timing_scope` (`"startup-inclusive" | "steady-state"`, default `"startup-inclusive"`)**:
  - `startup-inclusive`: measures outer fixture setup, process/interpreter startup, API work, and teardown.
  - `steady-state`: sends `timing_scope`, `warmup_ops`, and `measure_ops` inside `payload["context"]`. Every `"status": "ok"` participant response **must** return `"timing": {"scope": "steady-state", "elapsed_ns": int > 0, "ops": measure_ops}` (and if `per_op_ns` is present, `len(per_op_ns) == ops` and `elapsed_ns >= sum(per_op_ns)`).

### 5. Plan, Run, Replay, and Compare

```sh
python3 -B bench.py plan "$RUN_DIR/manifest.json"
python3 -B bench.py run "$RUN_DIR/manifest.json" --out "$RUN_DIR/receipt.json" \
  --warmup 1 --repeats 5 --order balanced-serial --drift-control trishul-snmp-0.7.3
python3 -B bench.py replay "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json"
python3 -B bench.py compare "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json"
```

Supported `bench.py run` flags:
- `--out PATH` (required): exclusive receipt output file path.
- `--warmup INT` (default `0`): warmup runs per arm before measured repeats.
- `--repeats INT` (default `1`): measured repeats per arm.
- `--order {balanced-serial,serial}` (default `balanced-serial`): execution scheduling order.
- `--drift-control ARM_ID` (optional): repeat a pinned control arm to detect host drift.

---

## Using with Rust & Native CLI Tools

### 1. Building Native Rust Runners

Both crates use Rust edition `2024`, MSRV `1.88`, `publish = false`, and `default = []`. Feature-gated arms carry explicit `compile_error!` guards when misconfigured, and are validated on GitHub Actions `rust-check` and `native-smoke`.

- **`runners/snmp-native/Cargo.toml`**: `arm-trishul-v2c` (`trishul-snmp 0.2.4`), `arm-trishul-v3` (`trishul-snmp/v3`), `arm-snmp2` (`snmp2 0.5.3`, `default-features = false, features = ["tokio", "crypto-rust", "heap_buffers"]`), `arm-async-snmp` (`async-snmp 0.1`).
- **`runners/smi-native/Cargo.toml`**: `arm-trishul-smi` (`trishul-smi 0.1.2`), `arm-mib-rs` (`mib-rs 0.1`).

```sh
cargo build --release --manifest-path runners/snmp-native/Cargo.toml --features arm-trishul-v2c
cargo build --release --manifest-path runners/smi-native/Cargo.toml --features arm-trishul-smi
```

### 2. Locking Native Executables (`bench.py lock`)

`core/identity.py` supports three `executable.version_mode` values: `json` (default ELF returning `{"name", "version"}`), `regex` (named group `(?P<version>...)` checked via `core/common.py:detect_cli_version()`, requiring exit code `0`), and `wrapper` (pins both wrapper interpreter `runtime_sha256` and native `target_sha256`).

Optional `executable.build` provenance fields: `source_vcs_rev`, `lockfile_sha256`, `compiler`, `features` (sorted unique), and `linked_libs`.

### 3. Native CLI Peers

- **Net-SNMP CLI (`adapters/snmp/netsnmp_cli.json`, cohort `snmp-cli`)**: Invokes `snmpget`, `snmpbulkwalk`, and `snmpset` with `-m "" -On -r 0` and `MIBDIRS=""`.
- **Native SMI CLIs (`adapters/smi/trishul_smi_rust_cli.json`, `adapters/smi/smidump.json`, cohort `smi-cli`)**: Invokes `trishul-smi` and `smidump` with `SMIPATH=""` and explicit staged input directories.

---

## Automating in Other Repos (`workflow_call`)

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

Render Markdown summaries with `tools/render_summary.py`:

```sh
python3 -B bench.py compare "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json" > "$RUN_DIR/compare.json"
python3 -B tools/render_summary.py "$RUN_DIR/compare.json" >> "$GITHUB_STEP_SUMMARY"
```

Outputs exposed by `reusable-bench.yml`: `receipt-sha256` and `artifact-name`.
