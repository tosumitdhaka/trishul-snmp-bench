# Using `trishul-snmp-bench` with Python, Rust, and Native CLI Tools

This guide covers configuring, locking, running, replaying, and comparing Python libraries, PyO3 bindings, native Rust runner binaries, and CLI tools using the canonical descriptors and commands in `v0.2.0`.

---

## Architecture & Cohort Rules

`trishul-snmp-bench` keeps its controller completely isolated from benchmarked libraries and tools:

- **Zero third-party dependencies**: `pyproject.toml` declares `dependencies = []` and `requires-python = ">=3.11,<3.16"` (tested on Python `3.11–3.15` in CI; pure stdlib only).
- **Process isolation**: Each participant runs in its own child process with a minimal environment allowlist (`PATH`, `LANG`, `LC_ALL`, `SYSTEMROOT`), plus explicit per-adapter `extra_env` overrides (for example, `MIBDIRS=""` or `SMIPATH=""` to disable system MIB/SMI search paths for CLI tools).
- **Python runtime isolation**: Python adapters launch with `-I` (isolated mode) and `-B` (no bytecode) against the arm's locked virtualenv interpreter (`{runtime}`).
- **Strict verification & replay**: Every run writes a receipt containing locked binary/package hashes, adapter file hashes, expected-answer (`oracle`) hashes, and verified observations. `bench.py replay` (with optional `--artifact-dir DIR` for `aux_proofs`) re-checks the receipt offline without re-running participants.

### Symmetric 4-Class Cohorts (`core/cohort.py`)

Both SNMP and SMI use the same **4 runtime-boundary classes** registered in `core/cohort.py:PRIMARY_COHORTS`, plus 2 sub-branch cohorts (`snmp-python-typed` and `snmp-python-values`) under `snmp-python-native`. `infer_cohort()` raises `ValueError` instead of guessing on unknown combinations, and `require_single_cohort()` rejects cross-cohort rankings:

| Constant | Slug | Meaning |
| --- | --- | --- |
| `SNMP_PYTHON_NATIVE` | `snmp-python-native` | Pure-Python SNMP libraries (`trishul-snmp`, `pysnmp-v1arch`, `pysnmp-v3arch`, `puresnmp`); `value_contract` flags `"typed"` vs `"values"` |
| `SNMP_PYTHON_TYPED` | `snmp-python-typed` | Sub-branch of `snmp-python-native` isolating ASN.1/SMI typed wrapper clients |
| `SNMP_PYTHON_VALUES` | `snmp-python-values` | Sub-branch of `snmp-python-native` isolating plain-primitive (`int`, `bytes`) clients |
| `SNMP_PYTHON_PYO3` | `snmp-python-pyo3` | Rust-backed PyO3 SNMP Python bindings (`trishul-snmp-rust`; pays Python + FFI boundary) |
| `SNMP_RUST_NATIVE` | `snmp-rust-native` | Native compiled Rust SNMP binaries built via `runners/snmp-native` (no Python or FFI in hot path) |
| `SNMP_CLI` | `snmp-cli` | External OS subprocess CLI SNMP tools (`tsnmp-py-cli`, `tsnmp-rust-cli`, `netsnmp-cli`) |
| `SMI_PYTHON_NATIVE` | `smi-python-native` | Pure-Python SMI compilers (`trishul-smi`, `pysmi`) |
| `SMI_PYTHON_PYO3` | `smi-python-pyo3` | Rust-backed PyO3 SMI bindings (`trishul-smi-rust`; pays Python + FFI boundary) |
| `SMI_RUST_NATIVE` | `smi-rust-native` | Native compiled Rust SMI libraries built via `runners/smi-native` (no Python or FFI in hot path) |
| `SMI_CLI` | `smi-cli` | External OS subprocess CLI SMI tools (`tsmi-py-cli`, `tsmi-rust-cli`, `smidump`, `pysmi-cli`) |

Library-specific architectures (`pysnmp-v1arch` vs `pysnmp-v3arch`) and language-specific CLIs (`tsnmp-py-cli` vs `tsnmp-rust-cli`, `tsmi-py-cli` vs `tsmi-rust-cli`) are distinct **adapters/arms** inside their shared runtime class rather than separate library-branded cohorts.

---

## Using with Python Tools

### 1. Create One Isolated Virtual Environment per Participant / Version

Place downloaded wheels in `$WHEELS` and install strictly with `--no-index --no-deps` inside `$VENV_DIR`:

```sh
python3 -m venv "$VENV_DIR/trishul-snmp-0.7.4"
"$VENV_DIR/trishul-snmp-0.7.4/bin/python" -m pip install --no-index --no-deps \
  "$WHEELS/trishul_snmp-0.7.4-py3-none-any.whl"

python3 -m venv "$VENV_DIR/pysnmp-7.1.32"
"$VENV_DIR/pysnmp-7.1.32/bin/python" -m pip install --no-index --no-deps \
  "$WHEELS/pysnmp-7.1.32-py3-none-any.whl" \
  "$WHEELS/pyasn1-0.6.5-py3-none-any.whl"
```

Keep each venv interpreter symlink intact; `core/identity.py` intentionally preserves the venv path.

### 2. Generate Verified Locks with `bench.py lock` (alias: `inspect`)

Create an identity draft JSON pointing to the venv interpreter and its packages (optionally including local wheel paths):

```json
{
  "runtime": "$VENV_DIR/trishul-snmp-0.7.4/bin/python",
  "packages": [
    {
      "distribution": "trishul-snmp",
      "module": "trishul_snmp",
      "wheel": { "path": "../wheels/trishul_snmp-0.7.4-py3-none-any.whl" }
    }
  ]
}
```

Run `lock` (or `inspect`) to attest installed materials and compute `runtime_sha256`, `environment_sha256`, `version`, `tree_sha256`, and wheel `sha256`:

```sh
python3 -B bench.py lock "$RUN_DIR/identity-draft.json" > "$RUN_DIR/identity-locked.json"
```

Reference profile builders read `profiles/snmp/arms.json` and `profiles/smi/arms.json`:

```sh
# SNMP profile (integer, mixed-typed, or mixed-values)
python3 -B profiles/snmp/make_manifest.py integer \
  --wheelhouse "$WHEELS" --venvs "$VENV_DIR" --out "$RUN_DIR/snmp-integer.json"

# SMI profile (requires pinned standards: SNMPv2-SMI.txt, SNMPv2-TC.txt, SNMPv2-CONF.txt)
python3 -B profiles/smi/make_manifest.py \
  --venvs "$VENV_DIR" --wheelhouse "$WHEELS" --standards "$MIBS" --out "$RUN_DIR/smi-manifest.json"
```

### 3. Canonical Adapter Descriptor Mapping

Legacy `adapters/snmp/{manager,dispatcher,binding}.json`, `adapters/snmp/client.py`, and `adapters/smi/{tsmi,binding}.json` are retired in `v0.2.0`.

#### SNMP Descriptors (`adapters/snmp/*.json`)

| Descriptor | `id` | `interface` | `cohort` | `value_contract` | Entry |
| --- | --- | --- | --- | --- | --- |
| `trishul_snmp.json` | `trishul-snmp` | `python-api` | `snmp-python-native` | `typed` | `python_clients.py trishul_snmp` |
| `pysnmp_v1arch.json` | `pysnmp-v1arch` | `python-api` | `snmp-python-native` | `typed` | `python_clients.py pysnmp_v1arch` |
| `pysnmp_v3arch.json` | `pysnmp-v3arch` | `python-api` | `snmp-python-native` | `typed` | `python_clients.py pysnmp_v3arch` |
| `puresnmp.json` | `puresnmp` | `python-api` | `snmp-python-native` | `values` | `python_clients.py puresnmp` |
| `trishul_snmp_rust_py.json` | `trishul-snmp-rust-py` | `python-native-binding` | `snmp-python-pyo3` | `values` | `python_clients.py trishul_snmp_rust_py` |
| `rust_native.json` | `rust-native` | `native-executable` | `snmp-rust-native` | — | `{runtime}` |
| `tsnmp_py_cli.json` | `tsnmp-py-cli` | `native-executable` | `snmp-cli` | — | `tsnmp_cli.py tsnmp-py` |
| `tsnmp_rust_cli.json` | `tsnmp-rust-cli` | `native-executable` | `snmp-cli` | — | `tsnmp_cli.py tsnmp-rust` |
| `netsnmp_cli.json` | `netsnmp-cli` | `native-executable` | `snmp-cli` | — | `netsnmp_cli.py` |

#### SMI Descriptors (`adapters/smi/*.json`)

| Descriptor | `id` | `interface` | `cohort` | Entry |
| --- | --- | --- | --- | --- |
| `trishul_smi.json` | `trishul-smi` | `python-api` | `smi-python-native` | `compiler.py trishul_smi` |
| `pysmi.json` | `pysmi` | `python-api` | `smi-python-native` | `compiler.py pysmi` |
| `trishul_smi_rust_py.json` | `trishul-smi-rust-py` | `python-native-binding` | `smi-python-pyo3` | `compiler.py binding` |
| `mib_rs.json` | `mib-rs` | `native-executable` | `smi-rust-native` | `{runtime}` |
| `tsmi_py_cli.json` | `tsmi-py-cli` | `native-executable` | `smi-cli` | `native_smi_cli.py tsmi-py` |
| `tsmi_rust_cli.json` | `tsmi-rust-cli` | `native-executable` | `smi-cli` | `native_smi_cli.py tsmi-rust` |
| `smidump.json` | `smidump` | `native-executable` | `smi-cli` | `native_smi_cli.py smidump` |
| `pysmi_cli.json` | `pysmi-cli` | `native-executable` | `smi-cli` | `native_smi_cli.py pysmi-cli` |

### 4. Profile Options (`allow_ephemeral_ports`, `transport`, `timing_scope`)

- **`allow_ephemeral_ports` (`bool`, default `false`)**: Set in `profile.params` for stateless CLI adapters (`netsnmp-cli`, `tsnmp-py-cli`) or per-request UDP clients (`puresnmp`) that open a fresh ephemeral UDP source port per GET.
- **`transport` (`"udp" | "udp6" | "tcp"`, default `"udp"`)**: Opt-in transport selector in SNMP `profile.params`.
- **`controls.timing_scope` (`"startup-inclusive" | "steady-state"`, default `"startup-inclusive"`)**: Requires `controls.mode: "controlled"` with a nonnegative `cpu` (`core/controls.py`).
  - `startup-inclusive`: measures outer fixture setup, process/interpreter startup, API work, and teardown.
  - `steady-state`: sends `timing_scope`, `warmup_ops`, and `measure_ops` inside `payload["context"]`. Every `"status": "ok"` participant response **must** return `"timing": {"scope": "steady-state", "elapsed_ns": int > 0, "ops": measure_ops}` (and if `per_op_ns` is present, `len(per_op_ns) == ops` and `elapsed_ns >= sum(per_op_ns)`).

### 5. Plan, Run, Replay, and Compare

```sh
python3 -B bench.py plan "$RUN_DIR/manifest.json"
python3 -B bench.py run "$RUN_DIR/manifest.json" --out "$RUN_DIR/receipt.json" \
  --warmup 1 --repeats 5 --order balanced-serial --drift-control trishul-snmp-0.7.4
python3 -B bench.py replay "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json" \
  --artifact-dir "$RUN_DIR/artifacts"
python3 -B bench.py compare "$RUN_DIR/manifest.json" "$RUN_DIR/receipt.json" \
  --pair "$RUN_DIR/other-manifest.json" "$RUN_DIR/other-receipt.json" \
  --artifact-dir "$RUN_DIR/artifacts"
```

Supported CLI flags:
- `run`: `--out PATH` (required exclusive receipt output file), `--warmup INT` (default `0`), `--repeats INT` (default `1`), `--order {balanced-serial,serial}` (default `balanced-serial`, alternating AB/BA across repeats to cancel host drift), `--drift-control ARM_ID` (optional pinned control arm).
- `replay`: optional `--artifact-dir DIR` to verify content-addressed `aux_proofs` on disk.
- `compare`: optional repeatable `--pair MANIFEST RECEIPT` to merge same-profile/same-oracle receipts, plus optional `--artifact-dir DIR`.

---

## Using with Rust & Native CLI Tools

### 1. Building Native Rust Runners

Both crates use Rust edition `2024`, MSRV (Minimum Supported Rust Version) `1.88`, `publish = false`, and `default = []`. Feature-gated arms carry explicit `compile_error!` guards when misconfigured, and are validated on GitHub Actions `rust-check` and `native-smoke`.

- **`runners/snmp-native/Cargo.toml`**: `arm-trishul-v2c` (`trishul-snmp 0.2.4`), `arm-trishul-v3` (`trishul-snmp/v3`), `arm-snmp2` (`snmp2 0.5.3`, `default-features = false, features = ["tokio", "crypto-rust", "heap_buffers"]`), `arm-async-snmp` (`async-snmp 0.1`), plus binary `snmp-peer` (`src/peer.rs`).
- **`runners/smi-native/Cargo.toml`**: `arm-trishul-smi` (`trishul-smi 0.1.2`), `arm-mib-rs` (`mib-rs 0.1`).

```sh
cargo build --release --manifest-path runners/snmp-native/Cargo.toml --features arm-trishul-v2c
cargo build --release --manifest-path runners/smi-native/Cargo.toml --features arm-trishul-smi
```

### 2. Locking Native Executables (`bench.py lock`)

`core/identity.py` supports three `executable.version_mode` values: `json` (default executable returning `{"name", "version"}`), `regex` (named group `(?P<version>...)` checked via `core/common.py:detect_cli_version()`, requiring exit code `0`), and `wrapper` (for script-wrapped binaries, pinning both wrapper interpreter `runtime_sha256` and native `target_sha256`).

Optional `executable.build` provenance fields: `source_vcs_rev`, `lockfile_sha256`, `compiler`, `features` (sorted unique), and `linked_libs`.

### 3. CLI Peers (`snmp-cli` & `smi-cli`)

- **SNMP CLIs (`cohort: snmp-cli`):** `tsnmp-py-cli` (`adapters/snmp/tsnmp_py_cli.json`), `tsnmp-rust-cli` (`adapters/snmp/tsnmp_rust_cli.json`), and `netsnmp-cli` (`adapters/snmp/netsnmp_cli.json`, invoking `snmpget`/`snmpbulkwalk`/`snmpset` with `-m "" -On -r 0` and `MIBDIRS=""`).
- **SMI CLIs (`cohort: smi-cli`):** `tsmi-py-cli` (`adapters/smi/tsmi_py_cli.json`), `tsmi-rust-cli` (`adapters/smi/tsmi_rust_cli.json`), `smidump` (`adapters/smi/smidump.json`), and `pysmi-cli` (`adapters/smi/pysmi_cli.json`, invoking `mibdump`), all isolated with `SMIPATH=""` and explicit staged input directories.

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
