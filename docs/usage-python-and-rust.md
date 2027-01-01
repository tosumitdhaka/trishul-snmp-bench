# Using `trishul-snmp-bench` with Python, Rust, and Native CLI Tools

This guide covers configuring, locking, running, replaying, and comparing Python libraries, PyO3 bindings, native Rust runner binaries, and native CLI tools using the real descriptors and commands in this repository (`v0.1.5`).

---

## Architecture & Cohort Rules

`trishul-snmp-bench` keeps its controller completely isolated from benchmarked libraries and tools:

- **Zero third-party dependencies**: `pyproject.toml` declares `dependencies = []` and `requires-python = ">=3.11"` (tested on Python 3.11–3.15 in CI; pure stdlib only).
- **Process isolation**: Each participant runs in its own child process with a minimal environment allowlist (`PATH`, `LANG`, `LC_ALL`, `SYSTEMROOT`), plus explicit per-adapter `extra_env` overrides (for example, `MIBDIRS=""` or `SMIPATH=""` for CLI tools).
- **Python runtime isolation**: Python adapters are enforced by `core/manifest.py` to launch with `-I` (isolated mode) and `-B` (no bytecode) against the arm's locked virtualenv interpreter (`{runtime}`).
- **Strict verification & replay**: Every run writes a receipt containing material locks (`lock_sha256`), adapter digests, oracle digests, and verified observations. `bench.py replay` re-checks the receipt without re-running participants.

### Apples-to-Apples Cohorts

Cohorts prevent comparing incomparable APIs or execution boundaries in the same ranking (`core/cohort.py`). Every cohort identifier must match `[a-z0-9-]+`.

`KNOWN_COHORTS` defined in `core/cohort.py`:

| Cohort | Meaning |
| --- | --- |
| `python-snmp-typed` | Python SNMP APIs that return public ASN.1-typed bindings |
| `python-snmp-values` | Python SNMP APIs/bindings that return plain Python primitives (`int`, `bytes`) |
| `rust-snmp-native` | Native Rust SNMP runner executable (`runners/snmp-native`) |
| `cli-snmp` | External SNMP CLI executables (`snmpget`, `snmpbulkwalk`, `snmpset`) |
| `python-smi` | Python SMI compilers and Python-imported native SMI bindings |
| `rust-smi-lib` | Native Rust SMI runner executable (`runners/smi-native`) |
| `native-smi-cli` | External SMI CLI executables (`trishul-smi`, `smidump`) |

Two additional descriptor-declared cohorts appear in `adapters/snmp/`:

| Cohort | Descriptor | Notes |
| --- | --- | --- |
| `python-snmp-v1arch` | `adapters/snmp/pysnmp_v1arch.json` | Separates PySNMP `v1arch` from `v3arch` and `python-snmp-typed` |
| `python-snmp-v3arch` | `adapters/snmp/pysnmp_v3arch.json` | Separates PySNMP `v3arch` from `v1arch` and `python-snmp-typed` |

If an arm or descriptor omits `cohort`, `core/manifest.py` calls `core.cohort.infer_cohort(suite_id, interface, profile_id)` to assign a deterministic default (`native-executable` -> `native-smi-cli` / `cli-snmp`; `python-native-binding` or `"values"` -> `python-snmp-values`; `python-api` -> `python-snmp-typed` / `python-smi`). Cross-cohort comparisons are rejected by `core.cohort.require_single_cohort()`.

---

## Using with Python Tools

### 1. Create One Isolated Virtual Environment per Participant / Version

Do not install multiple versions or competing libraries into the controller's environment. Place downloaded wheels in a local wheelhouse and install strictly with `--no-index --no-deps`:

```sh
python3 -m venv "$VENVS/trishul-snmp-0.2.4"
"$VENVS/trishul-snmp-0.2.4/bin/python" -m pip install --no-index --no-deps \
  "$WHEELS/trishul_snmp-0.2.4-py3-none-any.whl"

python3 -m venv "$VENVS/pysnmp-7.1"
"$VENVS/pysnmp-7.1/bin/python" -m pip install --no-index --no-deps \
  "$WHEELS/pysnmp-7.1.22-py3-none-any.whl" \
  "$WHEELS/pyasn1-0.6.1-py3-none-any.whl"
```

Keep the venv executable symlink intact (do not resolve it to the base system Python); `core/identity.py` intentionally preserves the venv path.

### 2. Generate Verified Locks with `bench.py inspect`

Create an identity draft JSON pointing to the venv interpreter and its packages (optionally including local wheel paths):

```json
{
  "runtime": "/path/to/venvs/trishul-snmp-0.2.4/bin/python",
  "packages": [
    {
      "distribution": "trishul-snmp",
      "module": "trishul_snmp",
      "wheel": { "path": "../wheels/trishul_snmp-0.2.4-py3-none-any.whl" }
    }
  ]
}
```

Run `inspect` to attest installed materials inside the target interpreter and compute `runtime_sha256`, `environment_sha256`, `version`, `tree_sha256`, and wheel `sha256`:

```sh
python3 -B bench.py inspect /tmp/identity-draft.json > /tmp/identity-locked.json
```

For SNMP and SMI reference pilots, helper builders automate draft inspection from `profiles/snmp/arms.json` and `profiles/smi/arms.json`:

```sh
# SNMP pilot (integer, mixed, or mixed-values)
python3 -B profiles/snmp/make_manifest.py integer \
  --wheelhouse "$WHEELS" --venvs "$VENVS" --out "$RUN/snmp-integer.json"

# SMI pilot (requires pinned Net-SNMP standards: SNMPv2-SMI.txt, SNMPv2-TC.txt, SNMPv2-CONF.txt)
python3 -B profiles/smi/make_manifest.py \
  --venvs "$VENVS" --wheelhouse "$WHEELS" --standards "$MIBS" --out "$RUN/smi-manifest.json"
```

### 3. Adapter Descriptor Mapping

#### SNMP Descriptors (`adapters/snmp/*.json`)

| Descriptor | `id` | `interface` | `cohort` | Script / Entry |
| --- | --- | --- | --- | --- |
| `manager.json` | `manager` | `python-api` | *(inferred: `python-snmp-typed`)* | `client.py manager` |
| `dispatcher.json` | `dispatcher` | `python-api` | *(inferred: `python-snmp-typed`)* | `client.py dispatcher` |
| `binding.json` | `binding` | `python-native-binding` | *(inferred: `python-snmp-values`)* | `client.py binding` |
| `trishul_snmp.json` | `trishul-snmp` | `python-api` | `python-snmp-typed` | `python_clients.py trishul_snmp` |
| `trishul_snmp_rust_py.json` | `trishul-snmp-rust-py` | `python-native-binding` | `python-snmp-values` | `python_clients.py trishul_snmp_rust_py` |
| `puresnmp.json` | `puresnmp` | `python-api` | `python-snmp-values` | `python_clients.py puresnmp` |
| `pysnmp_v1arch.json` | `pysnmp-v1arch` | `python-api` | `python-snmp-v1arch` | `python_clients.py pysnmp_v1arch` |
| `pysnmp_v3arch.json` | `pysnmp-v3arch` | `python-api` | `python-snmp-v3arch` | `python_clients.py pysnmp_v3arch` |
| `rust_native.json` | `rust-native` | `native-executable` | `rust-snmp-native` | `{runtime}` |
| `netsnmp_cli.json` | `netsnmp-cli` | `native-executable` | `cli-snmp` | `netsnmp_cli.py` |

#### SMI Descriptors (`adapters/smi/*.json`)

| Descriptor | `id` | `interface` | `cohort` | Script / Entry |
| --- | --- | --- | --- | --- |
| `tsmi.json` | `tsmi` | `python-api` | *(inferred: `python-smi`)* | `compiler.py tsmi` |
| `pysmi.json` | `pysmi` | `python-api` | *(inferred: `python-smi`)* | `compiler.py pysmi` |
| `binding.json` | `binding` | `python-native-binding` | *(inferred: `python-smi`)* | `compiler.py binding` |
| `trishul_smi_rust_py.json` | `trishul-smi-rust-py` | `python-native-binding` | `python-smi` | `compiler.py binding` |
| `mib_rs.json` | `mib-rs` | `native-executable` | `rust-smi-lib` | `{runtime}` |
| `trishul_smi_rust_cli.json` | `trishul-smi-rust-cli` | `native-executable` | `native-smi-cli` | `native_smi_cli.py trishul-smi` |
| `smidump.json` | `smidump` | `native-executable` | `native-smi-cli` | `native_smi_cli.py smidump` |

Note on `profiles/smi/README.md` semantics: Python TSMI, TSMI Rust PyO3 bindings, and PySMI produce different emitted module counts (for example, 2 vs 3 vs 5 on `COUNTER-READOUT`) and expose different warning/missing-dependency metadata. Verify functional equivalence against the oracle and keep native Rust CLI / `mib-rs` in their own cohorts.

### 4. Plan, Run, Replay, and Compare

From the repository root (using a fresh output path for `--out`):

```sh
python3 -B bench.py plan "$RUN/manifest.json"
python3 -B bench.py run "$RUN/manifest.json" --out "$RUN/receipt.json" \
  --warmup 1 --repeats 5 --order balanced-serial
python3 -B bench.py replay "$RUN/manifest.json" "$RUN/receipt.json"
python3 -B bench.py compare "$RUN/manifest.json" "$RUN/receipt.json"
```

Supported `bench.py run` flags (`bench.py`):
- `--out PATH` (required): exclusive receipt output file path.
- `--warmup INT` (default `0`): number of warmup iterations before measured repeats.
- `--repeats INT` (default `1`): number of measured repeats per arm.
- `--order {balanced-serial,serial}` (default `balanced-serial`): execution scheduling order.

To compare receipts across two manifests/runs:

```sh
python3 -B bench.py compare "$RUN/a-manifest.json" "$RUN/a-receipt.json" \
  --pair "$RUN/b-manifest.json" "$RUN/b-receipt.json"
```

`bench.py run` exits non-zero if no arm achieves `*_ok` or if any slot records `mismatch`, `error`, or `blocked`.

---

## Using with Rust & Native CLI Tools

### 1. Building Native Rust Runners

Both crates use Rust edition `2024` and MSRV `1.88` with `default = []` so a default `cargo check` requires no optional SNMP/SMI crates.

#### `runners/snmp-native/Cargo.toml`
- `arm-trishul-v2c` (`dep:trishul-snmp`, version `0.2.4`, `default-features = false`)
- `arm-trishul-v3` (`dep:trishul-snmp`, `trishul-snmp/v3`)
- `arm-snmp2` (`dep:snmp2`, version `0.5.3`, `default-features = false`, features `["tokio", "crypto-rust", "heap_buffers"]`)
- `arm-async-snmp` (`dep:async-snmp`, version `0.1`)

```sh
cargo build --release --manifest-path runners/snmp-native/Cargo.toml --features arm-trishul-v2c
```

#### `runners/smi-native/Cargo.toml`
- `arm-trishul-smi` (`dep:trishul-smi`, version `0.1.2`)
- `arm-mib-rs` (`dep:mib-rs`, version `0.1`)

```sh
cargo build --release --manifest-path runners/smi-native/Cargo.toml --features arm-trishul-smi
```

**Current transport/execution status (honest baseline)**:
- `runners/snmp-native/src/main.rs` implements the protocol-1 JSON envelope, `--version-json`, capability routing, and feature-gated `active_arm()` detection, with both `probe` and `run_arm()` currently returning `status: "unsupported"` (`"... requires native transport wiring"` / `"no SNMP arm feature enabled at compile time"`) rather than performing live UDP/SNMP transport I/O.
- `runners/smi-native/src/main.rs` implements the protocol-1 JSON envelope, `--version-json`, and feature-gated `active_arm()` detection, returning `"unavailable"` when compiled without a feature and `"unsupported"` (`"... execution requires native SMI compiler wiring"`) when a feature is enabled.

### 2. Locking Native Executables with `bench.py inspect`

For `native-executable` descriptors, `core/identity.py` supports three `executable.version_mode` values:

1. **`json` (default)**: Requires an ELF binary on this host and runs `{runtime} <version_args...>` expecting exact JSON `{"name": ..., "version": ...}`:
   ```json
   {
     "runtime": "/path/to/runners/snmp-native/target/release/snmp-native",
     "executable": {
       "name": "snmp-native",
       "version": "0.1.5",
       "version_mode": "json",
       "version_args": ["--version-json"],
       "build": {
         "source_vcs_rev": "<git-sha>",
         "compiler": "rustc 1.88.0",
         "features": ["arm-trishul-v2c"]
       }
     }
   }
   ```
2. **`regex`**: Runs `{runtime} <version_args...>` and matches `version_regex` (which **must** define named group `(?P<version>...)`) against combined stdout/stderr:
   ```json
   {
     "runtime": "/usr/bin/snmpget",
     "executable": {
       "name": "snmpget",
       "version": "5.9.4",
       "version_mode": "regex",
       "version_args": ["-V"],
       "version_regex": "NET-SNMP version: (?P<version>[0-9.]+)"
     }
   }
   ```
3. **`wrapper`**: Pins both the wrapper interpreter (`runtime_sha256`) and the underlying native binary (`target_sha256`), then verifies `{"name": ..., "version": ...}` via `version_args`:
   ```json
   {
     "runtime": "/usr/bin/python3",
     "executable": {
       "name": "smidump",
       "version": "0.4.8",
       "version_mode": "wrapper",
       "version_args": ["-I", "-B", "adapters/smi/native_smi_cli.py", "smidump", "--version-json"],
       "target": "/usr/bin/smidump"
     }
   }
   ```

Optional `executable.build` provenance fields validated by `core/identity.py`:
- `source_vcs_rev` (non-empty string)
- `lockfile_sha256` (64-hex SHA-256)
- `compiler` (non-empty string)
- `features` (strictly sorted, deduplicated list of non-empty strings)
- `linked_libs` (map of local path -> 64-hex SHA-256; verified at `inspect` time and collapsed to basenames in public locks)

### 3. Running Native CLI Peers

- **Net-SNMP CLI (`adapters/snmp/netsnmp_cli.json`, cohort `cli-snmp`)**: Wraps `snmpget`, `snmpbulkwalk`, and `snmpset` via `adapters/snmp/netsnmp_cli.py` with `-m "" -On -r 0` and `extra_env={"MIBDIRS": ""}` to disable host MIB loading and retries for apples-to-apples timing. Returns `status: "unavailable"` cleanly if the binary is absent.
- **Ephemeral source ports (`profile.params.allow_ephemeral_ports: true`)**: Optional boolean (default `false`) in `suites/snmp/suite.py` for stateless CLI adapters (`netsnmp-cli`) or per-request UDP clients (`puresnmp`) that open a fresh ephemeral UDP source port per GET instead of reusing a single socket.
- **Native SMI CLIs (`adapters/smi/trishul_smi_rust_cli.json` and `adapters/smi/smidump.json`, cohort `native-smi-cli`)**: Wrap `trishul-smi` and `smidump` via `adapters/smi/native_smi_cli.py` with isolated `SMIPATH=""` (plus explicit staged input directories per run).

---

## N-Way Comparison & Adding a New Tool or Version

Adding another version of an existing library requires **no core or adapter edits**:

1. Create a new isolated venv (or build a new binary) for the target version.
2. Run `python3 -B bench.py inspect <draft.json>` to produce a verified identity lock.
3. Add an entry to `"arms"` in your manifest JSON with a unique `"id"`, pointing `"adapter"` to an existing descriptor (e.g. `adapters/snmp/trishul_snmp.json` or `adapters/smi/tsmi.json`) and `"identity"` to the new lock.
4. Keep every compared arm inside the same `"cohort"` (override `"cohort"` on the arm only when defining a deliberate new slug matching `[a-z0-9-]+`).

Adding a **new tool**:

1. Add a protocol-1 JSON descriptor in `adapters/snmp/<tool>.json` or `adapters/smi/<tool>.json` with required fields `id`, `protocol` (`1`), `interface` (`python-api`, `python-native-binding`, or `native-executable`), `argv` (starting with `"{runtime}"`), and `capabilities` (unique list). Include `cohort` explicitly.
2. For Python adapters, `argv` must include `-I` before the `.py` script path (`core/manifest.py` enforces `-I`/`-B` flags before the script).
3. Implement `probe` and `run` on stdin/stdout using protocol `1`, returning `{"protocol": 1, "status": "ok"|"unsupported"|"unavailable"|"error", "reason": "...", "identity": {...}, "observed": {...}}`.
4. Reference the new descriptor in your manifest alongside existing arms of the same cohort, then run `plan`, `run --warmup 1 --repeats 5 --order balanced-serial`, `replay`, and `compare`.

---

## Automating in Other Repos (`workflow_call`)

Repositories such as `trishul-snmp`, `trishul-snmp-rust`, `trishul-smi`, and
`trishul-smi-rust` can reuse
`tosumitdhaka/trishul-snmp-bench/.github/workflows/reusable-bench.yml@v0.1.5`
via GitHub Actions `workflow_call`.

Use a two-job pattern:

1. **`prepare`**: Build the PR wheel or native binary alongside your baseline
   in isolated venvs/paths, run `bench.py inspect` to produce verified locks,
   stage the manifest and fixtures, and upload them as `inputs-artifact`.
2. **`benchmark`**: Invoke `reusable-bench.yml@v0.1.5` to run `plan`, `run`,
   `replay`, `compare`, and upload the resulting receipts and summary.

```yaml
name: Benchmark

on:
  pull_request:
  workflow_dispatch:

jobs:
  prepare:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          repository: tosumitdhaka/trishul-snmp-bench
          ref: v0.1.5
          path: .bench

      - name: Build isolated participants and stage manifest
        run: |
          # Build PR wheel/binary and baseline into separate venvs/paths,
          # generate locks with `python3 -B .bench/bench.py inspect <draft.json>`,
          # and write the staged manifest + inputs under bench-inputs/.
          mkdir -p bench-inputs

      - uses: actions/upload-artifact@v4
        with:
          name: bench-inputs
          path: bench-inputs

  benchmark:
    needs: prepare
    uses: tosumitdhaka/trishul-snmp-bench/.github/workflows/reusable-bench.yml@v0.1.5
    with:
      manifest-path: manifest.json
      inputs-artifact: bench-inputs
      bench-ref: v0.1.5
      python-version: "3.12"
      warmup: 1
      repeats: 5
      order: balanced-serial
      runs-on: ubuntu-latest
      artifact-name: bench-receipt
```

> **Note:** `actions/upload-artifact@v4` with `path: bench-inputs` uploads the
> **contents** of `bench-inputs/` at the artifact root, and
> `reusable-bench.yml` downloads that artifact into `$RUNNER_TEMP/bench-inputs`.
> When `inputs-artifact` is set, specify `manifest-path` relative to the
> uploaded artifact root (for example, `manifest.json`, not
> `bench-inputs/manifest.json`).

### Rendering Markdown Summaries (`tools/render_summary.py`)

`tools/render_summary.py` converts `bench.py compare` JSON output into
per-cohort Markdown tables suitable for `$GITHUB_STEP_SUMMARY` or local reports:

```sh
python3 -B bench.py compare "$RUN/manifest.json" "$RUN/receipt.json" > "$RUN/compare.json"
python3 -B tools/render_summary.py "$RUN/compare.json" >> "$GITHUB_STEP_SUMMARY"
```

### Shared Hosted vs. Self-Hosted Linux Runners

- **Shared GitHub-hosted runners (`ubuntu-latest`)**: Use for functional
  oracle checks, replay verification, and coarse regression smoke checks.
  Expect noisy neighbor jitter; do not treat hosted-runner timing ratios as
  authoritative performance claims.
- **Self-hosted Linux runners**: Use dedicated, low-noise hardware with
  `controls: {"mode": "controlled", "cpu": 0}` (per-process CPU affinity and
  1 GiB `RLIMIT_AS`) plus balanced AB/BA repeats (`--order balanced-serial`)
  for reproducible latency distributions and cross-version timing comparisons.
