# Changelog

All notable changes to `trishul-snmp-bench` are documented in this file.
Versions identify the **benchmark harness**, not any participant library or CLI.

## [0.2.0] - 2027-01-02

Major harness consolidation standardizing a symmetric 3-class cohort taxonomy, adding Python & Rust CLI adapters, expanding Trishul operational benchmarks, adding true `steady-state` timing and PR #1 rigor ports, redesigning `README.md`, adding `AGENTS.md`, and restoring upstream attribution notices.

### Breaking Changes
- **Symmetric 3-class cohort taxonomy (`core/cohort.py`):** Standardized both SNMP and SMI to 3 primary use-case classes (`snmp-python`, `snmp-rust`, `snmp-cli`, `smi-python`, `smi-rust`, `smi-cli`) registered in `PRIMARY_COHORTS` (6 total), plus `COHORT_BRANCHES` mapping the optional `snmp-python-typed` and `snmp-python-values` sub-branches under `snmp-python` (`KNOWN_COHORTS` = 8). PyO3 bindings (`trishul-snmp-rust`, `trishul-smi-rust`) compete side-by-side with pure-Python libraries (`trishul-snmp`, `pysnmp`, `puresnmp`; `trishul-smi`, `pysmi`) inside `snmp-python` / `smi-python`, with `runtime: "pure-python" | "pyo3" | "rust-native" | "cli"` and `value_contract: "typed" | "values"` validated by `core/manifest.py` and unsupported features shown as `—` in unified matrices. `infer_cohort()` fails closed on unknown combinations.
- **Pure-stdlib SNMPv3 USM (`suites/snmp/ber.py`, `workloads.py`, `suite.py`):** Implemented RFC 3412/3414/7860 engine discovery REPORT, `noAuthNoPriv`, and `authNoPriv` (HMAC-SHA-1-96 and HMAC-SHA-256-192 via `hashlib`/`hmac`) with zero third-party dependencies. Wired `snmp.v3.usm.get` across `trishul-snmp`, `trishul-snmp-rust`, `pysnmp-v3arch`, `netsnmp-cli`, `tsnmp-py-cli`, and `tsnmp-rust-cli` with live replay-verified benchmarks.
- **PyO3 package lock fix (`core/driver.py`):** Updated `python-native-binding` lock verification to accept a package `__init__.py` whose directory contains a compiled `.so`/`.pyd`/`.dylib` extension while still failing closed on pure-Python packages, enabling live controlled `trishul-snmp-rust` `walk.getnext` and `walk.bulk200` runs.
- **Retired legacy adapters:** Removed ambiguous `adapters/snmp/{manager,dispatcher,binding}.json`, `adapters/snmp/client.py`, `adapters/smi/{tsmi,binding}.json`, and `adapters/smi/trishul_smi_rust_cli.json` in favor of explicit canonical descriptors (`trishul_snmp.json`, `pysnmp_v1arch.json`, `pysnmp_v3arch.json`, `puresnmp.json`, `trishul_snmp_rust_py.json`, `tsnmp_py_cli.json`, `tsnmp_rust_cli.json`, `trishul_smi.json`, `trishul_smi_rust_py.json`, `tsmi_py_cli.json`, `tsmi_rust_cli.json`, `pysmi_cli.json`).
- **Profile ID symmetry:** Added canonical `snmp.v2c.get.mixed-typed` alongside the retained legacy alias `snmp.v2c.get.mixed` (and `snmp.v2c.get.mixed-values`).

### Added
- **Distinct Python & Rust CLI adapters:** Added `adapters/snmp/tsnmp_cli.py` + `tsnmp_py_cli.json` (`tsnmp-py-cli`) and `tsnmp_rust_cli.json` (`tsnmp-rust-cli`) in `snmp-cli`, and expanded `adapters/smi/native_smi_cli.py` with `tsmi_py_cli.json` (`tsmi-py-cli`), `tsmi_rust_cli.json` (`tsmi-rust-cli`), and `pysmi_cli.json` (`pysmi-cli` / `mibdump`) in `smi-cli`, with `--version-json`, `steady-state` timing, and disk artifact evidence.
- **Expanded Trishul capability benchmarks (`adapters/snmp/python_clients.py`):** Wired `trishul-snmp` across 14 SNMP capabilities (`v1.get.integer`, `v2c.get.*`, `walk.getnext`, `walk.bulk200`, `set.readback`, `v1.trap.send`, `v2c.trap.send`, `v2c.inform.send`) and `trishul-snmp-rust` across 6 capabilities (`v2c.get.*`, `walk.getnext`, `walk.bulk200`, `concurrent32`).
- **Steady-state timing & PR #1 rigor (`core/`):** Participant-reported post-warmup hot-loop timing protocol (`controls.timing_scope = "steady-state"`) with fail-closed `elapsed_ns`/`ops`/`per_op_ns` verification, standalone helper modules `core/quiet.py` (CPU-steal and load-window checks) and `core/memory_floor.py` (post-exec `VmHWM` peak RSS tracking), `bench.py lock` alias for `inspect`, and `--drift-control` schedule support.
- **Shared core helpers (`core/common.py`):** Exported `parse_strict_json()` (rejecting duplicate keys and nonfinite JSON constants) and `detect_cli_version()` (requiring exit code `0` and scanning combined `stdout + "\n" + stderr`).
- **Expanded SNMP & SMI suites:** Wired `ber.py` and `workloads.py` (with `GETNEXT`, SNMPv1 `noSuchName`, row-major `GETBULK`, traps, informs, agent capacity, SNMPv3 USM, and opt-in `udp6`/`tcp`), ported `suites/snmp/wire_vectors.py` and the `snmp-peer` target (`runners/snmp-native/src/peer.rs`), and wired SMI `accounting.py`, `corpus.py`, `ir_validation.py`, and `parity.py` with `compile_error!` guards in `runners/{snmp,smi}-native`.
- **Agent & contributor guide (`AGENTS.md`):** Added repository rules, 3-class cohort taxonomy, Protocol-1/`steady-state` contract, and verification commands.
- **Attribution notices:** Restored `NOTICE.md` and `LICENSES/trishul-snmp-MIT.txt` from `origin/review/shared-benchmark-foundation`.

### Changed
- **Redesigned `README.md` & synced docs:** Rebuilt `README.md` for immediate scanability (Hero → Live Replay-Verified Results → 3-Class Cohort Architecture → ✓/— Capability Matrices → 3-Step Quickstart → Docs & License) and synced `docs/usage-python-and-rust.md`, `docs/evidence.md`, `docs/coverage.md`, `profiles/snmp/README.md`, and `profiles/smi/README.md` for `v0.2.0`.
- **Contract & adapter tests:** Added `tests/test_cli_adapters_v020.py`, updated `tests/test_core_native_cohort.py`, `tests/test_smi_native_adapters.py`, `tests/test_snmp_python_adapters.py`, `tests/test_repository_contract.py`, and `tests/test_nway_cohort_e2e.py`.

## [0.1.5] - 2027-01-02

Patch release landing 4 live-dogfooded fixes for multi-client SNMP benchmarking and summary reporting.

### Fixed
- **Summary statistics passthrough (`core/schedule.py`):** Forwarded `count`, `min_ns`, and `max_ns` through `compare_by_cohort()` so `tools/render_summary.py` displays real sample counts, `Min–Max (ms)`, and `n < 20` tail suppression.
- **Optional `.close()` compatibility (`adapters/snmp/client.py`, `adapters/snmp/python_clients.py`):** Guarded optional `.close()` calls for `trishul-snmp-rust 0.2.1` compatibility.
- **`puresnmp 2.x` adapter (`adapters/snmp/python_clients.py`):** Updated the `puresnmp` adapter to wrap `Client(...)` with `PyWrapper(Client(...))` for string OIDs.

### Added
- **Ephemeral source-port opt-in (`suites/snmp/suite.py`):** Added optional boolean `profile.params.allow_ephemeral_ports` (default `false`) for stateless CLI adapters (`netsnmp-cli`) and per-request UDP clients (`puresnmp`) that open a fresh ephemeral UDP source port per GET.

## [0.1.4] - 2027-01-02

Audit-driven hotfix release addressing issues identified in the `v0.1.3` full-repository audit.

### Fixed
- **Reusable `workflow_call` docs (`docs/usage-python-and-rust.md`):** Fixed `manifest-path` in the `workflow_call` example from `bench-inputs/manifest.json` to `manifest.json` (matching `actions/upload-artifact@v4` artifact-root layout), updated stale `v0.1.2`/`Python 3.11–3.13` references to `v0.1.4`/`Python 3.11–3.15`, and standardized `python3 -B` invocations.
- **Evidence & schema-2 documentation (`docs/evidence.md`):** Documented `schema: 1` vs `schema: 2` receipts, `timing_distribution` / `samples_ns` verification, `aux_proofs` with `--artifact-dir`, and cross-profile/oracle/controls validation in `bench.py compare`.
- **README sync (`README.md`):** Updated version/tag references to `v0.1.4`, standardized `python3 -B` invocations, deduplicated repeated `docs/coverage.md` and `docs/history.md` links, and added a link to `CHANGELOG.md`.
- **Hotfix tracks bundled in `v0.1.4`:** Companion PR lanes harden native CLI wrapper execution and `--version-json`, parameterized `controls` validation in `core/manifest.py`, fail-closed repeat handling and `timing_distribution` replay verification, independent SMI artifact verification in `suites/smi/suite.py`, `purelib`/`platlib` attestation and `stderr` checks, `aux_proofs` `--artifact-dir` wiring, cross-profile `compare` validation, cohort labeling, `tools/render_summary.py` guards/escaping, pinned GitHub Actions SHAs, and multi-file release version checks.

## [0.1.3] - 2027-01-02

Merged via PR #11 (`integration/bench-v0.1.3` @ `4af97c7`).

### Added
- Reusable GitHub Actions `workflow_call` template (`.github/workflows/reusable-bench.yml`) for cross-repository benchmarking (`plan`, `run`, `replay`, `compare`, and summary upload).
- Pure-stdlib GFM cohort summary renderer (`tools/render_summary.py`) and unit tests.
- Documentation for `workflow_call` integration in `docs/usage-python-and-rust.md` and `README.md`.

## [0.1.2] - 2027-01-02

Merged via PR #10 (`integration/bench-v0.1.2`).

### Added
- Comprehensive Python, Rust, and native CLI usage guide (`docs/usage-python-and-rust.md`).
- Python 3.11–3.15 test matrix in CI (`.github/workflows/check.yml`).
- Tag-push automated release workflow (`.github/workflows/release.yml`).

### Fixed
- Corrected `snmp-native` runner status documentation, README paths, and `v0.1.2` version references.

## [0.1.1] - 2027-01-02

Merged via PR #9 (`modular N-way SNMP/SMI cohort benchmark harness`).

### Added
- Apples-to-apples cohort guard (`core/cohort.py`) and native binary build provenance (`executable.build`).
- Content-addressed artifact store (`core/artifacts.py`), parameterized controls, and balanced AB/BA repeat scheduler (`core/schedule.py`).
- `schema: 2` receipts with `timing_distribution` and per-cohort `bench.py compare`.
- Modular N-way Python SNMP adapters (`adapters/snmp/python_clients.py` covering `trishul-snmp`, `trishul-snmp-rust` PyO3, `pysnmp` `v3arch`/`v1arch`, `puresnmp`), Net-SNMP CLI wrapper (`adapters/snmp/netsnmp_cli.py`), and `runners/snmp-native` Rust crate.
- Pure-stdlib long-form BER codec (`suites/snmp/ber.py`) and extended SNMP workload module (`suites/snmp/workloads.py`).
- SHA-256 SMI corpus hashing, canonical IR validator, SMIv1/SMIv2 parity fixtures, SARIF 2.1.0 validator, determinism and OID-lookup verifiers, OID-completeness/case-collision accounting, `runners/smi-native` Rust crate, and `SMIPATH`-isolated CLI wrapper (`adapters/smi/native_smi_cli.py`).
- `.github/workflows/native-smoke.yml` and updated `.github/workflows/check.yml`.

## [0.1.0] - 2027-01-01

Initial neutral version-selectable SNMP/SMI benchmark harness (`v0.1.0`).

### Added
- Manifest-driven neutral controller (`bench.py`, `core/manifest.py`, `core/identity.py`) with isolated Python runtime checks (`-I -B`).
- Per-process telemetry, controlled-mode CPU affinity and 1 GiB `RLIMIT_AS` enforcement, and strict offline `replay` (`core/controls.py`, `core/proof.py`).
- Neutral SNMPv2c loopback GET pilot (`suites/snmp/suite.py`, `profiles/snmp/`) and neutral SMIv2 compile pilot (`suites/smi/suite.py`, `profiles/smi/`).
- Documentation for capability boundaries (`docs/coverage.md`), controls and replay (`docs/evidence.md`), and historical archive pointers (`docs/history.md`).
