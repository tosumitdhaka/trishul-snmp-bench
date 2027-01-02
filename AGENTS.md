# AGENTS.md — Contributor & AI Agent Guidelines

This document defines the architecture, invariants, and verification gates for automated agents and contributors working on `trishul-snmp-bench`.

## 1. Repository Invariants (Non-Negotiable)

1. **Zero third-party dependencies in core (`dependencies = []`)**: Everything under `bench.py`, `core/`, `suites/`, and `tests/` MUST remain pure Python 3.11–3.15 stdlib (including the RFC 3412/3414/7860 SNMPv3 USM responder in `suites/snmp/ber.py` and `workloads.py`). Never add runtime dependencies to `pyproject.toml`.
2. **No fabricated evidence**: Every benchmark figure, SHA, version, or test count in docs, PRs, or issues must come from an actual executed command and offline `bench.py replay` verification.
3. **Strict 3-class cohort isolation**: `core/cohort.py` defines 3 symmetric primary classes per domain (`PRIMARY_COHORTS` = 6) plus 2 optional `snmp-python` sub-branches (`COHORT_BRANCHES`, `KNOWN_COHORTS` = 8):

| Class | SNMP | SMI | Boundary & Metadata |
|---|---|---|---|
| Python | `snmp-python` *(sub-branches: `snmp-python-typed`, `snmp-python-values`)* | `smi-python` | In-process Python API (`pure-python` and `pyo3` wrappers compete head-to-head; `runtime` and `value_contract` flagged on descriptors; unsupported features shown as `—`) |
| Rust | `snmp-rust` | `smi-rust` | Standalone compiled native Rust binary/library (`runners/snmp-native`, `runners/smi-native`) |
| CLI | `snmp-cli` | `smi-cli` | External OS CLI executable (`tsnmp-py-cli`, `tsnmp-rust-cli`, `netsnmp-cli`, `tsmi-py-cli`, `tsmi-rust-cli`, `pysmi-cli`, `smidump`) |

Never mix cohorts in a single comparison ranking (`core/cohort.py:require_single_cohort`). Every adapter descriptor under `adapters/` MUST declare explicit `"cohort"` and `"runtime"` (`"pure-python" | "pyo3" | "rust-native" | "cli"`), and SNMP Python descriptors MUST declare `"value_contract"` (`"typed" | "values"`).

4. **Distinct Python vs Rust CLI naming**: Never conflate Python and Rust CLI binaries under a single generic name. Keep `tsnmp-py-cli` vs `tsnmp-rust-cli` and `tsmi-py-cli` vs `tsmi-rust-cli` strictly separate.
5. **Security & isolation**:
   - All Python adapters launch with `-I -B` (`core/manifest.py`).
   - All CLI adapters pass `--` before positional targets/OIDs/paths and reject leading `-` arguments (`_guard_arg`).
   - `python-native-binding` adapters must resolve to a compiled `.so`/`.pyd`/`.dylib` or a package `__init__.py` whose directory contains a compiled `.so`/`.pyd`/`.dylib` (`core/driver.py`).
   - GitHub Actions workflows MUST pin every third-party action to a full 40-character commit SHA.
   - Rust runner crates (`runners/snmp-native`, `runners/smi-native`) MUST keep `publish = false` and `default = []`.

## 2. Directory Layout

- `bench.py` — CLI entry point (`run`, `replay`, `compare`, `lock`).
- `core/` — Harness engine (`cohort.py`, `controls.py`, `driver.py`, `identity.py`, `manifest.py`, `proof.py`, `schedule.py`, `artifacts.py`).
- `suites/snmp/` — Pure-stdlib BER/SNMPv1/v2c/v3-USM codec (`ber.py`), loopback responder (`workloads.py`), and suite verifier (`suite.py`).
- `suites/smi/` — Offline SMIv2 compilation harness, corpus hashing, parity & IR validation.
- `adapters/snmp/`, `adapters/smi/` — Protocol-1 adapter descriptors (`.json`) and isolated wrappers (`.py`).
- `runners/snmp-native/`, `runners/smi-native/` — Feature-gated Rust native benchmark runners (`trishul-snmp` vs `snmp2` vs `async-snmp`; `trishul-smi` vs `mib-rs`).
- `profiles/snmp/`, `profiles/smi/` — Reference arm definitions and manifest generators.
- `tests/` — Pure-stdlib `unittest` suite.

## 3. Required Verification Before Any Commit or PR

```bash
# Lint (0 errors required)
ruff check .

# Full stdlib test suite (100% pass required)
python3 -B -m unittest discover -s tests -v

# Rust runners (when touching runners/)
cargo check --manifest-path runners/snmp-native/Cargo.toml
cargo check --manifest-path runners/smi-native/Cargo.toml
```

Always run Python with `-B` (no `__pycache__` artifacts in git) and never commit tokens, credentials, or temporary `/tmp` receipts.
