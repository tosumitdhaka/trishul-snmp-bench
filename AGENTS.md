# AGENTS.md — Contributor & Coding-Agent Guide for `trishul-snmp-bench`

This file gives coding agents and contributors the non-negotiable engineering rules, architecture boundaries, and verification commands for `trishul-snmp-bench`.

## Core Principles

1. **Zero third-party dependencies in the controller:** `pyproject.toml` declares `dependencies = []` and `requires-python = ">=3.11,<3.16"`. All files under `core/`, `suites/`, `tools/`, `profiles/`, `bench.py`, and adapter wrappers at import time MUST use the Python standard library only.
2. **Process & environment isolation:** Never import benchmarked libraries into the controller process. Participants run in child processes with `-I -B`, minimal allowlisted env vars, and explicit offline isolation (`MIBDIRS=""`, `SMIPATH=""`, `--cache-dir ""`, `--retries 0`).
3. **Never fabricate numbers, SHAs, or results:** Every benchmark figure in `README.md` or docs must come from a real `bench.py run` receipt verified offline via `bench.py replay`. Keep generated manifests and receipts outside the git repository (`$RUN_DIR`).
4. **GitHub-only distribution:** Do not add PyPI publishing workflows; native Rust runners under `runners/` must keep `publish = false`, `edition = "2024"`, MSRV `1.88`, and `default = []`.

## Symmetric 4-Class Cohort Taxonomy (`core/cohort.py`)

Never invent library-branded cohorts (e.g., `v1arch`/`v3arch`). Both SNMP and SMI use the same 4 runtime-boundary classes:

| Class | SNMP Slug | SMI Slug | Boundary |
| --- | --- | --- | --- |
| Pure Python | `snmp-python-native` *(branches: `snmp-python-typed`, `snmp-python-values`)* | `smi-python-native` | Pure-Python API; `typed` vs `values` contract flagged per adapter |
| Python FFI / PyO3 | `snmp-python-pyo3` | `smi-python-pyo3` | Compiled native core called in-process from Python |
| Native Rust | `snmp-rust-native` | `smi-rust-native` | Standalone compiled Rust binary/library |
| CLI | `snmp-cli` | `smi-cli` | External OS subprocess CLI (`tsnmp-py-cli`, `tsnmp-rust-cli`, `netsnmp-cli`, `tsmi-py-cli`, `tsmi-rust-cli`, `smidump`, `pysmi-cli`) |

- `bench.py compare` strictly replays every receipt and rejects cross-cohort rankings (`core/cohort.py:require_single_cohort`).
- Library variants (like `pysnmp-v1arch` vs `pysnmp-v3arch`, or `tsnmp-py-cli` vs `tsnmp-rust-cli`) are distinct **adapters/arms** inside their shared cohort — not separate cohorts.

## Protocol-1 & `steady-state` Contract

- Adapters communicate via JSON over stdin/stdout (`protocol: 1`, `op: "probe" | "run"`).
- When `controls.mode == "controlled"` and `controls.timing_scope == "steady-state"`, `payload["context"]` carries `timing_scope`, `warmup_ops`, and `measure_ops`.
- Every `"status": "ok"` steady-state response MUST return a top-level `"timing"` object:
  `{"scope": "steady-state", "elapsed_ns": <int > 0>, "ops": measure_ops, "per_op_ns": [...]}`
  with `len(per_op_ns) == ops` and `elapsed_ns >= sum(per_op_ns)`.
- CLI wrappers must guard positional arguments against leading `-`, strip ambient `MIBDIRS`/`SMIPATH`, support `--version-json`, and fail closed on non-zero exit codes.

## Repository Layout

- `bench.py` — CLI entry point (`lock`/`inspect`, `plan`, `run`, `replay`, `compare`).
- `core/` — Pure-stdlib controller, manifest/identity attestation, controls, AB/BA scheduler (`schema: 2`), strict replay, cohorts, content-addressed artifacts.
- `suites/snmp/` — Pure-stdlib BER codec, loopback UDP/UDP6/TCP responder, 18 SNMP capabilities, golden wire vectors, oracle.
- `suites/smi/` — Offline SMIv2 suite, 5 SMI capabilities, disk artifact verifier, corpus/IR/parity/accounting modules, oracle.
- `adapters/{snmp,smi}/` — Canonical JSON descriptors and protocol-1 Python/CLI runners.
- `runners/{snmp,smi}-native/` — Feature-gated native Rust runners (`publish = false`, `compile_error!` guards) + `snmp-peer`.
- `tools/` — Pure-stdlib GFM summary renderer (`render_summary.py`, suppresses `p95`/`p99` when `n < 20`) and audit crosswalk.
- `.github/workflows/` — All third-party actions MUST be pinned to full 40-char commit SHAs.

## Required Verification Before Committing

```sh
ruff check .
python3 -B -m unittest discover -s tests -v
```

- Always pass `-B` so `.pyc` files never dirty the working tree.
- Do not modify `LICENSE` or remove `NOTICE.md` / `LICENSES/trishul-snmp-MIT.txt` (enforced by `tests/test_repository_contract.py`).
- Any change to adapters, cohorts, CLI flags, or workflow inputs must be reflected in `README.md` and `docs/`.
