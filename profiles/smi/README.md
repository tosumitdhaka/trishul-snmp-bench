# Compile a local SMIv2 import graph (`v0.2.0`)

`smi.v2.compile.local-dependency` asks each compiler to compile **COUNTER-READOUT** from source. Its second authored module defines an imported OID branch. All arms receive the same five source files, empty output directory, no cache, no borrowers and only local readers. Success requires both named outputs and the exact four symbol OIDs, local import, scalar kind, syntax, access and status in the [hand-authored oracle](../../suites/smi/oracle.json). Output file counts or a compiler's exit code alone are not proof.

## Run

The reference lock is an **example**, not an allowed-version list. It names four Linux x86-64 CPython installations: Python `trishul-smi` 0.6.2 and 0.6.3 through the same adapter (`smi-python-native`), `trishul-smi-rust` 0.1.2 PyO3 extension (`smi-python-pyo3`), and `pysmi` 2.0.2 (`smi-python-native`). The extension arm calls the installed native module from Python; it is **not** a native Rust crate (`smi-rust-native`) or CLI (`smi-cli`) benchmark.

1. Supply the three standard source files `SNMPv2-SMI.txt`, `SNMPv2-TC.txt` and `SNMPv2-CONF.txt` from the [pinned Net-SNMP source tree](https://github.com/net-snmp/net-snmp/tree/7d38b8299e26708ee92c9fe1628e5a000bc23e17/mibs), leaving the upstream notices intact. Their SHA-256 digests are in the oracle. The harness doesn't download or redistribute them. It stages only these bytes and the two small in-repo fixtures, never the whole directory.
2. Prepare the isolated interpreters and local wheelhouse specified in [arms.json](arms.json). Each arm lists the subject first and all locked runtime dependencies after it. The example names wheel files, expected versions and archive SHA-256 values; use clean compatible virtual environments, not an unrelated global installation. To compare another build or platform, copy the JSON and change the arm(s), runtime paths and materials, then pass `--arms YOUR-ARMS.json`. A compatible change needs no adapter or core edit. Missing, mismatched or incompatible inputs are not successful results.
3. From the repository root run:

```sh
python3 -B profiles/smi/make_manifest.py --venvs "$VENVS" --wheelhouse "$WHEELS" \
  --standards "$MIBS" --out "$RUN/manifest.json"
python3 -B bench.py plan "$RUN/manifest.json"
python3 -B bench.py run "$RUN/manifest.json" --out "$RUN/receipt.json" \
  --warmup 1 --repeats 5 --order balanced-serial
python3 -B bench.py replay "$RUN/manifest.json" "$RUN/receipt.json"
python3 -B bench.py compare "$RUN/manifest.json" "$RUN/receipt.json" > "$RUN/compare.json"
python3 -B tools/render_summary.py "$RUN/compare.json"
```

Use a private existing `$RUN` directory and new output filenames. Keep the manifest with the receipt. `profiles/smi/make_manifest.py` currently builds `functional`-mode manifests for `smi.v2.compile.local-dependency` across `trishul_smi`, `trishul_smi_rust_py`, and `pysmi`. For `steady-state` timing (`controls.mode: "controlled"` with `cpu`, `timing_scope`, `warmup_ops`, `measure_ops`), CLI arms (`tsmi_py_cli.json`, `tsmi_rust_cli.json`, `smidump.json`, `pysmi_cli.json`), or other suite profiles (`smi.v2.compile.corpus`, `smi.v2.parity.strict-permissive`, `smi.v2.determinism.cold`, `smi.v2.ir.validate`), construct the manifest directly against the canonical descriptors in `adapters/smi/`.

## Interpretation

| Adapter | Cohort | Public work | Example emitted module count |
| --- | --- | --- | ---: |
| `trishul-smi` Python (`trishul_smi.json`) | `smi-python-native` | `MibCompiler.compile`, only an explicit file reader | 2 |
| `trishul-smi-rust` PyO3 (`trishul_smi_rust_py.json`) | `smi-python-pyo3` | `compile_modules`, local source directory | 3 |
| `pysmi` (`pysmi.json`) | `smi-python-native` | `MibCompiler.compile` + SMIv2 parser and JSON generator | 5 |

**These are comparable functional answers, not equal amounts of compiler work.** Each compiles the two target/dependency outputs. The Rust-backed arm also emits `SNMPv2-SMI`; PySMI emits all three standards. Python `trishul-smi` uses its internal base definitions and emits none of the standards. The proof records emitted vs supplied-but-not-emitted sets, not invented parser-read counts. PySMI has no equivalent warning-count result here, and the binding does not return Python `trishul-smi`'s missing-dependency list: unavailable fields are null, not zero. Failed outcomes, reported missing dependencies or warnings, partial products, wrong fields, source drift and index-only output cannot pass.

Separate hashes preserve each arm's original output artifact identity; PySMI output can include generation-time comments, so equal file hashes across runs or tools are not required. `tsmi-py-cli` (`adapters/smi/tsmi_py_cli.json`), `tsmi-rust-cli` (`adapters/smi/tsmi_rust_cli.json`), `smidump` (`adapters/smi/smidump.json`), `pysmi-cli` (`adapters/smi/pysmi_cli.json`), and `mib-rs` (`adapters/smi/mib_rs.json` via `runners/smi-native`) have canonical `v0.2.0` descriptors. SMIv1, tables, lint/SARIF, vendor corpora, and SNMP consumer integration remain outside the scope of `smi.v2.compile.local-dependency`.
