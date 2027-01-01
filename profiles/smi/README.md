# Compile a local SMIv2 import graph

`smi.v2.compile.local-dependency` asks each compiler to compile **COUNTER-READOUT** from source. Its second authored module defines an imported OID branch. All arms receive the same five source files, empty output directory, no cache, no borrowers and only local readers. Success requires both named outputs and the exact four symbol OIDs, local import, scalar kind, syntax, access and status in the [hand-authored oracle](../../suites/smi/oracle.json). Output file counts or a compiler's exit code alone are not proof.

## Run

The reference lock is an **example**, not an allowed-version list. It names four Linux x86-64 CPython 3.12 installations: Python TSMI 0.6.2 and 0.6.3 through the same adapter, TSMI's 0.1.2 Rust-backed Python extension, and PySMI 2.0.2. The extension arm calls the installed native module from Python; it is **not** a Rust crate or native CLI benchmark.

1. Supply the three standard source files `SNMPv2-SMI.txt`, `SNMPv2-TC.txt` and `SNMPv2-CONF.txt` from the [pinned Net-SNMP source tree](https://github.com/net-snmp/net-snmp/tree/7d38b8299e26708ee92c9fe1628e5a000bc23e17/mibs), leaving the upstream notices intact. Their SHA-256 digests are in the oracle. The harness doesn't download or redistribute them. It stages only these bytes and the two small in-repo fixtures, never the whole directory.
2. Prepare the isolated interpreters and local wheelhouse specified in [arms.json](arms.json). Each arm lists the subject first and all locked runtime dependencies after it. The example names wheel files, expected versions and archive SHA-256 values; use clean compatible virtual environments, not an unrelated global installation. To compare another build or platform, copy the JSON and change the arm(s), runtime paths and materials, then pass `--arms YOUR-ARMS.json`. A compatible change needs no adapter or core edit. For example, to compare only two Python TSMI builds, keep their two entries in `arms`; they can share the same unchanged dependency material entries. Missing, mismatched or incompatible inputs are not successful results.
3. From the repository root run:

```sh
python profiles/smi/make_manifest.py --venvs "$VENVS" --wheelhouse "$WHEELS" \
  --standards "$MIBS" --out "$RUN/manifest.json"
python bench.py plan "$RUN/manifest.json"
python bench.py run "$RUN/manifest.json" --out "$RUN/receipt.json"
python bench.py replay "$RUN/manifest.json" "$RUN/receipt.json"
```

Use a private existing `$RUN` directory and new output filenames. Keep the manifest with the receipt. The helper calls the public `inspect` command on each selected runtime and checks the final plan. It does not install packages or access the network.

## Interpretation

| Adapter | Public work | Example emitted module count |
| --- | --- | ---: |
| TSMI Python 0.6.2 / 0.6.3 | `MibCompiler.compile`, only an explicit file reader | 2 each |
| TSMI Rust binding 0.1.2 | `compile_modules`, local source directory | 3 |
| PySMI 2.0.2 | `MibCompiler.compile` + SMIv2 parser and JSON generator | 5 |

**These are comparable functional answers, not equal amounts of compiler work.** Each compiles the two target/dependency outputs. The Rust-backed arm also emits `SNMPv2-SMI`; PySMI emits all three standards. Python TSMI uses its internal base definitions and emits none of the standards. The proof records emitted vs supplied-but-not-emitted sets, not invented parser-read counts. PySMI has no equivalent warning-count result here, and the binding does not return Python TSMI's missing-dependency list: unavailable fields are null, not zero. Failed outcomes, reported missing dependencies or warnings, partial products, wrong fields, source drift and index-only output cannot pass.

Separate hashes preserve each arm's original output artifact identity; PySMI output can include generation-time comments, so equal file hashes across runs or tools are not required. Success is a narrow projection, not equal byte output, full IR parity, deterministic compiler output, equal cold-cache semantics or a performance ranking. Native Rust CLI, libsmi/mib-rs, SMIv1, tables, lint/SARIF, vendor corpora and SNMP consumer integration have no active driver or profile in this pilot.
