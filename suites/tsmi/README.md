# TSMI starter: actual Python and Rust-backed compiler functional proof

This is a small **functional interoperability starter**, not a compiler performance ranking or broad MIB coverage claim. It compiles original valid synthetic SMIv2 modules through the actual published public APIs, verifies an explicitly limited semantic projection, and checks reproducible output within each arm. No native SNMP stack, vendor corpus, device, CLI benchmark, full linter, SMIv1 coverage, invalid-input test, or external MIB download is attempted.

**Functional result (corrected second attempt):** both published compilers succeeded in both fresh processes. Eight real compiled-module result rows across four invocations, six expected named nodes per invocation, exact Schema 1.1 and typed local import-chain/OID/manifest/index proof, and no reported warnings, missing dependencies or errors. Within each arm, all four original emitted JSON files were byte-identical across the two fresh processes. The common semantic projection SHA-256 is `dedc4aceebf3d208bdb3441e13088bd50881787ca27fb361aa8512dd16ab51fb`.

**Not cross-arm byte equality:** the two producer_version values differ (`0.6.3` vs `trishul-smi/0.1.2`), standard import symbol array order differs, and the root OID node's description is explicitly null in Python versus omitted in Rust. These observed differences are retained in the complete differential proof, not silently erased or reported as full IR/compiler equivalence.

The preserved first attempt rejected the harness's empty required Python configuration source-template list before compilation; the native arm compiled correctly in both first-attempt workers. The single narrowly reviewed correction supplied a reserved nonempty template without registering any network reader. This is a harness configuration correction, not a product defect/ranking or a hidden failed sample. The accepted separate four-process functional run used clean wheel environments prepared by the documented offline command.

## Identities and dependency closure

- Python: [trishul-smi 0.6.3](https://pypi.org/project/trishul-smi/0.6.3/) official pure-Python package wheel, SHA-256 `9b29a03dcbafd3c2ba6e968a83bd6620abffaefff256b611eb75b33b56f8a8c4`, actual public MibCompiler/CompilerConfig/FileReader API. “Pure-Python package” describes the compiler package, not all dependencies (e.g. orjson has native code).
- Rust-backed: [trishul-smi-rust 0.1.2](https://pypi.org/project/trishul-smi-rust/0.1.2/) CPython abi3 manylinux x86_64 wheel, SHA-256 `6233819d8ffcd88c4d0c47361dd5060fb43d64ef3579e81a14b6211fe01f9f86`, actual public PyO3 compile_modules API. The [official source tag's Python API documentation](https://github.com/tosumitdhaka/trishul-smi-rust/blob/v0.1.2/README.md#3-python-api-trishul_smi_rust) identifies the binding and JSON IR 1.1 output. This is the installed Rust-backed Python extension, **not** a benchmark of the native Rust CLI or Rust crate API.

The [wheel lock](wheels.lock.json) was derived from official non-yanked PyPI version records: 22 Python-arm wheels including all direct/transitive runtime dependencies selected for this CPython 3.12 Linux environment, one Rust-arm wheel, and one pip bootstrap wheel. It records exact file names, versions, public download URLs, official SHA-256, archive package-payload fingerprints and release metadata license labels. Neither interpreter includes the bootstrap installer as a runtime distribution. The setup script verifies all archive bytes and installs only the pinned local wheels. The compiler child verifies every installed distribution's version, runtime payload RECORD hashes and origin against the archive-derived lock. Upstream packages retain all their own licenses and metadata; **no upstream wheel/package source or standard MIB file is redistributed here**.

## Fixture and public semantics

Two [original MIT synthetic MIBs](fixtures/), using documentation enterprise number 32473, define six named nodes, an explicit local import closure and three typed read-only scalar objects.

| Module | Symbol | OID | Object kind / syntax |
|---|---|---|---|
| BENCH-ROOT-MIB | benchRoot | 1.3.6.1.4.1.32473 | MODULE-IDENTITY |
| BENCH-ROOT-MIB | benchObjects | 1.3.6.1.4.1.32473.42 | OBJECT IDENTIFIER |
| BENCH-ROOT-MIB | benchState | 1.3.6.1.4.1.32473.42.1 | OBJECT-TYPE / Integer32 |
| BENCH-LEAF-MIB | benchLeaf | 1.3.6.1.4.1.32473.42.2 | MODULE-IDENTITY |
| BENCH-LEAF-MIB | benchLevel | 1.3.6.1.4.1.32473.42.2.1 | OBJECT-TYPE / Gauge32 |
| BENCH-LEAF-MIB | benchLabel | 1.3.6.1.4.1.32473.42.2.2 | OBJECT-TYPE / OCTET STRING |

The leaf imports benchObjects from the root. Both import ordinary standard symbols from SNMPv2-SMI resolved by the installed compilers' built-in standard-symbol handling; the suite does not redistribute RFC source or construct a mock compiler. The [fixture provenance/license](fixtures/LICENSE.md) is explicit. Scalar object OIDs in the emitted IR are definition OIDs, not fabricated .0 instance objects.

Requested target is **BENCH-LEAF-MIB only**. The actual public compile must emit the dependency too, with real result rows marking dependency and success. Both APIs configured for JSON, reproducible mode, strict/non-permissive parsing, descriptions retained, manifest and OID-index sidecars, cache disabled; native jobs=1. Python uses an async public MibCompiler with **only the local FileReader**. The required config template uses a reserved `https://benchmark.invalid/@mib@` placeholder; it is not an active reader or target. A Python audit hook rejects Internet-family connect/sendto and DNS calls; the native API receives only the local fixture directory. This is an explicit offline configuration and scoped Python-level guard, not a claim of OS-level native syscall interception.

Each compile verifies:
- actual returned compiled result rows, the dependency flag and exact file set;
- Schema 1.1 module identity, SMIv2 language, actual producer metadata and both standard/local imports;
- all six exact expected OIDs and OID paths, object types and declared scalar syntax/access/status;
- manifest closure and OID-index exact expected reverse mapping;
- repeated original JSON file bytes within each arm, using two fresh independent processes;
- normalized common semantic projection across the two arms.

Byte equality is checked **within each arm**; cross-arm raw SHA and all structural JSON differences are reported separately. This common projection does not claim complete schema behavior, complete compiler equivalence, or that representation/metadata differences are bugs.

## Resource and sampling boundaries

The functional sequence is Python→Rust and Rust→Python (four fresh serial child processes), no warm-cached compile or broad throughput case. Linux x86_64 / CPython 3.12 same interpreter family and pinned wheels. Controller on a separate logical CPU; each compiler is restricted before exec to one logical CPU and hard+soft RLIMIT_AS = 1,073,741,824 bytes. Start/end guards verify singleton affinity for observed threads and both AS limits; an additional inaccessible 1 GiB anonymous mapping is rejected with ENOMEM. This is an address-space limit, not reserved physical RAM or an RSS cgroup. The controller records guest CPU ticks/steal on the same client CPU. No traffic to real devices; no network during compile.

Diagnostic stage clocks distinguish root import, public API import, setup, and actual compile API. The Python compiler construction is in setup; native binding construction occurs inside its compile_modules call, so setup/compile feature scopes are not equal. CPU deltas and absolute high-water RSS are recorded before final package hashing; verification and control overhead included only where stated. The four functional observations are **not sufficient for comparative p50/p95, speedup or capacity ranking**. There are no reported cross-arm performance ratios.

## Reproduce

From the repository root, Linux with two allowed logical CPUs, same CPython 3.12 x86_64:

```bash
suite="$PWD/suites/tsmi"
work="$(mktemp -d)"
# Setup downloads only verified official locked public wheels; optional --wheelhouse /path/to/wheels
python3 "$suite/prepare.py" "$work/env"
# Real function smoke, serial. --output must not exist.
python3 "$suite/run.py" --python "$work/env/python/bin/python" \
  --rust "$work/env/rust/bin/python" --output "$work/run"
python3 "$suite/replay.py" --run-dir "$work/run"
```

The runner never overwrites an existing output directory. It preserves per-arm/round original emitted JSON, raw private stdout/stderr and append-only journal, including failed attempts; the validator will reject incomplete/incorrect results rather than silently deleting them. An independently captured negative setup attempt is documented in [first-attempt-summary.json](first-attempt-summary.json); it is separate from the accepted functional smoke.

To audit the tiny published smoke with stdlib **only** (no installed SNMP/SMI compiler, no network):

```bash
python3 suites/tsmi/replay.py --reference
python3 suites/tsmi/test_replay.py
python3 suites/tsmi/test_network_guard.py
```

See [raw functional collection](evidence/collection.json), [event journal](evidence/journal.jsonl), per-round original [artifacts](evidence/), [semantic/differential proof](evidence/proof.json), [artifact checksum manifest](evidence.sha256.json) and [versioned suite contract](workloads.json). No compiler package or vendor corpus is embedded. Recorded diagnostics are fresh observations; new runs must satisfy semantic, cap and identity checks, but their wall clocks and memory can differ.
