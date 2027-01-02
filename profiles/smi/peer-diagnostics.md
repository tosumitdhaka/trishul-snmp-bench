# Peer and diagnostic controls

The SMI peer fixture in `smi.v2.compile.local-dependency` is an offline
**functional** oracle. On the reference PySMI 2.0.2 public release, the
same four authored OIDs, import, scalar role, syntax, access and status
as Python Trishul SMI are verified from disk. The PySMI adapter emits the
two subject modules **and** three supplied standard modules; Python TSMI
emits two subject modules and uses built-in standards. This is not equal
compiler work, a throughput comparison, or full-corpus coverage.
PySMI's equivalent warnings field is unavailable, not zero.

The reference arms lock pins all nine public PySMI runtime wheels.
The Python API adapter uses an explicitly registered local reader and
no borrower or searcher. It advertises only the validated local
dependency profile. It does not claim the new source/sidecar-aware
coverage profile or parity, determinism and IR-validation capabilities.

The optional PySMI CLI is **unsupported** by this harness for now.
Its JSON mode installs default HTTPS borrowers even with an explicitly
local source (see `pysmi/scripts/mibdump.py` in the pinned wheel). Passing
an unqualified CLI path must not permit those fallbacks. The CLI
descriptor has no validated capabilities, and the wrapper fails closed.
The optional `smidump` executable needs an independently verified
compatible output oracle before advertising any suite profile; it
was not installed on the peer pilot host. Neither peer CLI is ranked.

## Installed Python TSMI diagnostic pilot

Run the following against an already verified, isolated, published
Python TSMI v0.6.3 or v0.6.4 installation and its own exact wheel:

```sh
"$PYTHON" -I -B tests/python_smi_diagnostics_pilot.py "$PYTHON" "$WHEEL"
```

The opt-in check performs no timed benchmarking. It verifies the
installed wheel payload, checks dependencies, runs `tsmi lint --format
sarif` against four small authored controls in strict and permissive
mode, and validates SARIF 2.1.0 structure, actual diagnostic IDs,
severity, file and line/column, and exit code. It also runs two fresh
cold compilations per control and mode with native cache disabled,
separate HOME and temporary roots, reproducible output and an exact
module/manifest/index inventory and typed OID witness. All successful
same-release cold artifacts must be byte-identical; rejected controls
must not publish artifacts.

The existing INTEGER enumeration trailing-comma (#87) and uppercase
SMIv1 TRAP-TYPE (#95) acceptance remains visible in both releases; this
is a frozen behavioral baseline, not a conformance endorsement. The
notification OBJECTS trailing-comma control rejects strictly and
compiles permissively with a warning. No fix or source rewrite is run.

These installed diagnostic checks are not yet a generic replayable
SARIF/parity/determinism benchmark profile. Do not re-advertise one until
a trusted suite can independently bind the inputs, native outputs and
diagnostics; do not treat these checks as performance qualification.
