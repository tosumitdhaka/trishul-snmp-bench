# trishul-snmp-bench

Compare **specific work**, not package names. This Python 3.11–3.15 harness runs
trusted local SNMP clients or SMI compilers against independent fixtures.
Version `0.1.5` identifies the **harness**, not any participant. The
controller uses only the Python standard library (`dependencies = []`).
Participants run from separate installations; running the harness does not
install packages or fetch data.

## Run a profile

Choose a [loopback SNMP GET](profiles/snmp/README.md) or an
[offline two-module SMI compile](profiles/smi/README.md). Follow the profile's
instructions to stage verified inputs and produce a manifest outside this
checkout. From the repository root, with your own manifest and a **new** receipt
path:

```sh
python3 -B bench.py plan "$MANIFEST"
python3 -B bench.py run "$MANIFEST" --out "$RECEIPT"
python3 -B bench.py replay "$MANIFEST" "$RECEIPT"
python3 -B bench.py compare "$MANIFEST" "$RECEIPT" --pair "$MANIFEST_2" "$RECEIPT_2"
```

Use `--warmup N --repeats M --order balanced-serial|serial` on `run` to execute
a balanced AB/BA repeat schedule (`core/schedule.py`) and emit a `schema: 2`
receipt containing per-slot `timing_distribution` quantiles, `samples_ns`, and
optional content-addressed `aux_proofs` artifacts (`core/artifacts.py`). Pass
`--artifact-dir DIR` to `replay` or `compare` to verify referenced `aux_proofs`.
Single-shot runs (`--warmup 0 --repeats 1`) continue to emit `schema: 1`
receipts.

## Using with Python & Rust Tools

- **Python & PyO3 wheels**: Install each participant version in its own isolated
  virtual environment, generate an identity lock with
  `python3 -B bench.py inspect identity-draft.json`, and run against the modular
  Python adapters (for example `adapters/snmp/python_clients.py`).
- **Rust & native CLI tools**: Build the Cargo runner crates
  (`runners/snmp-native`, `runners/smi-native`) or configure isolated CLI
  wrappers (`adapters/snmp/netsnmp_cli.py`, `adapters/smi/native_smi_cli.py`),
  recording optional `build` provenance and `version_mode` (`json`, `regex`, or
  `wrapper`) when locking the executable with `bench.py inspect`.
- **Cross-repo CI automation**: Call
  `tosumitdhaka/trishul-snmp-bench/.github/workflows/reusable-bench.yml@v0.1.5`
  via `workflow_call` to run `plan`, `run`, `replay`, `compare`, and
  Markdown summary rendering on pull requests or scheduled jobs.

See the [Python & Rust/CLI usage guide](docs/usage-python-and-rust.md) for
end-to-end setup, manifest, and `workflow_call` examples.

## Generic N-way cohorts

`bench.py compare` replays each receipt strictly before ranking and groups
successful arms **strictly within their apples-to-apples cohort**
(`core/cohort.py`)—cross-cohort comparisons are rejected rather than mixed:

- SNMP: `python-snmp-typed`, `python-snmp-values`, `python-snmp-v3arch`,
  `python-snmp-v1arch`, `rust-snmp-native`, `cli-snmp`
- SMI: `python-smi`, `rust-smi-lib`, `native-smi-cli`

Adapters span modular Python clients (`adapters/snmp/python_clients.py`), native
CLI wrappers with isolated environments (`adapters/snmp/netsnmp_cli.py`,
`adapters/smi/native_smi_cli.py`), and Rust 2024 runner crates
(`runners/snmp-native`, `runners/smi-native`). SMI suites also cover OID
resolution, case-collision handling, SARIF output, and determinism checks.

A manifest selects one suite, profile, oracle and control policy and lists the
participants in order. To try another compatible release, create a separate
installation, change the arm's version and hashes in the **input data**, and
regenerate the manifest. `python3 -B bench.py inspect identity-draft.json` derives
locks for a **trusted local** installation, including optional `build`
provenance and `version_mode` (`json`, `regex`, or `wrapper`) for native
executables.

Inspect every slot, including exclusions. A functional pass means the declared
work passed its oracle; it does not rank libraries. Replay checks recorded
results against a separately supplied trusted manifest, checks the ordered
slot/eligibility and proof contracts, and reports successes and exclusions.
Replay does not rerun participants or authenticate unsigned measurements. Suite
hooks and adapters are executable code, **not sandboxed**.

On platforms that can enforce it, controlled mode selects one allowed CPU and
a **per-process** 1 GiB virtual address-space limit at the fixture-host and
participant-pre-exec boundaries. See
[controls and strict replay](docs/evidence.md) for scopes, metrics and
independent retention of the written receipt's SHA-256. Keep receipts and
machine-local manifests outside the repository.

## Documentation

- [Python & Rust/CLI usage guide](docs/usage-python-and-rust.md) — step-by-step setup and manifest workflows
- [SNMP profile staging](profiles/snmp/README.md) & [SMI profile staging](profiles/smi/README.md) — input staging and manifests
- [Controls and strict replay](docs/evidence.md) — resource controls, `schema: 1`/`schema: 2` receipts, and strict replay
- [Capability decisions and exclusions](docs/coverage.md) — supported scopes and deferred items
- [Historical evidence](docs/history.md) — archival records and exact SHA-256 hashes (archived results do not establish current competitor comparisons)
- [Changelog](CHANGELOG.md) — release history (`v0.1.0`–`v0.1.5`)

## Releases

Pushing a `v*` tag whose version matches `pyproject.toml` automatically runs
the test suite and publishes a GitHub Release via
`.github/workflows/release.yml`.

Run repository checks with `python -B -m unittest discover -s tests -v`.
Distributed under the [MIT license](LICENSE).
