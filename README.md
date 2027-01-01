# trishul-snmp-bench

Compare **specific work**, not package names. This unreleased Python 3.11+
harness runs trusted local SNMP clients or SMI compilers against independent
fixtures. Version `0.1.0.dev0` identifies the **harness**, not any participant.
The controller uses the standard library. Participants run from separate
installations; running the harness does not install packages or fetch data.

## Run a profile

Choose a [loopback SNMP GET](profiles/snmp/README.md) or an
[offline two-module SMI compile](profiles/smi/README.md). Follow the profile's
instructions to stage verified inputs and produce a manifest outside this
checkout. From the repository root, with your own manifest and a **new** receipt
path:

```sh
python bench.py plan "$MANIFEST"
python bench.py run "$MANIFEST" --out "$RECEIPT"
python bench.py replay "$MANIFEST" "$RECEIPT"
```

A manifest selects one suite, profile, oracle and control policy and lists the
participants in order. To try another compatible release, create a separate
installation, change the arm's version and hashes in the **input data**, and
regenerate the manifest. Do not change the runner or relabel a wheel to make an
incompatible build pass. `python bench.py inspect identity-draft.json` derives
locks for a **trusted local** installation. An installed-tree fingerprint and a
wheel digest answer different questions; keep known-good source hashes
separately. A Rust-backed Python wheel is not a native Rust API benchmark.

Inspect every slot, including exclusions. A functional pass means the
declared work passed its oracle; it does not rank libraries. Replay checks
recorded results against a separately supplied trusted manifest, checks the
ordered slot/eligibility and proof contracts, and reports successes and
exclusions. A valid record is not a claim that all participants passed. Replay
does not rerun participants or authenticate unsigned measurements. Suite hooks and
adapters are executable code, **not sandboxed**.

On platforms that can enforce it, controlled mode selects one allowed CPU
and a **per-process** 1 GiB virtual address-space limit at the fixture-host
and participant-pre-exec boundaries. This is not 1 GiB of
resident memory, a group-wide cgroup limit, or an exclusive physical CPU.
A controlled pass alone does not establish matching work or statistically
stable timing. See [controls and strict replay](docs/evidence.md) for scopes,
metrics and independent retention of the written receipt's SHA-256. Keep
receipts and machine-local manifests outside the repository.

## What is covered?

See the [capability decisions and exclusions](docs/coverage.md).
[Historical evidence and its exact hashes](docs/history.md) are separate:
an archived result does not establish a current competitor comparison.

Run repository checks with `python -B -m unittest discover -s tests -v`.
Distributed under the [MIT license](LICENSE).
