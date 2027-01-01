# Trishul SNMP Bench

A shared, independently versioned benchmark workspace for Trishul's Python and Rust SNMP tools, SMI compilers and compatible third-party implementations. The harness separates resource-constrained execution, public adapter capabilities, workload/fixture verification, measurement units and evidence replay. No package wins by receiving an easier workload, replacing its public transport, or scoring an unsupported operation.

This review branch contains the preserved **0.7.4 candidate** SNMP benchmark evidence, a separately versioned corrected neutral v2 harness and actual controlled study, and a small functional SMI starter. No release or benchmark claim is implied by the repository itself; each report identifies its own work, proof and observed limitations.

## Start here

- [Benchmark index](docs/benchmarks.md)
- [TSNMP suite](suites/tsnmp/README.md)
- [0.7.4 release-specific evidence](docs/benchmarks/trishul-snmp-0.7.4/INDEX.md)
- [Reusable neutral v2 runner](docs/benchmarks/common-harness/v2/README.md) and [controlled fixture/client study](docs/benchmarks/trishul-snmp-0.7.4/neutral-v2/README.md)
- [Historical neutral v1 configuration and results](docs/benchmarks/common-harness/README.md)
- [TSMI starter: actual Python and Rust-backed compiler functional proof](suites/tsmi/README.md)

From a clean checkout on Python 3.12:

```sh
python3 -B bench.py list
python3 -B bench.py verify
python3 -B bench.py tsnmp info
python3 -B bench.py tsmi replay
```

`verify` runs bounded **offline reference checks**, not new timed benchmarks. Pinned installed-package replay and new benchmark collection have explicit setup and fresh-output instructions in each profile. Reference hashes, profile status ledgers and actual raw/compact evidence live beside the reports under the release directory. The high-resolution capacity journals are owner-only; the public compact projection has enough information to replay the published status/summary.

The default test traffic is valid synthetic IPv4 loopback only. Restricted SNMP runs use one logical CPU and hard/soft 1 GiB address-space limits per relevant process; they are not physical RAM cgroups or an exclusive host. Report scope, controls and actual matched work matter. No unsupported score, inferred device capacity, universal nonblocking claim or leak-freedom guarantee.

License: [MIT](LICENSE). Existing Trishul-SNMP benchmark code and evidence retain [upstream MIT notice and provenance](NOTICE.md). External implementations and dependencies are not bundled.

The registry in each suite declares the local command entrypoints, while its fixture/corpus oracle and metric definitions remain separate. The SMI starter is a functional compiler capsule (not a shared SNMP wire benchmark or broad performance claim); the common evidence gate runs both suites. Use the v2 runner for fresh controlled SNMP collection and the explicitly named legacy runner only when reproducing its original measurement boundary.
