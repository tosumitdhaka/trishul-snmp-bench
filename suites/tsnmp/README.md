# TSNMP suite (network protocol)

- [New neutral v2 runner and owned-output/fixture control](../../docs/benchmarks/common-harness/v2/README.md)
- [Legacy configurable v2c adapter harness](../../docs/benchmarks/common-harness/README.md)
- [Canonical 0.7.4 SNMP release evidence](../../docs/benchmarks/trishul-snmp-0.7.4/INDEX.md)
- [Specialist version-selection launcher](../../docs/benchmarks/common-harness/specialists/README.md)

Each profile declares public output types, session/source policy, fixed opposite fixture, supported protocol/operations, exact typed or wire evidence, and timing boundaries. The historical neutral demo is a compatibility demonstration, not a calibrated ranking. Synchronous native bindings, full typed results, values-only APIs, shared sessions and ephemeral connections are not implicitly equivalent.

```sh
python3 -B bench.py tsnmp info
python3 -B bench.py verify
```

Collection requires explicitly selected compatible installed artifacts and new output directories. Read the workload's own setup instructions before collecting anything.
