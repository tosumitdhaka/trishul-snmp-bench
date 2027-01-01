# trishul-snmp-bench

A neutral, version-selectable benchmark harness for SNMP libraries and SMI compilers.

**Development baseline, unreleased.** This checkout currently defines project
metadata and continuous integration, not an executable benchmark. Benchmark
commands, participant adapters, workload profiles and evidence/replay contracts
will be integrated in separately reviewed changes. The harness version is
independent of any participant library's version.

## Development checks

Use Python 3.11 or newer. The initial repository contract has no third-party
runtime dependencies:

```sh
python -B -m unittest discover -s tests -v
```

The CI workflow runs the test suite on supported Python versions, including
pull requests targeting the development integration branch. A run discovering
zero tests is an error in CI.

## Historical evidence

The earlier research snapshot remains available at
[commit 86d8a28c](https://github.com/tosumitdhaka/trishul-snmp-bench/tree/86d8a28c7da757a00721e5570dae9e5fdf5e4757)
in [draft PR #1](https://github.com/tosumitdhaka/trishul-snmp-bench/pull/1).
Its artifacts are historical observations, not current competitor results or
claims of a released harness. They are not copied into this development tree.

Distributed under the [MIT license](LICENSE).
