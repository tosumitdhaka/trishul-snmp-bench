# Benchmark index

Start with the [canonical Trishul-SNMP 0.7.4 release guide](benchmarks/trishul-snmp-0.7.4/INDEX.md) for the actual workload grid, implementation identities, matched exclusions, adverse observations, report and evidence links.

Reusable tooling is kept separate: [common harness and adapter/configuration guide](benchmarks/common-harness/README.md); [actual six-participant demonstration](benchmarks/trishul-snmp-0.7.4/neutral-comparison/DEMO.md); [verified specialist version-selection proof](benchmarks/trishul-snmp-0.7.4/specialist-version-smoke/DEMO.md). A functional/configuration proof is not a new full comparative timing study.

Prior internal-version and cross-library studies remain at their exact original upstream commits; see the release guide's historical context instead of pooling unmatched old measurements.

The [neutral v2 audit remediation and controlled comparison](benchmarks/trishul-snmp-0.7.4/neutral-v2/README.md) has a separate owned-output/timing contract and direct fixture telemetry; the [v2 reusable runner](benchmarks/common-harness/v2/README.md) is the preferred fresh collection path.

[TSMI starter](../suites/tsmi/README.md) uses a separate compiler/corpus/result contract and actual two-module functional proof. It does not share SNMP wire assumptions or timing units.
