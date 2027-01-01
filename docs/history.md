# Replaying the historical studies

The lean runner is not a new home for old measurements. The
[archival tree](https://github.com/tosumitdhaka/trishul-snmp-bench/tree/86d8a28c7da757a00721e5570dae9e5fdf5e4757)
contains the original programs, data, result boundaries and
[attribution notices](https://github.com/tosumitdhaka/trishul-snmp-bench/blob/86d8a28c7da757a00721e5570dae9e5fdf5e4757/NOTICE.md),
including the 2026 GhaatakJi notice for imported material. The lean project
retains its existing 2027 MIT license; a link does not relicense the archive.
Upstream wheels, standards files and external datasets retain their own terms.

| Original record | SHA-256 of the linked file's raw bytes |
|---|---|
| [SNMP release evidence index](https://github.com/tosumitdhaka/trishul-snmp-bench/blob/86d8a28c7da757a00721e5570dae9e5fdf5e4757/docs/benchmarks/trishul-snmp-0.7.4/evidence.sha256.json) | `9f676e390fabb5573f33d76a37f9646015affc6d2ee795eadc07e46083dbd87f` |
| [Controlled GET evidence index](https://github.com/tosumitdhaka/trishul-snmp-bench/blob/86d8a28c7da757a00721e5570dae9e5fdf5e4757/docs/benchmarks/trishul-snmp-0.7.4/neutral-v2/evidence.sha256.json) | `c471cea797a84a74d622aca69b5b1b742f46a61d44a2632a311fb1f01908d6f3` |
| [SMI functional evidence index](https://github.com/tosumitdhaka/trishul-snmp-bench/blob/86d8a28c7da757a00721e5570dae9e5fdf5e4757/suites/tsmi/evidence.sha256.json) | `ea5af5df9910903df147904c7c20b49eceefc7689cf1b3337921b524cb138a51` |
| [SNMP evidence migration map](https://github.com/tosumitdhaka/trishul-snmp-bench/blob/86d8a28c7da757a00721e5570dae9e5fdf5e4757/docs/benchmarks/trishul-snmp-0.7.4/path-migration.json) | `a36b1423997c3268a7bfc6ab8ee9d5d425ff23ce60f725c4ed33e7252eded90b` |

To replay offline, use a **separate clean checkout** of that exact trusted
commit: confirm `git rev-parse HEAD`, compare the four files with the SHA-256
values above, then run `python -B bench.py verify` **in the archival checkout**.
Verification checks stored evidence, not new timing. The original 144-cell
capacity gate failed; the separate 12-cell follow-up passed. Do not overwrite
one with the other. The 84 controlled GET slots cover two Python TSNMP builds,
not eight dozen implementations. The archived SMI run was functional, not a
compiler speed comparison.


## Erratum: PyO3 multi-GET

The frozen [README (line 56)](https://github.com/tosumitdhaka/trishul-snmp-bench/blob/86d8a28c7da757a00721e5570dae9e5fdf5e4757/docs/benchmarks/common-harness/README.md#L56)
and [demo (line 30)](https://github.com/tosumitdhaka/trishul-snmp-bench/blob/86d8a28c7da757a00721e5570dae9e5fdf5e4757/docs/benchmarks/trishul-snmp-0.7.4/neutral-comparison/DEMO.md#L30)
incorrectly described `V2cClient.get_many` as separate GETs. The original
[adapter](https://github.com/tosumitdhaka/trishul-snmp-bench/blob/86d8a28c7da757a00721e5570dae9e5fdf5e4757/docs/benchmarks/common-harness/adapters/rust.py#L14-L32)
actually excluded any non-singleton GET and called only `get`.

An independent loopback check of the same Linux x86-64 ABI3 PyO3 0.2.4 wheel
(SHA-256 `ad6fd3bc0ced28073dbf8d31686990f80b46f0cebbca5c34c96c6f0e9edc2b3e`)
verified the loaded native extension against the archive. Calling
`get_many` with ten distinct OIDs produced **one 213-byte GET request**,
ten ordered bindings, one reply and ten correct Python integers, with no
public ASN.1 tags. This corrects capability admission, not the original
measurement. The frozen singleton results and GET10 exclusions remain
historical; no older timing is reclassified or extrapolated. The lean
mixed-values profile checks same-PDU values and wire tags, while strict mixed
additionally requires public ASN.1 wrappers.
