# Exact readable sample-column evidence

The original conventional JSONL shard bytes from [aae8ca10](https://github.com/tosumitdhaka/trishul-snmp/tree/aae8ca10f7bd56e9d000976696a22ada70e7956e/docs/benchmarks/common-harness) are stored as inspectable JSONL column tables in this repository. No measurement, digest, original manifest, original unpacker, or CSV changed. Original source/provenance and documentation bytes remain frozen; the relocation mapping identifies original virtual paths and physical compact paths. Private originals remain available to the owner.

Non-sample records are byte-for-byte unchanged. Each samples record becomes a JSON array `["samples-table", constants, columns, rows]`: each row is an array in the explicit column order; constant fields are literal values shared by every row, and the only indexed field, `result_sha256`, names a zero-based row of the full literal SHA-256 dictionary in that run's `compact.json`. Both variable and constant digest values use that same dictionary. Every original row, phase, operation slot and nanosecond count remains readable. There is no binary, compressed, encrypted or encoded payload.

| Representation | Six-arm | Two-arm | Total |
|---|---:|---:|---:|
| Original JSONL bytes | 9,181,407 | 28,446 | 9,209,853 |
| Column JSONL + mapping/dictionary bytes | 3,151,886 | 26,557 | 3,178,443 |

This saves 6,031,410 plaintext bytes (65.49%, 2.90× smaller); the unchanged original manifests are excluded on both sides. This is not a Git pack or clone-size claim.

From the repository root:

```sh
e=docs/benchmarks/trishul-snmp-0.7.4/neutral-comparison
python3 -B bench.py tsnmp restore "$e/evidence/six-arm/manifest.json" /new/path/six-arm.json
python3 -B bench.py tsnmp restore "$e/evidence/two-arm/manifest.json" /new/path/two-arm.json
python3 -B "$e/check_release.py"
```

The decoder admits at most 64 shards, 240,000 bytes per shard, 12 samples per table, bounded mapping and digest inventory, exact schemas and canonical order. Each reconstructed line count, byte length and SHA-256 must equal the immutable original manifest. The original unpacker then verifies the complete raw byte length/SHA-256. No output replacement; failure deletes the temporary shard reconstruction and gives no successful raw output. The release checker additionally validates the relocation mapping, regenerates both exact CSVs, and checks real nested-clock corruption failures. The unchanged historical unpacker is only for the original conventional shards, not the compact input. Plain checksums detect relative drift, not independent hardware attestation.
