# IPv4 loopback GET pilot

These **functional**, synthetic profiles use fresh clients against an independent stdlib UDP fixture. Each arm sends two public GET calls through one opened session. No devices, MIB lookup, timing ranking, credentials, or external endpoints are involved.

| Profile | Python TSNMP manager | PySNMP asyncio dispatcher | TSNMP Rust PyO3 client |
|---|---|---|---|
| integer | one numeric public binding, verified INTEGER on wire | same | same, Python int from synchronous binding (no public ASN.1 tag) |
| mixed | two API-tagged bindings in one PDU | same | excluded from strict typed profile: returned Python primitives do not carry public ASN.1 tags |
| mixed-values | two ordered values in one PDU, independently verified wire tags | same | same via one `get_many` call per PDU; no public ASN.1 tag claim |
| native Cargo, command-line process, simulator | not these participant roles | not these participant roles | binding is **not** native crate benchmarking |

The mixed cases check an ordered INTEGER and a binary OCTET STRING (includes NUL and FF). They share the same wire workload; only the strict mixed contract additionally requires the public API to report ASN.1 tags. Scalar equality requires the actual returned OID and numeric value plus the locked wire INTEGER, not an ASN.1 type wrapper from the FFI. The fixture records source, requests and replies; pure verification reconstructs complete packets against the independent oracle, accounting for the request ID. No inference about SNMPv1/v3, walks, tables, peak capacity, all ASN.1 tags or other features. All adapter/fixture processes are trusted local code. The fixture intentionally accepts only the two canonical short-form PDUs shown here; it is not a general agent or BER validator.

## Use an existing local installation

The external example arm list pins two TSNMP wheels, two PySNMP wheels plus their pyasn1 dependency, and one Linux x86-64 ABI3 PyO3 wheel. Versions and artifact hashes are **data**, not branches in the adapter. Start with an empty scratch directory. Place the exact listed wheels in a local wheelhouse. Create a separate venv for each arm at its `runtime` location in `arms.json`; install **only** its listed wheels from the local wheelhouse (e.g. `python -m pip install --no-index --no-deps /path/to/pkg.whl` for each pinned wheel). A different platform or version needs its own verified wheel and hash. For alternative builds, copy the arm list, change pins/install paths, and pass `--arms /path/to/arms.json`. Do not run untrusted adapters.

From the repository root:

```sh
python profiles/snmp/make_manifest.py integer --wheelhouse /path/to/wheels --venvs /path/to/venvs --out /tmp/snmp-integer.json
python bench.py plan /tmp/snmp-integer.json
python bench.py run /tmp/snmp-integer.json --out /tmp/snmp-receipt.json
python bench.py replay /tmp/snmp-integer.json /tmp/snmp-receipt.json
```

Run `mixed` and `mixed-values` with fresh filenames for the strict-typed and values-plus-wire profiles. The example builder only materializes the manifest using the generic `inspect` command; it does not install anything or run SNMP. Keep generated machine-specific manifests and receipts outside the repository.
