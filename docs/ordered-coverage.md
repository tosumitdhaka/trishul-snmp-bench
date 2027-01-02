# Ordered MIB coverage: independent correctness proof, not a timing profile

This is a local, opt-in proof kernel. The existing cold-per-target hand-oracle
profile is unchanged. **Do not use the ordinary small `bench.py` protocol to
run the full corpus.** Its process reply/time limits and per-target cache
semantics are a different experiment. No new hosted full-corpus result is
claimed here.

## Historical evidence preserved unchanged

The original Python SMI [v0.6.4 paired correctness run](https://github.com/tosumitdhaka/trishul-smi/actions/runs/53279967828)
used commit [ac7fbbb4aafeacdce4472a8e818767e02bb21e63](https://github.com/tosumitdhaka/trishul-smi/tree/ac7fbbb4aafeacdce4472a8e818767e02bb21e63/.github/v064-focused-corpus).
The original reader and historical policy are not rewritten. Obtain its
exact reader directory and the official [strict](https://github.com/tosumitdhaka/trishul-smi/actions/runs/53279967828/artifacts/18458802658)
or [permissive](https://github.com/tosumitdhaka/trishul-smi/actions/runs/53279967828/artifacts/18459946347)
sanitized artifact. Offline, using CPython 3.12.16:

```sh
python3 -I -B tools/replay_v064_coverage.py strict "$STRICT_ZIP" "$EXACT_READER_DIR"
python3 -I -B tools/replay_v064_coverage.py permissive "$PERMISSIVE_ZIP" "$EXACT_READER_DIR"
```

The lock verifies every historical reader file and both archive SHA-256s.
The exact original verifier was used for both historical archive replays:
10/10 batches per mode, 4,177 accepted/643 failed strict and 4,602 accepted/218
failed permissive in both arms, zero gained/lost and byte-identical re-emitted
sanitized ZIPs. This is evidence of the old comparison, not a new compiler run.

The new proof kernel adapts the source manifest, ordered ledger, independent
owner/index reconstruction and bounded proof ideas of those upstream MIT
licensed scripts (Copyright (c) 2026 GhaatakJi). The original upstream
license and corpus notices remain applicable; no vendor MIB source, module
text, arbitrary diagnostics or cache payloads are included here.

## New local protocol

`smi.compile.ordered-batch.v1` is an untimed adapter invocation boundary.
Use the authenticated archived source from commit
`511b1b61a75a7b485be817f888434a9ac23a628b` (archive SHA-256
`9cd6b8b9e24fec81396c8d857350b83b4185062d053f3426cbcafedd34415f68`).
`bind_librenms` reproduces the exact file/ordered-reader/target manifest
(SHA-256 `e1cf72bf236d437afddcc8885e692c8eeca77e6baf2843ab376115931b1c2b45`).
There are 4,984 files, 418 reader roots and 4,820 selected names; the two
oversized targets stay excluded. A full plan has nine 500-root batches and
one 320-root batch in that exact order. Only a separately labelled synthetic
plan may use smaller batches and a different manifest.

`OrderedSession.begin` supplies one exact locked batch to an independently
qualified adapter and requires an isolated source, output and persistent
arm/mode cache. The caller must preserve one stable HOME/cache and ordered
readers across its fresh native processes, and use an offline protected
execution boundary. `finish` independently verifies actual raw emitted
files and cache entries, typed singleton ownership and source raw/decoded
content hashes. It emits bounded sanitized gzip chunks with
domain-separated commitments; the compact receipt holds only chunk names,
sizes, SHA-256s and summaries. `replay` checks chain/target order/source
and cache witnesses, unique singleton ownership and receipt arithmetic.
Raw native artifact payloads stay local and cannot be reconstructed from
the public hashes. Replay is integrity checking of prior collected witnesses,
not a new parser/consumer validation. Schema 2 retains the stored compressed
packet SHA and checks single-stream CRC/bounds/canonical JSON across supported
interpreters; it does not demand byte-identical recompression from another
CPython/zlib version. Earlier schema 1 packets and the original historical
reader remain unchanged. `compare_collected` reconstructs the
matched/left-only/right-only/both-rejected/identity-HOLD matrix without
mixing correctness with performance or claiming full semantic equivalence.

Report emitted numeric OID strings separately from independently witnessed
absolute OIDs. Unknown anchors, unresolved suffixes, references/provider
screens, ambiguous keys and type-only modules lacking explicit source/IR
oracles are never silently certified. An omitted colliding index key can be
correct producer behavior but not evidence that a downstream numeric lookup
is unambiguous. A PyO3 result without native source/dependency witnesses is
not counted as exact corpus identity.

## Checkpoint and Python cache stages

The controller re-derives the full plan from the trusted manifest and
explicit arm identity, and will not accept a rehashed noncanonical plan.
Python schema-4 parsed-but-dependency-blocked AST cache entries may be
included only with source/raw/text/hash and actual parsed-trace witnesses
bound to a native result and independently read on-disk cache. Such an entry
does not convert a failed target into a compiled result. Python also locks
the two installed grammar source hashes and the historical
CPython 3.12.16/Lark 1.3.1 cache options. The controller re-reads only the
bounded grammar checksum prefix and file hashes, never unpickles content;
one stable private HOME and unchanged predecessor entries are required.

For a future protected hosted launcher, a trusted auditor may call
`begin`, `save_checkpoint`, then stop/launch the separate offline arm UID
with exactly the returned context. After that UID is quiescent, give
read-only audit access to output/cache and resume using
`OrderedSession.restore`, then `finish` and `save_checkpoint`. Restore
checks the auditor-owned mode-0700 directory, private regular checkpoint
file, plan/root/device-inode/active-context binding, prior chunk hashes,
cache/grammar predecessor commitments and pinned source witnesses. The
checkpoint is **private** (contains absolute paths and audit state), not a
public aux artifact. The caller must enforce worker quiescence and the
read-only ACL; this API does not construct privileged units or claim to
sandbox a running worker. A final independent replay verifies every chunk
before any sanitized export. A partially collected or failed checkpoint is
not permission to restart from a fresh cache.

## Current limits and qualification still needed

The local pilot is a tool-development check. Full hosted use needs reviewed
source/build/toolchain and lock staging, full exact Python/Rust native source/cache witness cohorts, a separate stable-mode workflow controller
with bounded sanitized artifacts (not the generic receipt pipe), independent
security/provenance review and actual released consumer checks including
module-qualified/numeric lookup, typed metadata, ambiguity and lazy loads.
Historical consumer test inputs are not re-labelled as new producer outputs.
New plans use version 2 with receipt and chunk schema 3. After raw
source/artifact/cache observation, schema 3 stores a closed, bounded typed
structural projection and independently recomputes provider, reference, type,
OID, ambiguity and dependency-artifact closure screens during public replay.
It checks the historical owner/ref/necessary-screen commitments as well as
the exact new screens and cache row namespace/schema/path uniqueness.
Only an explicit source-bound anchor (OID and independently locked source
SHA-256) counts in schema 3 `anchored_nodes`; old string hints remain
historical `legacy_anchored_nodes`. Old version-1/schema-2 plans remain
readable with their original meanings (explicit `proof_schema=2`).
A typed projection reproduces necessary screens, not hidden raw fields,
ASN.1 semantic conformance or downstream consumer behavior. It is still
`COLLECTED_PENDING_REVIEW`, never a semantic/performance qualification.
Only after those gates should the fixed 4,820-target jobs run. Run distinct
modes on independent standard free Linux GitHub-hosted VMs; never shard
through the middle of a cache lineage. The current release benchmark remains
authoritative until its independent performance replacement qualifies.
