# Explicit algorithm 1 functional-key preparation

Updated 2026-11-25. Experimental C# helper in `crypto/src/crypto/generators/OZMST270Algorithm1KeyMaterial.cs`.

```csharp
byte[] first = OzMSt270Algorithm1KeyMaterial.Prepare(key32, initialHash);
byte[] next = OzMSt270Algorithm1KeyMaterial.Refresh(first, refreshHash);
```

Pass explicit callbacks; no hash/profile default is installed. Prepare accepts
32 bytes (K || initial_hash(K)) or 64 bytes (owned K || Kf copy; no hash call).
Refresh requires 64 bytes and calls refresh_hash(K,previous_Kf), retaining K.
Every hash must return exactly 32 output bytes. Refresh timing, fresh CBC IVs and
peer synchronization belong to the caller's protocol. Cipher initialization
remains separate and may reject unsupported short session expansion material.

The source is the supplied 270:2024 sections 5.2.2.1.1 / 5.5. The necessary
production 256-bit keyed-hash binding is unresolved; this helper does not choose
HMAC, truncation or a production OID to resolve it. The shared transcript's
SHA-256/HMAC-SHA-256 bindings are TEST examples only, not official vectors.

Four keys, three material states and both schedule interpretations produce
24 independent-reference block outputs. Mandatory fixtures also exercise the
actual helper/cipher boundary. Callback argument order, output-length rejection,
invalid inputs before callbacks, ownership and failure/cleanup are tested.
See the separate review packet reference/OZMST270_KEY_PREPARATION.md and
interop/README.md for source revisions, exact observed results and limitations.

This is local implementation evidence, not production certification, an EVP/JCA/
PKI mapping, complete CI or upstream acceptance. Variable-time arithmetic and
managed/runtime/caller memory copies still require security review.

Callbacks write an owned 32-byte scratch output and return its byte count.
Owned input/output scratch arrays are cleared on return/exception; callback
exceptions propagate. Returned arrays belong to the caller. No complete managed
runtime erasure guarantee is made. No new factory registration is added.

Verified at code ac139ad5: 46 selected tests including GOST regressions pass
Windows/native Linux. Existing 2,328 overlapping corpus cases pass. Direct
checks against actual net6.0 and netstandard2.0 DLLs verify all 24 cipher outputs
and callback cleanup; six changed/truncated/malformed transcript processes
reject precisely. The isolated .NET 6 runtime is a compatibility-validation
target, not a deployment recommendation. Five new methods cover this helper.
