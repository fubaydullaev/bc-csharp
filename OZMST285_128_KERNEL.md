# Explicit 128-bit nibble-transform kernel

Updated 2026-11-25. `OzMSt285Algorithm1_128Core.Transform` in `crypto/src/crypto/digests/OZMST285Algorithm1_128Core.cs` processes four 16-byte inputs:
current state, next explicitly framed block, current round key and original key.
It returns an owned 32-byte result: next state[16] || next round key[16].

The source is the supplied 285-named PDF, internally O'z DSt 1106:2009, sections
6.1/6.2. Packed bytes are HIGH nibble first, row-major 4x8 elements. Literal
second-nibble R (LOW nibble of original_key[0]) must be 4,6,8 or 10; the first
nibble may be odd. XOR compression, the parameterized powers/mixing/shifts and
ten rounds match the independent Python modular-inverse reference.

This result contains a SENSITIVE WORKING ROUND KEY. It is not a 256-bit digest,
MAC tag or wire/PKI format, and cannot supply the unresolved keyed-hash binding
for algorithm 270/286. No padding, length/checksum trailer or complete message
hash/MAC is added. Full original-key matrix approval remains a separate gate.

Caller inputs remain unchanged, including when they alias. Invalid sizes/R
reject without a partial result. Owned scratch is cleared on success/failure;
returned storage belongs to the caller. Complete runtime/CPU/caller-copy erasure
and constant-time behavior are not established.

The required 96-record corpus covers four R values, eight patterns and three
chained blocks. SHA-256:
785421530e7913e068a941018a06601e4fb252a6357be2649fecf69c45786098.
It is derived TEST data, not an official vector suite. 53 selected NUnit tests including GOST pass Windows/native Linux. Actual net6.0 and netstandard2.0 DLLs each pass all 96 records and ownership/chaining checks; six malformed processes reject precisely.
Do not sum overlapping assertions as official vectors. No complete CI/security
review or upstream acceptance is claimed.

See the separate review packet reference/OZMST285_128_KERNEL.md and
interop/README.md for code/runtime/assembly hashes and reproduction.

This is an array-only raw API, available in both checked target assemblies.
Owned nibble arrays are cleared in finally scopes; runtime copies may remain.
No fictitious Java-style constraint hook or IDigest/production factory added.
The isolated .NET 6 runtime is a compatibility target, not a deployment choice.


## Explicit-trailer message-chain API (2026-12-21)

The 128-bit digestFramed / DigestFramed / 128_digest_framed API processes
arbitrary byte messages, zero-pads a nonempty partial 16-byte final message
block, seeds state from the first block (or the first trailer if the message
is empty), and absorbs explicitly supplied 32- or 64-byte serialized trailers.
The caller supplies their bytes and order; there is no default trailer formula.
Only the 16-byte final state is returned. Intermediate round-key state is
cleared; managed-runtime erase limitations still apply. The interface does
not establish the definitive 128-bit framing or keyed-hash profile.

The 96 derived records cover 4 R values, 12 message lengths and both
trailer sizes, including empty and boundary messages. The fixtures follow
the independent raw-transform reference and represent two caller-selected
test encodings. Their shared SHA-256 is
75025868b495ed44a4d4e8f46b80074f643be086672123f45864d22ec4e81809.
All five focused source builds pass. See [profile evidence](contrib/ozmst-profile/README.md)
for explicit numerical and public DER checks; no national profile is inferred.
