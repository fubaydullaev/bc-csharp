# Experimental algorithm 1 C# ISigner adapters

`OzMSt286Algorithm1MessageSigner` implements BC's ISigner for streaming messages
and exactly-32-byte external prehashes. It uses the same deliberate BE-MINIMAL /
unkeyed OZMST285 algorithm 2 hash prototype as Java/OpenSSL/Botan. It does not
register SignerUtilities, production OIDs, ASN.1, CSR/certificate/PFX or key stores.

Construct `OzMSt286Algorithm1Parameters(p,q,R,g)` with explicit values and then
private x,u or public y,z key parameter objects. Imported domains are bounded to
p=256..4096 bits and q=255..256 bits; probable-prime certainty is 128 and group/
subgroup relations are checked. Private values derive a validated public pair.
These checks do not approve a production domain. u=1 requires a public generator,
a caller protocol decision. Annex A's 1021-bit modulus is a numerical fixture,
not a software production default under the supplied p>2^1023 requirement.

All signer profile choices are explicit:

```
new OzMSt286Algorithm1MessageSigner(explicitSbox,
    OzMSt286Algorithm1MessageSigner.Encoding.BeMinimal,
    OzMSt286Algorithm1MessageSigner.InputMode.Message, null);
```

Use InputMode.Prehash for external input. A positive control R1 selects session
mode; null selects no-session mode. Init(true,privateKey) / Init(false,publicKey)
select operations. ParametersWithRandom is accepted, but deterministic signing
does not request that RNG. Explicit private-value imports remain supported. The key-generator adapter
described below generates scalars within the caller-supplied domain.

The message hash uses the owned 128-nibble explicit table. Its 32 output bytes
become an unsigned BE integer. The nonce callback encodes the exact unreduced
m+(1+mR)c as minimal unsigned BE (zero is one zero octet), hashes with the same
table and interprets the hash bytes as BE. The existing integer core handles
hash-zero/equation retries with a 128-attempt bound. Signature transport is
r[P]||s[Q] with optional y1[P], fixed-width BE; P/Q are modulus/order byte widths.
No equal-width DSA or DER encoding is assumed. Verification requires exact length
and canonical integer/subgroup values.

Update(byte), BlockUpdate(array,offset,length) and (where supported) BlockUpdate
(ReadOnlySpan) may be mixed. External prehash bounds apply across updates. Short,
oversized or invalid-range input fails and resets buffered input for reuse.
Finishing consumes/reset input on malformed signatures or math failure. Reset
retains the key; Clear releases key references and resets input while retaining
profile/table/control values. Every failed Init invalidates the previous key.
Tables are cloned, keys/domain values are immutable and buffers are cleared where
possible. Caller-owned objects, immutable BigInteger secrets and runtime copies
cannot be guaranteed wiped, including secret R/g/control values in source-defined
modes. Arithmetic is variable-time and has not received a security/side-channel
review. The Java constraint hook is specific to BC Java, not a C# API claim.

Windows net6.0 passes 34 combined OZMST/Gost28147 tests including four new adapter
methods. Both modes match all 40 independent Java/OpenSSL/Botan profile signatures;
array and span message/prehash paths, streamed binary/empty messages, raw/message
equivalence, reset/clear/ownership, malformed signatures, prehash recovery and
invalid key/profile/range inputs are covered. The older netstandard2.0 library
also builds. Fresh native Linux export 3d031934 passes all 34 selected tests and
the 2,328-case digest/MAC/cipher corpus, plus the older-target 192-case cipher
check. The array-only standalone message runner executes against both actual
net6.0 and netstandard2.0 assemblies under .NET 6.0.36. Each matches all 40
profile cases and rejects altered signature/nonce, truncated and malformed
fixtures with precise status/diagnostic (eight process rejection checks).
Copied library bytes are compared with the requested target before execution.
Native assembly SHA-256 values:

- net6.0: 1b988c43e0c2a819f2cf0171b8a5d48d6b2bb9a093ff65b1f6dd322596d60467
- netstandard2.0: 8bc9c0f55e2b996ae3eaf0c5ce94c5b97205c7014c1f7457a4d3fbeec0b53f38

These are selected compatibility tests, not full supported-framework/upstream CI.
.NET 6 is an older compatibility runtime, not a deployment recommendation.

Required embedded fixture: crypto/test/data/ozmst/ozmst286-alg1-be-java.vec,
canonical LF SHA-256 ec5bdd6a0efc08855aaa342d920becdc7aae980ca1066ddd2686c6517ef3a326.
Session/profile cases are derived regressions, not official session vectors. The
supplied source PDF internally identifies itself as O‘z DSt 1092:2009; this does
not establish full 2024 conformance, production PKI interoperability or upstream
acceptance. The independent integer API remains described in OZMST286_ALG1.md.


## Explicit-domain key generation (2026-11-24)

The algorithm 1 key-pair generator implements the library's lightweight generator
interface. Its generation parameters require a caller RNG, already validated
explicit domain and an explicit PUBLIC_GENERATOR / PRIVATE_GENERATOR mode (C#:
PublicGenerator / PrivateGenerator). No numerical production domain is selected.
The API's reported security strength is zero: domain size does not establish an
approved security level for this prototype.

Source section 5.2.2 requires x in [2,q-1]; private-generator mode independently
samples u in [2,q-1], while public-generator mode fixes u=1 and thus z=g. The
caller must choose that public-generator protocol deliberately. Sampling masks
unused high bits and rejects out-of-range candidates without modulo reduction.
Each scalar has a 128-draw bound; exhaustion or RNG failure throws without
returning a key pair. Temporary random byte arrays are cleared in finally blocks,
including RNG exceptions. Immutable integer scalars/runtime copies remain
unwipeable; variable-time and production-domain limitations still apply.

Generation before initialization fails. A failed initialization clears the old
configuration. Repeated calls obtain fresh scalars from the configured RNG;
reinitialization changes mode explicitly. Java checks zero-strength KEYGEN
constraints at initialization and generation as well as the core key derivation.
C# does not claim a Java constraint API.

Tests recreate all 40 independent profile key pairs from controlled entropy and
match their public values and exact signatures. They also exercise both modes
with system RNG, q/zero/one rejection, lower/upper accepted endpoints, exact RNG
calls, rejection exhaustion, populated-buffer RNG exceptions, cleanup, invalid
options and failed-init recovery. Java additionally checks changed constraints.
Windows and fresh native Linux export 16b07837cd667dfba59725e5c8f649cefd738b29
pass 36 combined tests (six adapter/generator methods). The final populated-buffer
RNG failure checks also pass in a focused Windows rerun. Linux retains the
2,328-case corpus and the older-target 192-case cipher check. The standalone
array-only runner now generates all 40 profile keys and matches their public
values, nonce hashes and signatures against both actual target assemblies.
Both targets also check rejection exhaustion and populated-buffer RNG exceptions;
eight malformed-oracle processes reject with precise diagnostics.

Observed native root: /tmp/ozmst-keygen.LDP9CF; runtime .NET 6.0.36. Actual library
SHA-256 values (copied DLLs are compared before execution):

- net6.0: 777aad6c8fb486a8b87aa10c0996cf84dc04619da64611c11af627b26a4f2a69
- netstandard2.0: 520dde46e03a8a20ecdb162bd08622679ef83913c9cb4da01a72c322c0d415ea

The 128-draw bound is an implementation resource limit, not a standard parameter.
Numerical domain generation now has the experimental API documented in
OZMST286_ALG1_DOMAIN.md. Explicit in-memory factory integration is documented in
OZMST286_ALG1_FACTORY.md. PKI integration, broader framework CI and security
review remain separate requirements.
