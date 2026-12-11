# Experimental O‘zMSt 286 algorithm 1 C# integer API

`OzMSt286Algorithm1Signer` implements the explicit-domain parametric-group
signature algorithm from sections 5.1.3/5.2.2/6.2/6.3 of the supplied PDF. Its
internal edition is **O‘z DSt 1092:2009**, despite the supplied filename's 2024
label. Both the no-session and explicit R1/session-y1 modes are supported.

Construct the signer with explicit BC `BigInteger` p, q, R and g. It retains
only immutable domain values. `GeneratePublicKey(x,u)` returns y,z;
`GenerateSignatureWithNonce(m,x,u,k,control)` returns r,s or r,s,y1. A null control
selects no-session mode. The permitted u=1 special case requires a public g;
that mode choice is the caller's responsibility.

`GenerateSignatureWithNonce` raises `RetryNonceException` when an equation requires
advancing k. `GenerateSignature(m,x,u,IIntegerHash,control,maxAttempts)` implements
all integer nonce-hash/retry steps. The callback receives exactly the unreduced
integer m+(1+mR)c and must return a nonnegative 256-bit integer. Zero hash advances
c by two. Equation retries advance k modulo p and return to step 3, including k=0
at wrap without rehashing. A positive attempt bound prevents an unbounded loop;
exhaustion throws `InvalidOperationException`.

There is no implicit byte serialization, integer width, byte order, nonce hash
parameter set or keyed-hash default. A message-level adapter requires an explicit
interoperable profile. The Annex A nonce is supplied as an input to its known
answer; no claim is made to reproduce it from an unspecified integer encoding.

`VerifySignature(m,publicKey,signature,control)` requires canonical positive r<p,
s<q, r mod q nonzero, and nonidentity q-subgroup public/session values. This is
stricter than the source's bit-length-only check. Ordinary malformed arrays and
integer ranges return false. Domain construction checks ranges, q dividing p-1
and the generator q-order relation; callers must supply an independently approved
prime domain. These checks do not certify primality, exact order for composite q
or security strength. Annex A's 1021-bit modulus is a numerical test example, not
a software production default under the document's p>2^1023 requirement.

The port uses the independently written Java arithmetic and BC's C# BigInteger;
parametric powers use the multiplicative isomorphism f_R(a)=1+R*a mod p. The
separate Python reference uses binary parametric powering. No private diagnostic
trace is exposed. Arithmetic is variable-time and immutable managed secrets or
runtime copies cannot be reliably erased. This is not a side-channel-reviewed or
production-certified implementation.

No IDsa/equal-width signature-encoding assumption, SignerUtilities/OID factory,
ASN.1, PKCS8/SPKI/CSR or production defaults are introduced. The r and s ranges
have different domain bounds. This prototype does not establish full 2024
conformance or upstream acceptance.

Validation: all **30** combined OZMST/Gost28147 tests pass on Windows under the
net6.0 test target, including five new algorithm 1 tests. These check Annex A's
public key/signature, 40 independent reference cases with both modes/u choices,
altered digest/signature/session rejection, all four equation-retry branches,
modulo-p nonce wrap, exact nonce hash input, hash-zero c+=2, attempt bounds and
malformed signatures/keys/controls/nonces/hash output. Session cases are derived
regressions; Annex A supplies a published example only without a session key.
Tiny-domain retry cases are arithmetic-only, not security parameters.

The embedded test resource `crypto/test/data/ozmst/ozmst286-alg1.vec` is identical
to Java's test resource and the separate review packet's common integer corpus.
SHA-256: `b452db7a6db8bce736ab5a56cd183bb4829c33ad4d0adec52f8071dd6e90ea25`.
It is reproduced by `reference/generate_ozmst286_alg1_corpus.py` in that packet;
these records are test integers, not a wire profile. Native Linux validation of this port is recorded below. The source standards PDFs are not redistributed here.

The library builds successfully for netstandard2.0; the native Linux validation
below also executes the signer from that actual older-target assembly. The existing SourceLink remote fallback warning is
unrelated to the new arithmetic.


## Native Linux validation (2026-11-22)

Fresh committed-source export `0361e71b` passes all 30 combined OZMST/Gost28147
tests natively on Ubuntu 22.04 x64, including this signer's 40-case reference
method. All 2,328 previous digest/MAC/cipher cases also pass. A standalone signer
runner separately checks all 40 cases from both the net6.0 and netstandard2.0
assemblies under native .NET 6.0.36. Each copied assembly is checked byte-for-byte
against the requested build. Both variants reject altered/truncated/malformed
corpora with expected status and diagnostic (six subprocess checks).

Runtime/SDK archives are checksum-verified against the pinned review-packet lock:
SDK 10.0.404 provides build tools; an actual runtime probe reports .NET 6.0.36 and
Linux. This is the repository's compatibility test target, not a production
runtime recommendation. The source export has no .git metadata, so SourceLink
warnings are expected; its exact source revision is recorded separately.

Native net6.0 library SHA-256:
`30347d8219435006a8b925f024b1b12bdae99ef5374741b91c3c1c7bbd1a9743`.
Native netstandard2.0 library SHA-256:
`0f99c985528735f089ea5dc7fad6e69f4ba14ae14cbe2d7b0f3157bbb33b6320`.

Reproduction in the separate review packet: run `interop/linux-dotnet-check.sh
<managed-work-root>` with the pinned SDK/runtime, then
`interop/linux-dotnet-alg1-check.sh <completed-work-root>`. Observed temporary root
`/tmp/ozmst-csharp-alg1.Jma6D4`; retention is not guaranteed. This scoped validation
does not establish full upstream CI, all target frameworks, a production byte
profile, security review or upstream acceptance.
