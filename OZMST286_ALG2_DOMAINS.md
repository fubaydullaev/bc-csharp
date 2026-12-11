# Algorithm 2 numerical-domain validation

The supplied intended 286 source is internally O'z DSt 1092:2009. Section 5.2.3
requires prime p>2^255, prime order 2^254<q<2^256, nonzero G with [q]G=0,
cardinality w=h*q with integer h>=1 and w!=p, j different from 0/1728 and
p^i mod q !=1 for every i=1..B with B>=31. It permits an implementation-selected
upper p bound. This Ozmst prototype selects a 256-bit p cap and B=31, matching
its independently checked numerical interoperability fixtures. It does not
assign production curve/S-box OIDs or ASN.1/CSR/PFX profiles.

Ozmst signer initialization now checks prime-field/bounds/primality, nonzero
a/b, nonsingularity, generator and public-point subgroup membership, exact h*q
Hasse cardinality, anomalous groups and embedding degree. Under the selected
bounds q>4*sqrt(p), so the Hasse interval contains at most one multiple of q.
The valid order-q generator establishes that q divides the actual cardinality,
proving the declared h. Only h=1..4 can fit these bounds. When generic EC domain
metadata omits h, its unique value is computed from this interval and checked;
no named production parameter is guessed. Inconsistent supplied h rejects.

A failed initialization clears the previous lightweight signer before key type,
domain or backend checks. Operations then fail until a valid key is initialized.
The explicit message factory also invalidates before generic message-wrapper
key checks. Normal scalar normalization and established signature byte formats
are unchanged. Existing generic GOST code/initialization behavior is preserved;
these extra admissibility rules apply only to the Ozmst wrapper.

The new test uses seven common mathematical fixtures, with the corpus SHA in
its source: Annex B and a valid cofactor-four domain, plus genuine groups
excluded for a 255-bit field, anomalous cardinality, embedding degree two and
j=0/1728. They were independently checked with Python affine arithmetic and
OpenSSL primality/group operations. They are derived regression cases, not
additional official vectors or production parameter assignments. Private scalar
one makes public-key relationships explicit. Tests cover both signing and
verification, randomized wrappers, rejected types/domains, empty-scalar recovery,
cofactor inference/mismatch and wrong generator/public subgroup membership.
A curve without stored order metadata is used for the off-subgroup cases so the
Ozmst check is exercised rather than relying solely on generic point validation.

Managed immutable integer/key objects are released normally; clearing a signer
reference does not promise physical erasure of every managed copy. These checks
are not a constant-time audit or overall standards conformance certificate.

## C# message and factory entry points

The explicit message factory keeps r||s encoding. SignerUtilities' existing test
alias and OID keep s||r via an Ozmst-specific invalidating message wrapper. The
new tests decode both formats and verify them through the raw signer. Generic
GOST factories are unchanged. Four new NUnit methods cover the domain matrix,
failed initialization/recovery, optional metadata/subgroups and both message
factory paths. Initial Windows .NET6 results: 66 scoped tests pass, and actual
net6.0/netstandard2.0 array-only consumers still pass their 40-case algorithm-1
checks plus rejection cases. Those consumer checks do not substitute for the
new algorithm-2 tests. Other-target/native results are recorded separately.

## Nonce sampling policy (2026-11-30)

Supplied 1092:2009 section 7.2 step 3 requires 0 < k < t. The C# Ozmst signer
wraps the caller/default SecureRandom with rejection sampling before the existing
GOST arithmetic. No modulo reduction is used to select nonces. A per-signature
128-draw resource bound covers invalid candidates and r/s retries. RNG failure or
exhaustion publishes no signature and invalidates the signer until reinitialized;
no substitute RNG is used. The source candidate arrays are cleared. Immutable
BigInteger internals and constant-time behavior still need separate security review.
The two controlled-nonce NUnit methods are derived regressions, not official
vectors. Java, Botan and OpenSSL have their own RNG policies; this C# change does
not imply equivalent retry limits or validation on those routes.
