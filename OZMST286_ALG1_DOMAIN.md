# Experimental algorithm 1 numerical domain generator

OzMSt286Algorithm1ParametersGenerator implements a bounded construction satisfying
the supplied 1092:2009 sections 5.2.1–5.2.2 numerical constraints. The source
filename is 286-2024; its internal edition is 2009. Prime sampling is an explicit
implementation choice, not a prescribed standard generation algorithm. No
production domain/OID, hardware, security approval or PKI profile is supplied.
Arithmetic is variable-time and immutable secrets cannot be reliably erased.

Every argument is explicit:

```csharp
var generator = new OzMSt286Algorithm1ParametersGenerator(1024, 256,
    OzMSt286Algorithm1ParametersGenerator.ModulePolicy.SoftwareHybridHardware,
    callerSecureRandom,
    new OzMSt286Algorithm1ParametersGenerator.GenerationLimits(65536, 2048, 1048576));
var domain = generator.GenerateParameters();
```

SoftwareHybridHardware requires 1024..4096 p bits. SpecialHardware permits
256..4096 p bits. q is 255 or 256 bits and p must be wider; unsupported enum values,
including zero, reject. A numerical special-hardware policy does not implement a
physical module or its unresolved 256-bit keyed-hash binding. Existing domain
import fixture bounds are separate from generated-domain policy. No digest,
S-box, nonce transport or serialization is selected implicitly.

The generator samples exact-width odd q candidates, then p=2tq+1 candidates from
the complete t interval for the requested modulus width. Small cofactor intervals
are sampled without replacement; a bounded number of p trials is permitted per
order before resampling q. R is uniform in [1,q-1]; h in [1,p-1] excludes the
singular image 1+Rh=0. The multiplicative isomorphism computes g=h\((p-1)/q).
Identity and invalid q-order results reject before the validated domain returns.
The independent Python reference uses binary parametric powering; controlled
entropy matches its complete domain/provenance outputs and counters.

Small-divisor checks precede 64 Miller–Rabin rounds through BC's existing
Primes.IsMRProbablePrimeToBase, with bases sampled from the caller RNG. The final
OzMSt286Algorithm1Parameters import retains its existing independent probable-
prime and structural checks. Those final checks have their own internal primality
implementation; they do not supply generation candidates or fallback entropy.

All range sampling masks unused bits and rejects out-of-range values without
modulo reduction. Each SecureRandom.NextBytes call, including raw rejections and
singleton-interval draws, consumes the global RNG budget. RNG exceptions propagate.
GenerationLimits allows 1..65536 total candidates, 1..65536 modulus candidates per
order and 1..4194304 RNG calls. Limits count this generator's candidate attempts
and explicit RNG calls, not internal work of the final parameter import. They
are implementation resource limits, not standard parameters. Exhaustion returns
no partial domain.

GenerateParameters returns a validated domain. GenerateWithProvenance additionally
returns H, Cofactor, Policy, CandidateCount and RandomDrawCount. Every operation
starts a fresh budget and advances the caller RNG; no previous result is cached.
Provenance may be sensitive. Sampler byte arrays clear on accepted/rejected draws,
exhaustion and RNG exceptions after writing. Immutable integers, caller RNG state
and runtime copies cannot be guaranteed erased. No Java constraint API or approved
security strength is claimed for C#.

Under independent uniform bases the 64-round composite-acceptance bound is at
most 2^-128 per candidate, not for the overall generation procedure. A union
bound across 65536 candidates is at most 2^-112 before final import checks.
Public controlled TEST traces are not CSPRNG samples or statistical security
evidence. This is not a primality certificate, constant-time implementation or
production certification. Security review and broader framework CI remain open.

## Validation

Windows net6.0 passes 41 combined OZMST/Gost28147 tests, including five new
domain-generator methods. Controlled traces cover software 1024/256-bit and
special-hardware-sized 256/255-bit outputs. They force small-factor and Miller-
Rabin composite rejection, exhausted single-cofactor order resampling,
singular/identity rejection, and then match the independent reference domain,
h/cofactor and counts exactly. Injected raw rejection consumes an extra RNG call;
exhaustion and populated-buffer RNG failures clear sampler arrays. Invalid
sizes/policies/limits fail before entropy. Fresh system-RNG software domains
exercise both key modes and message signatures with both session choices.

Fresh native Linux export 26a25d3cd3615d274c9a1d49218d16ddc655de96 also passes
all 41 methods, the existing 2,328 digest/MAC/cipher cases and the older-target
192-case cipher check. The standalone array-only domain-generator runner executes
against both actual net6.0 and netstandard2.0 assemblies under .NET 6.0.36.
Each target matches both complete controlled traces and exercises extra raw
rejection, resource limits, plain/provenance APIs and populated-buffer RNG failure.
Six altered-expected/truncated/malformed trace subprocesses reject with precise
status/diagnostics. Copied DLL bytes are compared against requested assemblies.

Observed native root: /tmp/ozmst-csharp-domain.zOcEOC. Actual library SHA-256:

- net6.0: 036035a94a668367c513d6969acd6ffe98e465b22bc0a4623bd92d904cc78379
- netstandard2.0: be284acf51e2311cc083bb0ace33084afcc068b51832283bf2aed5a189d4cb82

The review packet's linux-dotnet-domain-generator-check.sh reproduces these checks
using the outputs of linux-dotnet-check.sh. Both use the isolated SDK/runtime and
normal checked restore/feed handling. No system .NET installation is modified.
These are selected compatibility tests, not full supported-framework/upstream CI.
Mandatory fixture SHA-256 values:

- ozmst286-domain-entropy-1024-256.vec: 5c523df0488b8e6271345a82ea7afde8d216c6afcf8c0ca9b8922d48b8f2b37b
- ozmst286-domain-entropy-256-255.vec: f5e4ff4998dfd7f7a47d58575be3c20cf66d34b3c98f5832ef3c5226f848d337

OpenSSL/Botan native domain generators, keyed-hash/missing variants, production
profiles/PKI/storage, broader CI, security review and upstream acceptance remain
separate roadmap requirements.
