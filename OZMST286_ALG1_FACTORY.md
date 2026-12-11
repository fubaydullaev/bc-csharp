# Explicit algorithm 1 signer factory

The in-memory `SignerUtilities` factory supports two experimental names:

- `NONEwithOZMST286-ALG1-BE-MINIMAL`: exactly 32 prehash bytes.
- `OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL`: streams messages through the explicit-table algorithm 2 digest before signing.

Both delegate to the existing `OzMSt286Algorithm1MessageSigner`. They require
`OzMSt286Algorithm1SignatureParameters` containing the numerical key, a cloned
128-nibble S-box, explicit `Encoding.BeMinimal`, and a control value (or null
for the public-generator profile). The control is checked against the key's q.
The signature is the existing fixed-width BE prototype transport, not an ASN.1
encoding. See OZMST286_ALG1_MESSAGE.md for its definition and restrictions.

```csharp
var parameters = new OzMSt286Algorithm1SignatureParameters(
    privateKey, explicitSbox,
    OzMSt286Algorithm1MessageSigner.Encoding.BeMinimal, control);
ISigner signer = SignerUtilities.InitSigner(
    "OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL",
    true, (ICipherParameters)parameters);
signer.BlockUpdate(message, 0, message.Length);
byte[] signature = signer.GenerateSignature();
// For verification, construct parameters with privateKey.PublicKey and Init(false, ...).
```

Names are case insensitive. `GetSigner` followed by `Init` also works. The new
three-argument `InitSigner(string, bool, ICipherParameters)` passes complete
parameters through without inventing defaults; existing four-argument overloads
are unchanged. An outer `ParametersWithRandom` is accepted, but the underlying
profile uses its defined deterministic nonce calculation.

Initialization first clears the old delegate and buffered input. Invalid or
wrong-direction parameters leave the factory uninitialized. Reset clears input
while retaining the explicit profile. Temporary S-box copies are cleared;
managed immutable integers and all runtime copies cannot be reliably wiped.
The arithmetic remains variable time. This integration is not a security audit.

These names have no OID aliases. `GetObjectIdentifier` returns null and
`GetDefaultX509Parameters` rejects them. The historical `Algorithms` collection
continues to enumerate OID-backed names. No production S-box A, A/B/C/D curve,
SPKI, PKCS#8, CSR, PFX or certificate profile is inferred.

## Validation

On Windows, the four factory NUnit methods cover all 40 independent BE oracle
records, public/private generator and control modes, exact raw signatures,
message/prehash equivalence, modified/truncated signatures, buffer ownership,
failed-initialization recovery, input lengths and existing Ed25519 behavior.
The scoped O'zMSt suite contains 61 tests. The existing generic signer enumeration
also passes after supplying its previously registered algorithm 2 test-profile
entry with explicit numerical EC test keys; this assigns no production curve OID.

An array-only consumer in the separate review workspace exercises all 40 oracle
records using each actual library assembly, net6.0 and netstandard2.0, on the
Windows .NET 6 runtime. Copied assemblies are checked by SHA-256 before execution.
A broad substring regression filter additionally selected an unrelated composite
ML-DSA test; it fails because the external bc-test-data checkout is absent. This
is recorded as incomplete external-fixture coverage, not a successful full suite.
Native Linux validation of source e68b39ace3a24b6c8d6302d07378c3f5d598f86a
also passes all 62 selected tests and both 40-record consumers. Eight separate
processes reject modified signatures, nonce hashes, malformed integers and
truncated oracles with the expected diagnostics. All 3,278 exported source files
still match the canonical Git archive after building. Retained validation root:
`/var/tmp/ozmst-csharp-factory.zRUlwj`.

Actual native Linux library SHA-256:

- net6.0: c8c1964560f62c933b12e1ced9976c2d8a1949cc081b2be0b1762cccbd13aa48
- netstandard2.0: f8e2ba1da580c3ebdae4c459a71b7e0e03c1bcd7d5bf5e09562f03d323654568

The compiled net461 library and test assembly also pass all 62 selected tests
through an actual Windows .NET Framework 4.8 host (installed registry release
533509, version 4.8.09221). VSTest explicitly selects `.NETFramework,Version=v4.8`;
`net461-framework48.trx` records 62 executed/passed tests and zero failures/skips.
This is compatible-host validation, not execution on the original Framework
4.6.1 runtime. An initial `dotnet test -f net461` invocation ran no tests because
this Test SDK does not activate its normal test target there; only the explicit
VSTest result is counted. Broader framework/architecture CI remains open.

The net472 test target also passes all 62 tests on the same Framework 4.8 host,
loading the actual netstandard2.0 library. The repeatable review script
`interop/test-csharp-framework-factory.ps1` is exercised for net472: it verifies
TRX execution/pass counters and compares the copied DLL hash to the expected
library target. Its evidence is retained under
`C:/zProjects/ozmst-builds/bc-csharp-factory-e68b39ac/framework-script-net472`.
The initially offline net472 restore lacked declared packages; the complete
project dependency graph was then restored from official NuGet without changing
package versions or source. Neither compatible-host run establishes execution
on the original Framework 4.6.1 or 4.7.2 runtime itself.
