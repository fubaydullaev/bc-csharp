# Experimental O‘zMSt 270 algorithm 1 C# engine

`OzMSt270Algorithm1Engine` implements `IBlockCipher` with a 32-byte block and explicit 64-byte `K || Kf` key. A `Schedule` constructor argument is mandatory:

```
var engine = new OzMSt270Algorithm1Engine(
    OzMSt270Algorithm1Engine.Schedule.AnnexALeft83);
engine.Init(true, new KeyParameter(keyKPlusKf));
engine.ProcessBlock(input, inputOffset, output, outputOffset);
engine.Clear();
```

`Schedule.ClauseRight83` selects the other interpretation; invalid enum values are rejected. Array APIs and the conditional modern `ReadOnlySpan<byte>`/`Span<byte>` APIs share the round transformation. Exact in-place blocks and checked array offsets are supported. Every failed initialization invalidates the previous key. `Reset()` retains the key; `Clear()` erases the owned expanded-key array and makes block operations fail until initialized again.

For no-padding CBC, use BC's existing mode/buffering APIs with an explicit full IV:

```
var cbc = new CbcBlockCipher(new OzMSt270Algorithm1Engine(
    OzMSt270Algorithm1Engine.Schedule.AnnexALeft83));
var buffered = new BufferedBlockCipher(cbc);
buffered.Init(true, new ParametersWithIV(new KeyParameter(keyKPlusKf), iv32));
```

Use a complete total multiple of 32 bytes and check `DoFinal`. Empty input is supported. Existing BC mode wrappers apply their usual reset and IV handling; this raw engine does not define a protocol/session policy. No `CipherUtilities` factory or OID registration is added for these prototype names.

The mandatory interpretation distinguishes Annex A's left83 schedule from clause 5.4.5's right83 wording. State layout, expanded mixing equations and substitution procedure follow the explicit interpretation record in the separate review packet `reference/README.md`. No production OID/default, automatic functional-key hash/refresh policy or unqualified normative conformance is asserted. A session expansion shorter than 672 significant bits is rejected instead of padded.

These engines use variable-time arithmetic/table access. Owned expanded-key arrays and ordinary byte temporaries are cleared on explicit cleanup/failure where possible; immutable managed BigInteger temporaries and runtime copies cannot be guaranteed erased. This is prototype functionality pending side-channel/API/profile review, not production certification.

The common 192-case reference corpus covers two interpretations, ECB/CBC, eight deterministic K/Kf pairs and six lengths including empty messages and 1024 bytes. Each library checks encryption/decryption with different streaming splits. Outputs agree with OpenSSL EVP, Botan and the independent Python reference; six altered-ciphertext/truncated-file subprocess runs fail as expected across the three consumers. Generated fixtures are regression evidence, distinct from the published Annex A CBC known answer. Source arithmetic is related across ports; the independently formulated Python reference and published intermediate states add separate evidence, not an independent security audit.

Validation: 25 tests pass under the combined OZMST/Gost28147 filter, including four new algorithm 1 fixtures covering the published CBC known answer, modern span/in-place operations, both interpretations, key lifecycle, bad offsets, no-padding buffering and empty input. The modern corpus runner passes 192 cases in both directions. The `netstandard2.0` array-only build also compiles and passes all 192 cases when loaded by the .NET 6 harness; the copied assembly's SHA-256 was checked against that build before execution. This older record does not establish native .NET Framework/Mono or additional runtime coverage; native Linux validation is recorded below.

The validation harness targets net6.0 to match the existing checkout build and emits its SDK end-of-support warning; it is not a deployment target. Commands, reproducible runners and corpus checksum are in the review packet `interop/README.md`.

## Native Linux update: 2026-11-20

The source at this algorithm 1 implementation commit was exported and freshly built on Ubuntu 22.04 x64. Java runs on Temurin 17.0.21.1+2; C# net6.0 tests run on native .NET 6.0.36 using SDK 10.0.404 build tools. Both libraries pass their 25 targeted tests and all 2,328 deterministic digest/MAC/mode fixtures per library, including the 192 algorithm 1 cases. The older C# array-only build also passes those 192 cases under the Linux compatibility runtime.

Native OpenSSL/Botan/Java/C# raw signatures additionally pass the 72-direction matrix, and malformed exchange/corpus files reject with expected statuses/messages. Exact source revisions, runtime archive lock/checksums, assembly identity checks, commands and scope are recorded in the separate review packet `interop/linux-managed-validation.md`. This extends native platform evidence; variable-time, managed-memory, source-interpretation, production-profile, other runtime/architecture and upstream review gates remain open. The isolated net6.0 compatibility runtime is a validation target, not a deployment recommendation.
