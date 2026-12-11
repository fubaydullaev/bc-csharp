# Scoped O‘zMSt .NET compatibility automation

The repository-contained Python command builds and executes the scoped OZMST
NUnit selection plus the existing generic signer enumeration. It records actual
TRX execution counters and verifies the library DLL copied to the test output.
No Styx source, local review checkout, administrator role, source PDF or installed
CNG provider is required.

Requirements: Python 3.9+, .NET SDK 9 and the .NET 6 runtime. Framework targets
additionally require Windows and an installed Framework 4.8-compatible host.
The workflow defines net6.0 on Ubuntu 24.04/Windows Server 2022 and net461/net472
on Windows Server 2022. Compatible Framework execution does not establish testing
on the original Framework 4.6.1 or 4.7.2 runtime.

```text
python ci/ozmst/run.py --output /absolute/new-output-directory --target net6.0
python ci/ozmst/run.py --output C:/absolute/new-framework-output --target net472
python -m unittest discover -s ci/ozmst -p test_harness.py -v
```

Output must be new and outside the checkout. --dotnet selects an explicit host;
--restore-source selects an explicit offline feed or source instead of configured
NuGet sources. Package versions remain those declared by the projects. Full
Framework restore preserves the project's net472-to-netstandard2.0 reference
selection. Framework execution invokes VSTest explicitly because dotnet test can
build net461 without actually executing tests with the current Test SDK.
The installed Framework release/version, requested host and actual library target
are recorded. No Mono substitute is used or inferred.

A successful report requires at least 68 executed/passed tests, with no skipped
or failed selection, and a hash match between the intended and copied test DLL.
net472 tests load the actual netstandard2.0 library; net461 tests load net461.
The net6.0 job also builds the array-only factory consumer against each actual
net6.0 and netstandard2.0 library. Both run on the .NET 6 host and must match all
40 derived oracle records; four malformed-oracle child processes per assembly
must reject with exact exit status and expected diagnostics. .NET Standard is an
API target, not a separate runtime. factory-manifest.json pins source/project/
fixture hashes and records the independent-review consumer provenance.

Four harness tests reject zero/skipped/failed TRX results, wrong copied targets,
false success text from a failed real child and incorrect rejection exit codes.
Logs, TRX and validation.json retain commands/status, execution counts, copied DLL
hashes, host information and consumer evidence. Failures produce incomplete reports.

The four-job GitHub workflow pins official action commits, uses read-only repository
permissions and checkout without persisted credentials. It retains logs/TRX/reports
only. It does not upload compiled crypto libraries, private runtime caches, source
PDFs or fixture keys. No workflow push/dispatch or hosted success is implied by
adding the files. Local verification and exact revisions are recorded in the
separate roadmap workspace; hosted matrix execution remains unverified.

This is scoped compatibility automation, not the full upstream suite, production
PKI support, side-channel/secret-lifecycle certification or upstream approval.
Prototype profile limits remain as documented in OZMST286_ALG1_FACTORY.md. The
implementation and CI work are AI-assisted; disclose assistance on upstream
submission according to CONTRIBUTING.md. Local testing makes no submission or
contributor-rights representation.

## Recorded local workflow-command validation

Fresh canonical exports of Java c01ce777b62fd5c07338aa2f1fe7d2dbb7c6b511
and C# 44b3fc81b9712ef26e5f20847451567b4a055b76 execute these commands
successfully on native Linux, auditing 10,515 Java and 3,286 C# source files
unchanged after testing. Java 8 passes 69 scoped tests and 2,328 overlapping
corpus cases. C# net6.0 passes 62 tests plus both actual-target 40-case consumers
and eight precise malformed-oracle rejections. Both four-method harness failure
suites pass. Retained root: `/var/tmp/ozmst-bc-canonical-ci.sJfOSe`.

Windows executes the same Java command on JDK 17 (69 tests/2,328 cases) and the
C# command for net6.0/net461/net472 (62 tests each). The modern C# run exercises
both target consumers and eight rejections; Framework targets use the actual
installed 4.8-compatible host and verify copied target DLLs. Online verified
Java dependencies, offline caches and Windows output paths containing spaces are
exercised. actionlint 1.7.12 reports no workflow errors (optional shellcheck and
pyflakes unavailable/disabled). Source, tool/dependency and result hashes are
recorded in the separate roadmap's interop/bc-scoped-ci-local-validation.json.
No hosted job was pushed/dispatched, and the other declared OS/JDK combinations
and full upstream suites remain unverified.


Algorithm 2 now has required numerical-domain and failed-initialization coverage.
See OZMST286_ALG2_DOMAINS.md. Earlier 69/62-test results remain evidence for their
original revisions. Current Java selection requires the domain test class and
74 passing tests. Current C# selection requires all four domain/state methods,
at least 66 results, unique test IDs and explicit Passed outcomes matching the
TRX counters. This prevents an old or duplicated result set replacing the new
coverage. Generic GOST behavior and established wire prototypes remain unchanged.

## Ozmst algorithm 2 nonce validation (2026-11-30)

The current selection requires both named nonce range and failure/recovery tests
and at least 68 executed passing tests. The Ozmst-only RNG adapter enforces
0 < k < q before generic GOST multiplication. Its resource policy caps a complete
signature at 128 entropy draws, including rejected candidates and r/s retries;
this cap is not a standard parameter. Entropy exceptions propagate without fallback.
Signing failure invalidates the Ozmst delegate and requires Init before reuse.
Controlled public test scalars cover zero/q/q+1 rejection, s=0 exhaustion,
source failure, both message factories and recovery. Generic GOST code is unchanged.
