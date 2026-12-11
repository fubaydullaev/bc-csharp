#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run scoped Ozmst .NET tests with executed-test and actual-assembly checks."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

FILTER = "FullyQualifiedName~OZMST|FullyQualifiedName=Org.BouncyCastle.Security.Tests.TestSignerUtilities.TestAlgorithms"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_counters(path):
    counters = ET.parse(path).find(".//{http://microsoft.com/schemas/VisualStudio/TeamTest/2010}Counters")
    if counters is None:
        raise ValueError("TRX has no executed-test counters")
    values = {key: int(value) for key, value in counters.attrib.items()}
    if values.get("total", 0) < 68 or values.get("passed", 0) != values["total"] or values.get("failed", 0):
        raise ValueError("Expected at least 68 executed passing scoped tests, without failures/skips")
    ns = "{http://microsoft.com/schemas/VisualStudio/TeamTest/2010}"
    results = ET.parse(path).findall(".//" + ns + "UnitTestResult")
    ids = [result.get("testId") for result in results]
    required = {"Test286Algorithm2DomainMatrix", "Test286Algorithm2FailedInitRecovery",
                "Test286Algorithm2SubgroupAndOptionalCofactor", "Test286Algorithm2MessageFactoryState",
                "Test286Algorithm2NonceRange", "Test286Algorithm2NonceFailureRecovery"}
    if (len(results) != values["total"] or not all(ids) or len(ids) != len(set(ids))
            or any(result.get("outcome") != "Passed" for result in results)
            or not required.issubset({result.get("testName") for result in results})):
        raise ValueError("Missing, repeated or unexecuted required domain tests")
    return values


def run(command, root, output, label, records, expected=0):
    print("Running " + label, flush=True)
    log = output / (label + ".log")
    with log.open("w", encoding="utf-8") as stream:
        result = subprocess.run([str(x) for x in command], cwd=root, stdin=subprocess.DEVNULL,
                                stdout=stream, stderr=subprocess.STDOUT, timeout=600)
    records.append({"step": label, "argv": [str(x) for x in command], "exit_code": result.returncode,
                    "expected_exit": expected})
    text = log.read_text(encoding="utf-8", errors="replace")
    if result.returncode != expected:
        raise RuntimeError(label + " failed:\n" + "\n".join(text.splitlines()[-55:]))
    return text


def same_assembly(source, copied):
    expected = sha(source)
    if sha(copied) != expected:
        raise ValueError("Consumer/test output contains the wrong target assembly")
    return expected


def framework_host():
    if os.name != "nt":
        raise ValueError("Framework target tests require Windows; no Mono substitution")
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        release = winreg.QueryValueEx(key, "Release")[0]
        version = winreg.QueryValueEx(key, "Version")[0]
    if release < 528040:
        raise ValueError("Installed Framework 4.8-compatible host required")
    return {"release": release, "version": version, "requested_host": ".NETFramework,Version=v4.8"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory outside the checkout")
    parser.add_argument("--target", choices=("net6.0", "net461", "net472"), default="net6.0")
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--restore-source", help="Official NuGet by default, or an explicit offline feed")
    args = parser.parse_args(argv)
    here = Path(__file__).resolve().parent
    root = here.parents[1]
    output = args.output.resolve()
    if output.is_relative_to(root):
        raise ValueError("Output must be outside the source checkout")
    output.mkdir(parents=True)
    records = []
    try:
        host = framework_host() if args.target != "net6.0" else None
        dotnet = shutil.which(args.dotnet)
        if dotnet is None:
            raise ValueError("dotnet executable not found")
        dotnet = str(Path(dotnet).resolve())
        sdk = run([dotnet, "--info"], root, output, "dotnet-info", records)
        project = root / "crypto/test/BouncyCastle.Crypto.Tests.csproj"
        library_project = root / "crypto/src/BouncyCastle.Crypto.csproj"
        restore_args = ["--source", args.restore_source] if args.restore_source else []
        # Full Framework restore preserves net472 -> netstandard2.0 project-reference selection.
        selection = ["-p:TargetFrameworks=net6.0", "-p:TargetFramework=net6.0"] if args.target == "net6.0" else []
        run([dotnet, "restore", project] + selection + restore_args, root, output, "restore", records)
        run([dotnet, "build", project, "-f", args.target, "--no-restore", "-v", "quiet"],
            root, output, "build", records)
        testdir = root / "crypto/test/bin/Debug" / args.target
        if args.target == "net6.0":
            run([dotnet, "test", project, "-f", args.target, "--no-restore", "--no-build", "--filter", FILTER,
                 "--logger", "trx;LogFileName=result.trx", "--results-directory", output, "-v", "quiet"],
                root, output, "test", records)
        else:
            locals_text = run([dotnet, "nuget", "locals", "global-packages", "--list"],
                              root, output, "nuget-location", records)
            folders = [line.split(": ", 1)[1] for line in locals_text.splitlines() if line.startswith("global-packages: ")]
            if len(folders) != 1:
                raise ValueError("Cannot resolve the actual NuGet package cache")
            adapter = Path(folders[0]) / "nunit3testadapter/5.2.0/build/net462"
            if not adapter.is_dir():
                raise ValueError("Declared NUnit adapter unavailable")
            run([dotnet, "vstest", testdir / "BouncyCastle.Crypto.Tests.dll",
                 "/Framework:.NETFramework,Version=v4.8", "/TestAdapterPath:" + str(adapter),
                 "/TestCaseFilter:" + FILTER, "/Logger:trx;LogFileName=result.trx", "/ResultsDirectory:" + str(output)],
                root, output, "test", records)
        counters = test_counters(output / "result.trx")
        lib_target = "netstandard2.0" if args.target == "net472" else args.target
        library = root / "crypto/src/bin/Debug" / lib_target / "BouncyCastle.Cryptography.dll"
        tested_sha = same_assembly(library, testdir / "BouncyCastle.Cryptography.dll")
        consumers = []
        if args.target == "net6.0":
            factory = root / "ci/ozmst-factory/Ozmst286Alg1FactoryInterop.csproj"
            fixture = root / "crypto/test/data/ozmst/ozmst286-alg1-be-java.vec"
            manifest = json.loads((here / "factory-manifest.json").read_text(encoding="utf-8"))
            for name, expected in manifest["files"].items():
                if sha(root / name) != expected:
                    raise ValueError("Factory fixture/source checksum mismatch: " + name)
            for variant in ("net6.0", "netstandard2.0"):
                if variant == "netstandard2.0":
                    run([dotnet, "restore", library_project, "-p:TargetFrameworks=netstandard2.0",
                         "-p:TargetFramework=netstandard2.0"] + restore_args, root, output, "legacy-restore", records)
                    run([dotnet, "build", library_project, "-f", variant, "--no-restore", "-v", "quiet"],
                        root, output, "legacy-build", records)
                assembly = root / "crypto/src/bin/Debug" / variant / "BouncyCastle.Cryptography.dll"
                destination = output / ("factory-" + variant)
                command = [dotnet, "build", factory, "-p:BcAssembly=" + str(assembly), "--output", destination, "-v", "quiet"]
                if args.restore_source:
                    command += ["--source", args.restore_source]
                run(command, root, output, "factory-build-" + variant, records)
                digest = same_assembly(assembly, destination / "BouncyCastle.Cryptography.dll")
                consumer = [dotnet, destination / "Ozmst286Alg1FactoryInterop.dll"]
                text = run(consumer + [fixture], root, output, "factory-test-" + variant, records)
                if "40 C# factory generated-key message/prehash profile cases passed" not in text.splitlines():
                    raise ValueError("Factory consumer did not execute its full oracle")
                rows = fixture.read_text(encoding="utf-8").splitlines()
                for label, field, diagnostic in [("signature", 8, "Signature mismatch"),
                                                  ("nonce", 4, "Nonce hash mismatch"),
                                                  ("malformed", 2, "Malformed integer"),
                                                  ("truncated", None, "Expected 40 profile cases")]:
                    changed = rows[:]
                    if field is None:
                        changed = changed[:-1]
                    else:
                        values = changed[3].split("|")
                        values[field] = "NOTHEX" if label == "malformed" else ("f" if values[field][0] == "0" else "0") + values[field][1:]
                        changed[3] = "|".join(values)
                    bad = output / (label + ".vec")
                    bad.write_text("\n".join(changed) + "\n", encoding="utf-8")
                    text = run(consumer + [bad], root, output, "factory-reject-" + variant + "-" + label, records, expected=1)
                    if diagnostic not in text:
                        raise ValueError("Unexpected malformed-oracle failure diagnostic")
                consumers.append({"library_target": variant, "library_sha256": digest, "oracle_cases": 40,
                                  "malformed_processes": 4, "consumer_host_target": "net6.0"})
        report = {"complete": True, "test_target": args.target, "library_target": lib_target,
                  "tested_library_sha256": tested_sha, "test_counters": counters, "framework_host": host,
                  "factory_consumers": consumers, "commands": records,
                  "scope": "Scoped Ozmst compatibility; not full library CI or production profile approval"}
        (output / "validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({k: v for k, v in report.items() if k != "commands"}, indent=2), flush=True)
        return 0
    except Exception as error:
        (output / "validation.json").write_text(json.dumps({"complete": False, "error": str(error),
                                                           "commands": records}, indent=2) + "\n", encoding="utf-8")
        raise


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
