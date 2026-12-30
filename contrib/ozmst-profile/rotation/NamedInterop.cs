using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Org.BouncyCastle.Pkix;
using Org.BouncyCastle.X509;

// A single pinned CA and explicit, untrusted renewal and delegated certificates.
public static class NamedInterop
{
    private static readonly DateTime At = new DateTime(2026, 12, 22, 0, 0, 0, DateTimeKind.Utc);

    public static void Main(string[] args)
    {
        if (args.Length != 2 && args.Length != 3) throw new ArgumentException("Expected multi-cases.vec and named-lists.vec");
        bool controls = args.Length == 3 && args[2] == "--issuer-controls";
        if (args.Length == 3 && !controls) throw new ArgumentException("Unknown test mode");
        var profile = new ExplicitPkixProfile(args[0]);
        int groups = 0, checks = 0, failures = 0;
        foreach (string line in File.ReadLines(args[1]))
        {
            var row = line.Split('|');
            if (row.Length != (controls ? 21 : 40)) throw new InvalidDataException("Invalid scope fixture");
            var certs = row.Take(7).Select(profile.Certificate).ToArray();
            var lists = row.Skip(7).Select(profile.Crl).ToArray();

            void Test(string label, int target, int[] signers, int[] indices, string expected, int expectedTarget)
            {
                var store = new List<X509Certificate> { certs[0], certs[target] };
                store.AddRange(signers.Select(i => certs[i]));
                var supplied = indices.Select(i => lists[i - 7]).ToList();
                var outcome = "valid";
                string diagnostic = "";
                int checkedTarget = target;
                foreach (int candidate in signers.Append(target))
                {
                    checkedTarget = candidate;
                    var path = new List<X509Certificate> { certs[candidate] };
                    if ((candidate == 4 || candidate == 5) && signers.Contains(1)) path.Add(certs[1]);
                    try
                    {
                        ExplicitPkixProfile.Validate(path, certs[0], At, new HashSet<string>(), false, false,
                            false, true, true, store, supplied);
                    }
                    catch (PkixCertPathValidatorException ex)
                    {
                        outcome = ex.Message.Contains("Conflicting signed CRLs", StringComparison.Ordinal) ? "conflict" :
                            ex.Message.StartsWith("Certificate revocation after ", StringComparison.Ordinal)
                            ? "revoked" : "reject";
                        diagnostic = ex.Index + " " + ex.Message;
                        break;
                    }
                }
                if (outcome != expected || checkedTarget != expectedTarget)
                {
                    if (groups == 0) Console.Error.WriteLine($"{label} expected {expectedTarget}:{expected}, got {checkedTarget}:{outcome} {diagnostic}");
                    failures++;
                }
                checks++;
            }
            if (controls)
            {
                Test("Noncritical issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 9 }, "reject", 3);
                Test("Missing directoryName", 3, new int[] { 1, 4 }, new int[] { 7, 8, 10 }, "reject", 3);
                Test("Ambiguous issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 11 }, "reject", 3);
                Test("Unknown critical extension", 3, new int[] { 1, 4 }, new int[] { 7, 8, 12 }, "reject", 3);
                Test("Duplicate identity", 3, new int[] { 1, 4 }, new int[] { 7, 8, 13 }, "reject", 3);
                Test("Collision then actual issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 14 }, "revoked", 3);
                Test("Inherited noncritical issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 15 }, "reject", 3);
                Test("Inherited unknown extension", 3, new int[] { 1, 4 }, new int[] { 7, 8, 16 }, "reject", 3);
                Test("Foreign serial control", 3, new int[] { 1, 4 }, new int[] { 7, 8, 17 }, "valid", 3);
                Test("Matching serial control", 3, new int[] { 1, 4 }, new int[] { 7, 8, 18 }, "revoked", 3);
                Test("Empty delegated CRL", 3, new int[] { 1, 4 }, new int[] { 7, 8, 19 }, "valid", 3);
                Test("Ambiguous delta issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 19, 20 }, "reject", 3);
            }
            else
            {
                Test("Named complete", 2, new int[] { 1 }, new[] { 7, 11 }, "valid", 2);
                Test("Named complete revoked", 2, new int[] { 1 }, new[] { 7, 12 }, "revoked", 2);
                Test("Named delta revoked", 2, new int[] { 1 }, new[] { 7, 11, 13 }, "revoked", 2);
                Test("Named replacement reasons", 2, new int[] { 1 }, new[] { 7, 14, 15 }, "valid", 2);
                Test("Only one partition", 2, new int[] { 1 }, new[] { 7, 14 }, "reject", 2);
                Test("Missing signer status", 2, new int[] { 1 }, new[] { 11 }, "reject", 1);
                Test("Signer status wrong DP", 2, new int[] { 1 }, new[] { 17, 11 }, "reject", 1);
                Test("Leaf wrong DP", 2, new int[] { 1 }, new[] { 7, 16 }, "reject", 2);
                Test("No replacement", 2, new int[] {  }, new[] { 7, 11 }, "reject", 2);
                Test("Revoked replacement", 2, new int[] { 1 }, new[] { 8, 11 }, "revoked", 1);
                Test("Delta revoked replacement", 2, new int[] { 1 }, new[] { 7, 29, 11 }, "revoked", 1);
                Test("Forward Complete", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 19 }, "conflict", 3);
                Test("Reverse Complete", 3, new int[] { 1, 4 }, new int[] { 19, 18, 9, 7 }, "conflict", 3);
                Test("Forward Delta", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 21, 22 }, "conflict", 3);
                Test("Reverse Delta", 3, new int[] { 1, 4 }, new int[] { 22, 21, 18, 9, 7 }, "conflict", 3);
                Test("Forward Partition", 3, new int[] { 1, 4 }, new int[] { 7, 9, 25, 26, 27 }, "conflict", 3);
                Test("Reverse Partition", 3, new int[] { 1, 4 }, new int[] { 27, 26, 25, 9, 7 }, "conflict", 3);
                Test("Forward Duplicate", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 18 }, "valid", 3);
                Test("Reverse Duplicate", 3, new int[] { 1, 4 }, new int[] { 18, 18, 9, 7 }, "valid", 3);
                Test("Forward Wrong key alternative", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 28 }, "valid", 3);
                Test("Reverse Wrong key alternative", 3, new int[] { 1, 4 }, new int[] { 28, 18, 9, 7 }, "valid", 3);
                Test("Indirect complete", 3, new int[] { 1, 4 }, new[] { 7, 9, 18 }, "valid", 3);
                Test("Indirect complete revoked", 3, new int[] { 1, 4 }, new[] { 7, 9, 19 }, "revoked", 3);
                Test("Other issuer serial collision", 3, new int[] { 1, 4 }, new[] { 7, 9, 20 }, "valid", 3);
                Test("Indirect delta revoked", 3, new int[] { 1, 4 }, new[] { 7, 9, 18, 21 }, "revoked", 3);
                Test("Other issuer delta collision", 3, new int[] { 1, 4 }, new[] { 7, 9, 18, 22 }, "valid", 3);
                Test("Indirect partitioned", 3, new int[] { 1, 4 }, new[] { 7, 9, 25, 26 }, "valid", 3);
                Test("Indirect partitioned revoked", 3, new int[] { 1, 4 }, new[] { 7, 9, 27, 26 }, "revoked", 3);
                Test("Indirect missing coverage", 3, new int[] { 1, 4 }, new[] { 7, 9, 25 }, "reject", 3);
                Test("No indirect flag", 3, new int[] { 1, 4 }, new[] { 7, 9, 23 }, "reject", 3);
                Test("Wrong delegate name", 6, new int[] { 1, 4 }, new[] { 7, 9, 18 }, "reject", 6);
                Test("Wrong indirect DP", 3, new int[] { 1, 4 }, new[] { 7, 9, 24 }, "reject", 3);
                Test("Missing delegate", 3, new int[] { 1 }, new[] { 7, 9, 18 }, "reject", 3);
                Test("Missing link for delegate", 3, new int[] { 4 }, new[] { 7, 9, 18 }, "reject", 4);
                Test("Unauthorized key usage", 3, new int[] { 1, 5 }, new[] { 7, 9, 18 }, "reject", 3);
                Test("Missing delegate status", 3, new int[] { 1, 4 }, new[] { 7, 18 }, "reject", 4);
                Test("Missing CA link status", 3, new int[] { 1, 4 }, new[] { 9, 18 }, "reject", 1);
                Test("Revoked delegate", 3, new int[] { 1, 4 }, new[] { 7, 10, 18 }, "revoked", 4);
                Test("Delta revoked delegate", 3, new int[] { 1, 4 }, new[] { 7, 9, 30, 18 }, "revoked", 4);
                Test("Revoked CA above delegate", 3, new int[] { 1, 4 }, new[] { 8, 9, 18 }, "revoked", 1);
                Test("Wrong indirect key", 3, new int[] { 1, 4 }, new[] { 7, 9, 28 }, "reject", 3);
                Test("No certificateIssuer defaults to list issuer", 3, new int[] { 1, 4 }, new[] { 7, 9, 31 }, "valid", 3);
                Test("User scope with independent link status", 2, new int[] { 1 }, new[] { 7, 32 }, "valid", 2);
                Test("User scope missing link coverage", 2, new int[] { 1 }, new[] { 32 }, "reject", 1);
                Test("CA scope excludes leaf", 2, new int[] { 1 }, new[] { 7, 33 }, "reject", 2);
                Test("Inherited matching issuer", 3, new int[] { 1, 4 }, new[] { 7, 9, 34 }, "revoked", 3);
                Test("Inherited unrelated issuer", 3, new int[] { 1, 4 }, new[] { 7, 9, 35 }, "valid", 3);
                Test("Inherited matching delta issuer", 3, new int[] { 1, 4 }, new[] { 7, 9, 18, 36 }, "revoked", 3);
                Test("Inherited unrelated delta issuer", 3, new int[] { 1, 4 }, new[] { 7, 9, 18, 37 }, "valid", 3);
                Test("Other indirect endpoint delta", 3, new int[] { 1, 4 }, new[] { 7, 9, 18, 38 }, "valid", 3);
                Test("Other replacement endpoint delta", 2, new int[] { 1 }, new[] { 7, 11, 39 }, "valid", 2);
            }
            groups++;
        }
        Console.WriteLine($"{checks} named rollover checks, {failures} unexpected outcomes");
        if (checks != (controls ? 240 : 1020) || groups != 20 || failures != 0) throw new InvalidDataException("Invalid named rollover results");
    }
}
