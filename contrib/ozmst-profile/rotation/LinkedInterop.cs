using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Pkix;
using Org.BouncyCastle.X509;

// Inventory-specific PKIX checks for direct, same-name CA renewal.
// Synthetic profile registrations and trust anchors are local to this test.
public static class LinkedInterop
{
    public static void Main(string[] args)
    {
        if (args.Length != 2 && (args.Length != 3 || args[2] != "--reverse")) throw new ArgumentException("Expected multi-cases.vec linked-lists.vec [--reverse]");
        var profile = new ExplicitPkixProfile(args[0]);
        int checkedCases = 0;
        int permitted = 0;
        int signerRevocations = 0;
        int leafRevocations = 0;
        int profiles = 0;
        foreach (string line in File.ReadLines(args[1]))
        {
            string[] fields = line.Split('|');
            if (fields.Length != 37) throw new InvalidDataException("Bad rollover row");
            var original = profile.Certificate(fields[0]);
            var link = profile.Certificate(fields[1]);
            var leaf = profile.Certificate(fields[2]);
            var lists = fields.Skip(3).Select(profile.Crl).ToArray();
            void Test(string label, string expected, bool linked, params int[] indices)
            {
                if (args.Length == 3) Array.Reverse(indices);
                var store = new List<X509Certificate> { original, leaf };
                if (linked) store.Add(link);
                // These same-name CAs issue distinct direct CRLs. Require
                // every supplied complete authority group to pass separately.
                // Never promote an untrusted candidate to a trust anchor.
                var supplied = indices.Select(i => lists[i - 3]).ToList();
                var groups = supplied.GroupBy(list =>
                    Convert.ToHexString(list.GetExtensionValue(X509Extensions.AuthorityKeyIdentifier).GetOctets()));
                bool valid = true;
                bool signerRevoked = false;
                bool leafRevoked = false;
                bool checkedBase = false;
                string detail = "";
                foreach (var group in groups)
                {
                    var selected = group.ToList();
                    if (selected.All(list => list.GetExtensionValue(X509Extensions.DeltaCrlIndicator) != null))
                    {
                        // An incompatible delta cannot remove a hold in a different group.
                        valid = false;
                        continue;
                    }
                    checkedBase = true;
                    void Validate(X509Certificate target, bool isLink)
                    {
                        try
                        {
                            ExplicitPkixProfile.Validate(new List<X509Certificate> { target }, original,
                                new DateTime(2026, 12, 22, 0, 0, 0, DateTimeKind.Utc),
                                new HashSet<string>(), false, false, false, true, true, store, selected);
                        }
                        catch (PkixCertPathValidatorException ex)
                        {
                            if (ex.Index != 0) throw;
                            valid = false;
                            detail += (isLink ? " link: " : " leaf: ") + ex.Message;
                            if (ex.Message.StartsWith("Certificate revocation after ", StringComparison.Ordinal))
                            {
                                if (isLink) signerRevoked = true;
                                else leafRevoked = true;
                            }
                        }
                    }
                    if (linked) Validate(link, true);
                    Validate(leaf, false);
                }
                // Exercise mixed-store delta selection in the native engine
                // as well as the separate authority status checks.
                if (indices.Length == 2 && indices.Contains(7) && indices.Contains(25))
                {
                    try
                    {
                        ExplicitPkixProfile.Validate(new List<X509Certificate> { leaf }, original,
                            new DateTime(2026, 12, 22, 0, 0, 0, DateTimeKind.Utc),
                            new HashSet<string>(), false, false, false, true, true, store, supplied);
                        throw new InvalidDataException("Old authority unexpectedly cleared replacement hold");
                    }
                    catch (PkixCertPathValidatorException ex)
                    {
                        if (ex.Index != 0 || !ex.Message.Contains("reason: certificateHold", StringComparison.Ordinal))
                            throw;
                    }
                }
                if (!checkedBase || valid != (expected == "VERIFIED")
                    || detail.Contains("Conflicting signed CRLs", StringComparison.Ordinal) != (expected == "CONFLICT")
                    || signerRevoked != (expected == "CRL_SIGNER_REVOKED")
                    || leafRevoked != (expected == "CERT_IS_REVOKED")
                    || (!valid && detail.Length == 0))
                    throw new InvalidDataException($"Profile {profiles}, {label}: expected {expected}.{detail}");
                checkedCases++;
                if (valid) permitted++;
                if (signerRevoked) signerRevocations++;
                if (leafRevoked) leafRevocations++;
            }
            Test("Original issuer", "VERIFIED", false, 18);
            Test("Missing rollover certificate", "CRL_BAD_SIGNATURE", false, 3);
            Test("Replacement complete list", "VERIFIED", true, 3);
            Test("Replacement delta revocation", "CERT_IS_REVOKED", true, 3, 4);
            Test("Replacement delta revokes signer", "CRL_SIGNER_REVOKED", true, 3, 5);
            Test("Complete list revokes signer", "CRL_SIGNER_REVOKED", true, 6);
            Test("Replacement hold release", "VERIFIED", true, 7, 8);
            Test("Replacement hold", "CERT_IS_REVOKED", true, 7);
            Test("Wrong signing key", "CRL_INVALID_DELTA", true, 3, 16);
            Test("Old-key delta cannot clear hold", "CERT_IS_REVOKED", true, 7, 17);
            Test("Complementary replacement lists", "VERIFIED", true, 9, 10);
            Test("Incomplete reasons", "NO_REVOCATION_DATA", true, 9);
            Test("Partitioned leaf revocation", "CERT_IS_REVOKED", true, 11, 10);
            Test("Partitioned signer revocation", "CRL_SIGNER_REVOKED", true, 12, 10);
            Test("Partitioned delta leaf", "CERT_IS_REVOKED", true, 9, 10, 14);
            Test("Partitioned delta signer", "CRL_SIGNER_REVOKED", true, 9, 10, 15);
            Test("No stale fallback for revoked link", "CRL_SIGNER_REVOKED", true, 18, 6);
            Test("No stale fallback for delta-revoked link", "CRL_SIGNER_REVOKED", true, 18, 3, 5);
            Test("Older complete list plus new delta", "CERT_IS_REVOKED", true, 18, 3, 4);
            Test("Other partition delta", "CERT_IS_REVOKED", true, 9, 10, 13);
            Test("Original CA revokes signer", "CRL_SIGNER_REVOKED", true, 3, 19);
            Test("Original delta revokes signer", "CRL_SIGNER_REVOKED", true, 3, 18, 20);
            Test("User-only scope lacks signer coverage", "CRL_BAD_SIGNATURE", true, 21);
            Test("CA-only scope excludes leaf", "NO_REVOCATION_DATA", true, 22);
            Test("Wrong key release", "CRL_INVALID_DELTA", true, 7, 23);
            Test("Other partition cannot clear hold", "CERT_IS_REVOKED", true, 7, 24);
            Test("Wrong authority cannot release hold", "CERT_IS_REVOKED", true, 7, 25);
            Test("Permanent revocation cannot be removed", "CRL_SIGNER_REVOKED", true, 6, 26);
            Test("Partitioned delta alone", "NO_REVOCATION_DATA", true, 9, 27);
            Test("Earlier original signer revocation", "CRL_SIGNER_REVOKED", true, 3, 28);
            Test("Permanent leaf revocation cannot be cleared", "CERT_IS_REVOKED", true, 29, 26);
            Test("Partitioned hold release", "VERIFIED", true, 9, 31, 30);
            Test("Cross-key partitioned hold release", "CRL_INVALID_DELTA", true, 9, 31, 32);
            Test("Second partition signer on hold", "CRL_SIGNER_REVOKED", true, 9, 10, 34);
            Test("Complete signer hold", "CRL_SIGNER_REVOKED", true, 35);
            Test("Signer hold release", "VERIFIED", true, 35, 36);
            Test("Original list cannot mask failed delta", "CRL_INVALID_DELTA", true, 18, 3, 16);
            Test("Second partition CA revocation", "CRL_SIGNER_REVOKED", true, 9, 10, 33);
            Test("Contradictory partition", "CONFLICT", true, 9, 10, 11);
            Test("Last partition before conflict", "CONFLICT", true, 10, 9, 11);
            Test("Duplicate partition", "VERIFIED", true, 9, 9, 10);
            Test("Conflicting delta entries", "CONFLICT", true, 3, 4, 5);
            Test("Conflicting partition deltas", "CONFLICT", true, 9, 10, 14, 15);
            Test("Repeated delta release", "VERIFIED", true, 35, 36, 36);
            profiles++;
        }
        if (profiles != 20 || checkedCases != 880 || permitted != 160 ||
            signerRevocations != 260 || leafRevocations != 200)
            throw new InvalidDataException($"Unexpected inventory: {profiles}, {checkedCases}, {permitted}, {signerRevocations}");
        Console.WriteLine($"{checkedCases} checks, {permitted} valid, {signerRevocations} revoked signers, {leafRevocations} revoked leaves");
    }
}
