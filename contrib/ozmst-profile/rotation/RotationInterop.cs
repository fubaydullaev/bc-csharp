using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Org.BouncyCastle.Pkix;
using Org.BouncyCastle.X509;

// Public EJBCA synthetic CA evidence. No external lookups or private key imports.
public static class RotationInterop
{
    public static void Main(string[] args)
    {
        if (args.Length != 3) throw new ArgumentException("Expected multi-cases.vec, linked directory and unrelated CA directory");
        var profile = new ExplicitPkixProfile(args[0]);
        byte[] Read(string file) => File.ReadAllBytes(Path.Combine(args[1], file));
        X509Certificate Cert(string file) => profile.Certificate(Convert.ToHexString(
            new X509CertificateParser().ReadCertificate(Read(file)).GetEncoded()));
        X509Crl Crl(string file) => profile.Crl(Convert.ToHexString(Read(file)));

        var original = Cert("old.pem");
        var replacement = Cert("new.pem");
        var link = Cert("link.der");
        var previous = Cert("PreviousLeaf.pem");
        var current = Cert("CurrentLeaf.pem");
        var other = Cert(Path.Combine(Path.GetFullPath(args[2]), "new.pem"));
        var unrelated = Crl(Path.Combine(Path.GetFullPath(args[2]), "before.crl"));
        var initial = Crl("initial.crl");
        var before = Crl("before.crl");
        var after = Crl("after.crl");
        var at = after.ThisUpdate.ToUniversalTime();
        other.Verify(other.GetPublicKey());
        unrelated.Verify(other.GetPublicKey());
        other.CheckValidity(at);
        if (!other.SubjectDN.Equivalent(original.SubjectDN) || !other.SubjectDN.Equivalent(unrelated.IssuerDN)
            || unrelated.ThisUpdate > at || !unrelated.NextUpdate.HasValue || unrelated.NextUpdate.Value <= at
            || unrelated.IsSignatureValid(original.GetPublicKey()) || unrelated.IsSignatureValid(link.GetPublicKey()))
            throw new InvalidDataException("Expected a distinct same-name CRL signer and current CRL");
        original.Verify(original.GetPublicKey());
        replacement.Verify(replacement.GetPublicKey());
        link.Verify(original.GetPublicKey());
        previous.Verify(original.GetPublicKey());
        current.Verify(replacement.GetPublicKey());
        initial.Verify(original.GetPublicKey());
        before.Verify(link.GetPublicKey());
        after.Verify(link.GetPublicKey());
        if (!original.SubjectDN.Equivalent(replacement.SubjectDN)
            || original.SubjectPublicKeyInfo.GetEncoded().SequenceEqual(replacement.SubjectPublicKeyInfo.GetEncoded())
            || !link.SubjectPublicKeyInfo.GetEncoded().SequenceEqual(replacement.SubjectPublicKeyInfo.GetEncoded())
            || before.IsRevoked(previous) || !after.IsRevoked(previous) || after.IsRevoked(current))
            throw new InvalidDataException("Wrong rotation evidence");

        void Validate(X509Certificate leaf, X509Certificate anchor, X509Crl list, params X509Certificate[] candidates)
        {
            ExplicitPkixProfile.Validate(new List<X509Certificate> { leaf }, anchor, at,
                new HashSet<string>(), false, false, false, true, false,
                new List<X509Certificate>(candidates) { anchor }, new List<X509Crl> { list });
        }

        Validate(Cert(Path.Combine(Path.GetFullPath(args[2]), "CurrentLeaf.pem")), other, unrelated);
        Validate(previous, original, initial);
        Validate(current, replacement, before);
        Validate(current, replacement, after);
        Console.WriteLine("Original and replacement direct paths passed");
        void RejectSigner(X509Crl list, params X509Certificate[] candidates)
        {
            try
            {
                Validate(previous, original, list, candidates);
                throw new InvalidDataException("Unauthorized CRL signer accepted");
            }
            catch (PkixCertPathValidatorException failure)
            {
                if (failure.Index != 0 || failure.Message != "Cannot verify CRL.") throw;
                Console.WriteLine("Rejected signer: " + failure.Message);
            }
        }

        RejectSigner(before, replacement);
        RejectSigner(unrelated, link, other);
        Validate(previous, original, before, link);
        Console.WriteLine("Pre-revocation linked path passed");
        try
        {
            Validate(previous, original, after, link);
            throw new InvalidDataException("Revoked previous leaf accepted");
        }
        catch (PkixCertPathValidatorException failure)
        {
            if (failure.Index != 0 || !failure.Message.Contains("Certificate revocation after", StringComparison.Ordinal)
                || !failure.Message.Contains("keyCompromise", StringComparison.Ordinal)) throw;
            Console.WriteLine("Previous certificate revoked for key compromise, current certificate still valid");
        }
    }
}
