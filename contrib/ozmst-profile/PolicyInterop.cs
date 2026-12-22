using System;
using System.Collections.Generic;
using System.IO;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Pkix;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Store;

// Explicit public synthetic profiles for a process-local interoperability test.
// No global OID registration, and no inferred national production parameters.
public sealed class ExplicitPkixProfile
{
    private const string Key = "1.2.860.3.15.2.1.2.1";
    private const string Hash = "1.2.860.3.15.2.3.2.1.1";
    private const string Signature = "1.2.860.3.15.2.1.2.2.2.";
    private readonly Dictionary<int, ECDomainParameters> domains = new();

    public ExplicitPkixProfile(string cases)
    {
        foreach (string line in File.ReadLines(cases))
        {
            string[] f = line.Split('|');
            int index = int.Parse(f[0]) / 9 + 1;
            if (domains.ContainsKey(index)) continue;
            var v = new BigInteger[7];
            for (int j = 0; j < v.Length; j++) v[j] = new BigInteger(f[j + 2], 16);
            ECCurve curve = new FpCurve(v[0], v[1], v[2], v[3], v[4]);
            domains.Add(index, new ECDomainParameters(curve, curve.CreatePoint(v[5], v[6]), v[3], v[4]));
        }
        if (domains.Count != 4) throw new ArgumentException("Missing explicit test profiles");
    }

    private ECPublicKeyParameters Decode(SubjectPublicKeyInfo info)
    {
        if (info.Algorithm.Algorithm.Id != Key) throw new InvalidKeyException("Unexpected test key OID");
        var parameters = Asn1Sequence.GetInstance(info.Algorithm.Parameters);
        if (parameters.Count != 2 || DerObjectIdentifier.GetInstance(parameters[1]).Id != Hash)
            throw new InvalidKeyException("Unexpected test parameters");
        string curve = DerObjectIdentifier.GetInstance(parameters[0]).Id;
        if (!curve.StartsWith(Key + ".", StringComparison.Ordinal) ||
            !int.TryParse(curve.Substring(Key.Length + 1), out int id) ||
            !domains.TryGetValue(id, out var domain))
            throw new InvalidKeyException("Unknown test curve");
        byte[] raw = Asn1OctetString.GetInstance(info.ParsePublicKey()).GetOctets();
        if (raw.Length != 64) throw new InvalidKeyException("Wrong public key width");
        byte[] x = raw[..32], y = raw[32..];
        Array.Reverse(x); Array.Reverse(y);
        return new ECPublicKeyParameters(domain.Curve.CreatePoint(new BigInteger(1, x), new BigInteger(1, y)), domain);
    }

    private bool Check(AlgorithmIdentifier outer, AlgorithmIdentifier inner, AsymmetricKeyParameter key,
        byte[] tbs, byte[] signature)
    {
        if (!outer.Equals(inner) || outer.Parameters != null || signature.Length != 64 ||
            key is not ECPublicKeyParameters ec)
            return false;
        string oid = outer.Algorithm.Id;
        if (!oid.StartsWith(Signature, StringComparison.Ordinal) ||
            !int.TryParse(oid.Substring(Signature.Length), out int id) ||
            !domains.TryGetValue(id - 1, out var domain) || !domain.Equals(ec.Parameters))
            return false;
        var hash = new OzMSt285Algorithm2Digest(Gost28147Engine.GetSBox("D-A"));
        byte[] digest = new byte[32];
        hash.BlockUpdate(tbs, 0, tbs.Length);
        hash.DoFinal(digest, 0);
        var verifier = new OzMSt286Algorithm2Signer();
        verifier.Init(false, ec);
        return verifier.VerifySignature(digest, new BigInteger(1, signature[32..]), new BigInteger(1, signature[..32]));
    }

    private sealed class ExplicitCertificate : X509Certificate
    {
        private readonly ExplicitPkixProfile profile;
        public ExplicitCertificate(ExplicitPkixProfile profile, byte[] der) : base(der)
        { this.profile = profile; }
        public override AsymmetricKeyParameter GetPublicKey() => profile.Decode(SubjectPublicKeyInfo);
        public override bool IsSignatureValid(AsymmetricKeyParameter key) =>
            profile.Check(SignatureAlgorithm, TbsCertificate.Signature, key, GetTbsCertificate(), GetSignature());
        public override void Verify(AsymmetricKeyParameter key)
        { if (!IsSignatureValid(key)) throw new InvalidKeyException("Explicit certificate signature invalid"); }
    }

    private sealed class ExplicitCrl : X509Crl
    {
        private readonly ExplicitPkixProfile profile;
        public ExplicitCrl(ExplicitPkixProfile profile, byte[] der) : base(der)
        { this.profile = profile; }
        public override bool IsSignatureValid(AsymmetricKeyParameter key) =>
            profile.Check(SignatureAlgorithm, CertificateList.TbsCertList.Signature, key, GetTbsCertList(), GetSignature());
        public override void Verify(AsymmetricKeyParameter key)
        { if (!IsSignatureValid(key)) throw new InvalidKeyException("Explicit CRL signature invalid"); }
    }

    public X509Certificate Certificate(string hex) => new ExplicitCertificate(this, Hex.Decode(hex));
    public X509Crl Crl(string hex) => new ExplicitCrl(this, Hex.Decode(hex));

    public static PkixCertPathValidatorResult Validate(IList<X509Certificate> path, X509Certificate root,
        DateTime at, ISet<string> initialPolicies, bool explicitPolicy, bool inhibitMapping,
        bool inhibitAny, bool revocation, bool deltas, IList<X509Certificate> certificates, IList<X509Crl> crls, X509CertStoreSelector target = null)
    {
        if (path.Count == 0 || at.Kind != DateTimeKind.Utc || (deltas && !revocation))
            throw new ArgumentException("Explicit UTC time and nonempty path required; deltas require revocation");
        var parameters = new PkixParameters(new TrustAnchor(root, null))
        {
            Date = at,
            IsExplicitPolicyRequired = explicitPolicy,
            IsPolicyMappingInhibited = inhibitMapping,
            IsAnyPolicyInhibited = inhibitAny,
            IsRevocationEnabled = revocation,
            IsUseDeltasEnabled = deltas
        };
        parameters.SetInitialPolicies(initialPolicies);
        if (target != null) parameters.SetTargetConstraintsCert(target);
        parameters.AddStoreCert(CollectionUtilities.CreateStore(certificates));
        parameters.AddStoreCrl(CollectionUtilities.CreateStore(crls));
        return new PkixCertPathValidator().Validate(new PkixCertPath(path), parameters);
    }
}

public static class PolicyInterop
{
    private static string Tampered(string hex)
    {
        byte[] data = Hex.Decode(hex);
        data[data.Length - 1] ^= 1;
        return Hex.ToHexString(data);
    }
    private static void Reject(Action action)
    {
        try { action(); }
        catch (PkixCertPathValidatorException) { return; }
        throw new Exception("Invalid path accepted");
    }
    public static void Main(string[] args)
    {
        var profile = new ExplicitPkixProfile(args[0]);
        int additionalAccepted = 0, additionalRejected = 0;
        int good = 0, bad = 0, mismatches = 0;
        foreach (string line in File.ReadLines(args[1]))
        {
            string[] f = line.Split('|');
            string label = f[0];
            bool expected = bool.Parse(f[1]);
            var root = profile.Certificate(f[7]);
            var ca = profile.Certificate(f[8]);
            var leaf = profile.Certificate(f[9]);
            var certs = new List<X509Certificate> { root, ca, leaf };
            var crls = new List<X509Crl>();
            for (int i = 10; i < f.Length; i++)
            {
                if (f[i].StartsWith("C:")) certs.Add(profile.Certificate(f[i][2..]));
                else if (f[i].StartsWith("R:")) crls.Add(profile.Crl(f[i][2..]));
                else throw new FormatException("Invalid policy record");
            }
            bool valid;
            string detail = "";
            try
            {
                ExplicitPkixProfile.Validate(new List<X509Certificate>{leaf, ca}, root,
                    new DateTime(2026,12,22,0,0,0,DateTimeKind.Utc),
                    new HashSet<string>{"1.3.6.1.4.1.32473.1"}, bool.Parse(f[2]), bool.Parse(f[3]),
                    bool.Parse(f[4]), bool.Parse(f[5]), bool.Parse(f[6]), certs, crls);
                valid = true;
            }
            catch (PkixCertPathValidatorException ex) { valid = false; detail = ex.Message; }
            if (valid != expected)
            {
                mismatches++;
                if (mismatches <= 12) Console.Error.WriteLine(label + ": " + valid + " " + detail);
                continue;
            }
            if (valid) good++; else bad++;
            if (valid && label == "complete CRL")
            {
                var at = new DateTime(2026,12,22,0,0,0,DateTimeKind.Utc);
                var policy = new HashSet<string>{"1.3.6.1.4.1.32473.1"};
                var path = new List<X509Certificate>{leaf,ca};
                var target = new X509CertStoreSelector
                {
                    ExtendedKeyUsage = new HashSet<DerObjectIdentifier>{new DerObjectIdentifier("1.3.6.1.5.5.7.3.4")}
                };
                ExplicitPkixProfile.Validate(path,root,at,policy,true,false,false,true,true,certs,crls,target);
                additionalAccepted++;
                target.ExtendedKeyUsage = new HashSet<DerObjectIdentifier>{new DerObjectIdentifier("1.3.6.1.5.5.7.3.3")};
                Reject(()=>ExplicitPkixProfile.Validate(path,root,at,policy,true,false,false,true,true,certs,crls,target));
                var corruptLeaf = profile.Certificate(Tampered(f[9]));
                Reject(()=>ExplicitPkixProfile.Validate(new List<X509Certificate>{corruptLeaf,ca},root,at,policy,
                    true,false,false,true,true,certs,crls));
                var corruptCrls = new List<X509Crl>{crls[0],profile.Crl(Tampered(f[11][2..]))};
                Reject(()=>ExplicitPkixProfile.Validate(path,root,at,policy,true,false,false,true,true,certs,corruptCrls));
                Reject(()=>ExplicitPkixProfile.Validate(path,leaf,at,policy,true,false,false,true,true,certs,crls));
                additionalRejected+=4;
            }
        }
        Console.WriteLine($"BC C# standard PKIX: {good} accepted, {bad} rejected, {mismatches} mismatched");
        Console.WriteLine($"BC C# target/trust/tamper checks: {additionalAccepted} accepted, {additionalRejected} rejected");
        if (good != 120 || bad != 160 || mismatches != 0 || additionalAccepted != 20 || additionalRejected != 80) throw new Exception("Policy inventory mismatch");
    }
}
