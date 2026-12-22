using System;
using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Utilities.Encoders;

public static class KeyContainerInterop
{
    const string Password="Ozmst-fixture-2026";

    static byte[] Decrypt(EncryptedPrivateKeyInfo info)
    {
        var pars=PbeS2Parameters.GetInstance(info.EncryptionAlgorithm.Parameters);
        var kdf=Pbkdf2Params.GetInstance(pars.KeyDerivationFunc.Parameters);
        byte[] iv=Asn1OctetString.GetInstance(pars.EncryptionScheme.Parameters).GetOctets();
        byte[] key=Rfc2898DeriveBytes.Pbkdf2(Password,kdf.GetSalt(),kdf.IterationCount.IntValueExact,
                                            HashAlgorithmName.SHA256,32);
        using var aes=Aes.Create();
        aes.Key=key; aes.IV=iv; aes.Mode=CipherMode.CBC; aes.Padding=PaddingMode.PKCS7;
        using var decrypt=aes.CreateDecryptor();
        byte[] data=info.GetEncryptedData();
        return decrypt.TransformFinalBlock(data,0,data.Length);
    }

    static bool Mac(Pfx pfx,string password)
    {
        var data=pfx.MacData;
        byte[] safe=Asn1OctetString.GetInstance(pfx.AuthSafe.Content).GetOctets();
        var generator=new Pkcs12ParametersGenerator(new Sha256Digest());
        generator.Init(PbeParametersGenerator.Pkcs12PasswordToBytes(password.ToCharArray()),
                       data.GetSalt(),data.IterationCount.IntValueExact);
        var mac=new HMac(new Sha256Digest());
        mac.Init(generator.GenerateDerivedMacParameters(256));
        mac.BlockUpdate(safe,0,safe.Length);
        byte[] result=new byte[32];mac.DoFinal(result,0);
        return result.AsSpan().SequenceEqual(data.Mac.GetDigest());
    }

    public static void Main(string[] args)
    {
        int count=0;
        foreach(string line in File.ReadLines(args[0]))
        {
            string[] f=line.Split('|');
            byte[] root=Hex.Decode(f[0]),enc=Hex.Decode(f[1]),pfxData=Hex.Decode(f[2]);
            if(!root.AsSpan().SequenceEqual(PrivateKeyInfo.GetInstance(Asn1Object.FromByteArray(root)).GetEncoded("DER")) ||
               !root.AsSpan().SequenceEqual(Decrypt(EncryptedPrivateKeyInfo.GetInstance(Asn1Object.FromByteArray(enc)))))
                throw new Exception("PKCS8 differs");
            var pfx=Pfx.GetInstance(Asn1Object.FromByteArray(pfxData));
            if(!Mac(pfx,Password)||Mac(pfx,"wrong"))throw new Exception("PFX MAC differs");
            byte[] safe=Asn1OctetString.GetInstance(pfx.AuthSafe.Content).GetOctets();
            var infos=AuthenticatedSafe.GetInstance(Asn1Object.FromByteArray(safe)).GetContentInfo();
            if(infos.Length!=1)throw new Exception("Unexpected safe count");
            var bags=Asn1Sequence.GetInstance(Asn1Object.FromByteArray(Asn1OctetString.GetInstance(infos[0].Content).GetOctets()));
            int keys=0,certs=0;
            foreach(var value in bags)
            {
                var bag=SafeBag.GetInstance(value);
                if(bag.BagID.Id=="1.2.840.113549.1.12.10.1.2")
                {
                    if(!root.AsSpan().SequenceEqual(Decrypt(EncryptedPrivateKeyInfo.GetInstance(bag.BagValue))))
                        throw new Exception("Shrouded key differs");
                    keys++;
                }
                else if(bag.BagID.Id=="1.2.840.113549.1.12.10.1.3")
                {
                    var cert=CertBag.GetInstance(bag.BagValue);
                    X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(
                        Asn1OctetString.GetInstance(cert.CertValue).GetOctets()));
                    certs++;
                }
                else throw new Exception("Unexpected bag");
            }
            if(keys!=1||certs!=3)throw new Exception("Bag count differs");
            count++;
        }
        if(count!=20)throw new Exception("Unexpected fixture count");
        Console.WriteLine($"C# PKCS8/PFX decrypt, MAC, cert-bag checks: {count}");
    }
}
