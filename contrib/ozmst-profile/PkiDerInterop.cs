using System;
using System.IO;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities.Encoders;

public static class PkiDerInterop
{
    public static void Main(string[] args)
    {
        int count=0;
        foreach(string row in File.ReadLines(args[0]))
        {
            string[] f=row.Split('|');
            byte[] data=Hex.Decode(f[1]);
            Asn1Object value=Asn1Object.FromByteArray(data);
            Asn1Encodable parsed;
            switch(f[0])
            {
                case "csr": parsed=CertificationRequest.GetInstance(value);break;
                case "certificate": parsed=X509CertificateStructure.GetInstance(value);break;
                case "cms": parsed=Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(value);break;
                default: throw new ArgumentException("Unknown kind");
            }
            if(!data.AsSpan().SequenceEqual(parsed.GetEncoded("DER")))
                throw new InvalidOperationException("DER round trip differs");
            ++count;
        }
        if(count!=180)throw new InvalidOperationException("Unexpected specimen count");
        Console.WriteLine($"C# DER structural round trips: {count}");
    }
}
