using System;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Utilities.Encoders;

public static class EmptyMessageCompat
{
    private static void Check(Gost3411Digest digest, string hex)
    {
        var result = new byte[32];
        digest.DoFinal(result, 0);
        if (!result.AsSpan().SequenceEqual(Hex.Decode(hex)))
            throw new Exception("Digest policy mismatch");
    }

    public static void Main()
    {
        var table = Gost28147Engine.GetSBox("D-A");
        const string prior = "3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8";
        const string legacy = "981e5f3ca30c841487830f84fb433e13ac1101569b9c13584ac483234cd656c0";
        var digest = new OzMSt285Algorithm2Digest(table, false);
        var copy = (OzMSt285Algorithm2Digest)digest.Copy();
        Check(new OzMSt285Algorithm2Digest(table), prior);
        Check(digest, legacy);
        Check(copy, legacy);
        digest.Update(42);
        digest.Reset();
        Check(digest, legacy);
        digest.BlockUpdate(new byte[] { 97, 98, 99 }, 0, 3);
        Check(digest, "b285056dbf18d7392d7677369524dd14747459ed8143997e163b2986f92fd42c");
        Check(digest, legacy);
        Console.WriteLine("Six C# explicit empty-policy checks passed");
    }
}
