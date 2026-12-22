using System;
using System.IO;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Utilities.Encoders;

public static class LegacyHashInterop
{
    public static void Main(string[] args)
    {
        byte[] table = Gost28147Engine.GetSBox("D-A");
        byte[] previous = Hex.Decode("3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8");
        int count = 0;
        foreach (string line in File.ReadLines(args[0]))
        {
            if (line.StartsWith("#")) continue;
            string[] fields = line.Split('|');
            byte[] data;
            if (fields[0] == "pattern:100000")
            {
                data = new byte[100000];
                for (int i = 0; i < data.Length; ++i)
                    data[i] = (byte)((31*i + 7) & 255);
            }
            else
                data = Hex.Decode(fields[0]);
            byte[] expected = Hex.Decode(fields[1]);
            foreach (bool mode in new[] { false, true })
            {
                var digest = new OzMSt285Algorithm2Digest(table, mode);
                for (int i = 0; i < data.Length; i += 97)
                    digest.BlockUpdate(data, i, Math.Min(97, data.Length-i));
                var result = new byte[32];
                digest.DoFinal(result, 0);
                if (!result.AsSpan().SequenceEqual(mode && data.Length == 0 ? previous : expected))
                    throw new InvalidOperationException("Mismatch at case " + count);
            }
            ++count;
        }
        if (count != (args.Length == 2 ? int.Parse(args[1]) : 11)) throw new InvalidOperationException("Unexpected fixture count");
        Console.WriteLine($"C#: {count} legacy and {count} original-policy cases passed");
    }
}
