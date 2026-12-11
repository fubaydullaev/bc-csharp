using System;

using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Macs
{
    /// <summary>O'zMSt 270 algorithm 3 imitation tag with an explicit 1..32-bit output.</summary>
    public sealed class OzMSt270Algorithm3Mac : IMac
    {
        // Section 7.6 requires two blocks. The second may be zero-padded.
        private const int MinBytes = 9;

        private readonly int m_tagBits;

        public OzMSt270Algorithm3Mac() : this(32) {}

        public OzMSt270Algorithm3Mac(int tagBits)
        {
            if (tagBits < 1 || tagBits > 32)
                throw new ArgumentException("MAC width must be 1..32 bits", nameof(tagBits));
            m_tagBits = tagBits;
        }

        private Gost28147Mac m_mac;
        private int m_bytesSeen;

        public void Init(ICipherParameters parameters)
        {
            if (!(parameters is ParametersWithSBox withSBox))
                throw new ArgumentException("O'zMSt 270 MAC requires an explicit S-box", nameof(parameters));

            byte[] table = withSBox.GetSBox();
            if (!(withSBox.Parameters is KeyParameter key) || key.KeyLength != 32 || table.Length != 128)
                throw new ArgumentException("O'zMSt 270 MAC requires a 256-bit key and 128 S-box entries",
                    nameof(parameters));

            foreach (byte entry in table)
            {
                if (entry > 15)
                    throw new ArgumentException("S-box entries must be four-bit values", nameof(parameters));
            }

            var mac = new Gost28147Mac();
            mac.Init(parameters);
            m_mac = mac;
            m_bytesSeen = 0;
        }

        public string AlgorithmName => "OZMST270-ALG3-MAC";

        public int GetMacSize() => (m_tagBits + 7) / 8;

        public void Update(byte input)
        {
            Mac.Update(input);
            m_bytesSeen = System.Math.Min(MinBytes, m_bytesSeen + 1);
        }

        public void BlockUpdate(byte[] input, int inOff, int inLen)
        {
            if (inOff < 0 || inLen < 0 || inOff > input.Length - inLen)
                throw new DataLengthException("input buffer too short");

            Mac.BlockUpdate(input, inOff, inLen);
            m_bytesSeen += System.Math.Min(inLen, MinBytes - m_bytesSeen);
        }

        public int DoFinal(byte[] output, int outOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            if (outOff < 0 || outOff > output.Length - GetMacSize())
                throw new OutputLengthException("output buffer too short");

            return DoFinal(output.AsSpan(outOff));
#else
            var mac = RequireMessage();
            if (outOff < 0 || outOff > output.Length - GetMacSize())
                throw new OutputLengthException("output buffer too short");

            byte[] full = new byte[4];
            mac.DoFinal(full, 0);
            uint selected = Org.BouncyCastle.Crypto.Utilities.Pack.LE_To_UInt32(full) >> (32 - m_tagBits);
            int written = GetMacSize();
            for (int i = 0; i < written; ++i)
                output[outOff + i] = (byte)(selected >> (8 * i));
            Array.Clear(full, 0, full.Length);
            m_bytesSeen = 0;
            return written;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            Mac.BlockUpdate(input);
            m_bytesSeen += System.Math.Min(input.Length, MinBytes - m_bytesSeen);
        }

        public int DoFinal(Span<byte> output)
        {
            var mac = RequireMessage();
            if (output.Length < GetMacSize())
                throw new OutputLengthException("output buffer too short");

            // Select high bits of N1; explicit right-aligned little-endian API packing.
            Span<byte> full = stackalloc byte[4];
            mac.DoFinal(full);
            uint selected = Org.BouncyCastle.Crypto.Utilities.Pack.LE_To_UInt32(full) >> (32 - m_tagBits);
            int written = GetMacSize();
            for (int i = 0; i < written; ++i)
                output[i] = (byte)(selected >> (8 * i));
            full.Clear();
            m_bytesSeen = 0;
            return written;
        }
#endif

        public void Reset()
        {
            m_mac?.Reset();
            m_bytesSeen = 0;
        }

        private Gost28147Mac Mac => m_mac ?? throw new InvalidOperationException("O'zMSt 270 MAC not initialized");

        private Gost28147Mac RequireMessage()
        {
            var mac = Mac;
            if (m_bytesSeen < MinBytes)
                throw new DataLengthException("O'zMSt 270 MAC requires at least two blocks");

            return mac;
        }
    }
}
