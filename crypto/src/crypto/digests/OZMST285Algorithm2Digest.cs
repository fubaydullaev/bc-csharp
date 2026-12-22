using System;

namespace Org.BouncyCastle.Crypto.Digests
{
    /// <summary>
    /// O'zMSt 285 algorithm 2 digest with an explicit K1..K8 substitution table.
    /// Supply 128 four-bit values, 16 for each row.
    /// </summary>
    public class OzMSt285Algorithm2Digest : Gost3411Digest
    {
        private readonly bool m_emptyMessageBlock;

        public OzMSt285Algorithm2Digest(byte[] sBox)
            : this(sBox, true)
        {
        }

        /// <summary>Set emptyMessageBlock to false for the legacy E-IMZO two-trailer rule.</summary>
        public OzMSt285Algorithm2Digest(byte[] sBox, bool emptyMessageBlock)
            : base(CheckSBox(sBox))
        {
            m_emptyMessageBlock = emptyMessageBlock;
        }

        public OzMSt285Algorithm2Digest(OzMSt285Algorithm2Digest other) : base(other)
        {
            m_emptyMessageBlock = other.m_emptyMessageBlock;
        }

        public override string AlgorithmName => "OZMST285-ALG2-EXPLICIT";

        protected override bool ProcessEmptyMessageBlock => m_emptyMessageBlock;

        public override Org.BouncyCastle.Utilities.IMemoable Copy()
        {
            return new OzMSt285Algorithm2Digest(this);
        }

        private static byte[] CheckSBox(byte[] sBox)
        {
            if (sBox == null || sBox.Length != 128)
                throw new ArgumentException("O'zMSt 285 requires a 128-byte substitution table", nameof(sBox));

            foreach (byte value in sBox)
            {
                if (value > 15)
                    throw new ArgumentException("Substitution values must be between 0 and 15", nameof(sBox));
            }
            return sBox;
        }
    }
}
