using System;

using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    /// <summary>Owned explicit profile for the algorithm 1 in-memory signer factory.</summary>
    /// <remarks>No production parameter OID, key encoding or hardware/hash profile is inferred.</remarks>
    public sealed class OzMSt286Algorithm1SignatureParameters : ICipherParameters
    {
        private readonly byte[] m_sbox;

        public OzMSt286Algorithm1SignatureParameters(OzMSt286Algorithm1KeyParameters key, byte[] sbox,
            OzMSt286Algorithm1MessageSigner.Encoding nonceEncoding, BigInteger control)
        {
            Key = key ?? throw new ArgumentNullException(nameof(key));
            if (nonceEncoding != OzMSt286Algorithm1MessageSigner.Encoding.BeMinimal)
                throw new ArgumentException("Explicit BE-MINIMAL nonce encoding required", nameof(nonceEncoding));
            if (sbox == null)
                throw new ArgumentNullException(nameof(sbox));
            m_sbox = Arrays.Clone(sbox);
            if (m_sbox.Length != 128)
                throw new ArgumentException("Explicit 128-nibble S-box required", nameof(sbox));
            for (int i = 0; i < m_sbox.Length; ++i)
            {
                if (m_sbox[i] > 15)
                    throw new ArgumentException("S-box entries must be in 0..15", nameof(sbox));
            }
            if (control != null && (control.SignValue <= 0 || control.CompareTo(key.Parameters.Q) >= 0))
                throw new ArgumentException("Control outside key-domain range", nameof(control));
            NonceEncoding = nonceEncoding;
            Control = control;
        }

        public OzMSt286Algorithm1KeyParameters Key { get; }
        public OzMSt286Algorithm1MessageSigner.Encoding NonceEncoding { get; }
        public BigInteger Control { get; }
        public byte[] GetSBox() => Arrays.Clone(m_sbox);
    }
}
