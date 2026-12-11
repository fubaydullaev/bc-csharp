using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    // Deferred initialization avoids inventing S-box, nonce encoding or session defaults.
    internal sealed class OzMSt286Algorithm1FactorySigner : ISigner
    {
        internal const string PrehashName = "NONEwithOZMST286-ALG1-BE-MINIMAL";
        internal const string MessageName = "OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL";
        private readonly OzMSt286Algorithm1MessageSigner.InputMode m_mode;
        private OzMSt286Algorithm1MessageSigner m_signer;

        internal OzMSt286Algorithm1FactorySigner(bool prehash)
        {
            m_mode = prehash ? OzMSt286Algorithm1MessageSigner.InputMode.Prehash
                : OzMSt286Algorithm1MessageSigner.InputMode.Message;
        }

        public string AlgorithmName => m_mode == OzMSt286Algorithm1MessageSigner.InputMode.Prehash
            ? PrehashName : MessageName;

        public void Init(bool forSigning, ICipherParameters parameters)
        {
            Clear();
            if (parameters is ParametersWithRandom withRandom)
                parameters = withRandom.Parameters;
            if (!(parameters is OzMSt286Algorithm1SignatureParameters profile))
                throw new ArgumentException("Explicit OzMSt key/profile parameters required", nameof(parameters));
            byte[] sbox = profile.GetSBox();
            OzMSt286Algorithm1MessageSigner candidate = null;
            try
            {
                candidate = new OzMSt286Algorithm1MessageSigner(sbox, profile.NonceEncoding, m_mode,
                    profile.Control);
                candidate.Init(forSigning, profile.Key);
                m_signer = candidate;
                candidate = null;
            }
            finally
            {
                Arrays.Fill(sbox, 0);
                if (candidate != null)
                    candidate.Clear();
            }
        }

        private OzMSt286Algorithm1MessageSigner Ready() => m_signer
            ?? throw new InvalidOperationException("OzMSt signer not initialized");

        public void Update(byte input) => Ready().Update(input);
        public void BlockUpdate(byte[] input, int offset, int length) => Ready().BlockUpdate(input, offset, length);
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        public void BlockUpdate(ReadOnlySpan<byte> input) => Ready().BlockUpdate(input);
#endif
        public int GetMaxSignatureSize() => Ready().GetMaxSignatureSize();
        public byte[] GenerateSignature() => Ready().GenerateSignature();
        public bool VerifySignature(byte[] signature) => Ready().VerifySignature(signature);
        public void Reset()
        {
            if (m_signer != null)
                m_signer.Reset();
        }
        private void Clear()
        {
            if (m_signer != null)
                m_signer.Clear();
            m_signer = null;
        }
    }
}
