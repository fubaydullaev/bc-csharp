using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Signers
{
    /// <summary>
    /// O'zMSt 286 algorithm 2 signer. A zero digest scalar modulo the
    /// group order is replaced by one before the GOST EC calculation.
    /// </summary>
    public class OzMSt286Algorithm2Signer
        : IDsa
    {
        private ECGost3410Signer m_signer;
        private bool m_forSigning;
        private NonceRandom m_nonceRandom;

        /// <summary>
        /// Create a message signer with a caller-supplied O'zMSt 285 substitution table.
        /// Signatures contain big-endian r followed by s, each padded to the
        /// byte length of the subgroup order.
        /// </summary>
        public static ISigner CreateMessageSigner(byte[] sBox) =>
            new MessageSigner(new OzMSt286Algorithm2Signer(), sBox);

        public string AlgorithmName => "OZMST286-ALG2";

        public BigInteger Order => ActiveSigner().Order;

        public void Init(bool forSigning, ICipherParameters parameters)
        {
            ClearState();
            ECKeyParameters key = CheckKeyType(forSigning, parameters);
            ValidateDomain(key.Parameters);
            if (!forSigning)
            {
                ECPoint point = ((ECPublicKeyParameters)key).Q;
                if (point.IsInfinity || !point.IsValid() || !point.Multiply(key.Parameters.N).IsInfinity)
                    throw new ArgumentException("Invalid OZMST public subgroup point");
            }
            var next = new ECGost3410Signer();
            NonceRandom nonceRandom = null;
            if (forSigning)
            {
                SecureRandom source = parameters is ParametersWithRandom wrapped ? wrapped.Random : null;
                nonceRandom = new NonceRandom(CryptoServicesRegistrar.GetSecureRandom(source), key.Parameters.N);
                next.Init(true, new ParametersWithRandom(key, nonceRandom));
            }
            else
            {
                next.Init(false, key);
            }
            m_nonceRandom = nonceRandom;
            m_signer = next;
            m_forSigning = forSigning;
        }

        public BigInteger[] GenerateSignature(byte[] message)
        {
            ECGost3410Signer current = ActiveSigner();
            if (!m_forSigning)
                throw new InvalidOperationException("OZMST signer not initialized for signing");
            m_nonceRandom.BeginSignature();
            try
            {
                return current.GenerateSignature(Normalize(message, current.Order));
            }
            catch
            {
                ClearState();
                throw;
            }
        }

        public bool VerifySignature(byte[] message, BigInteger r, BigInteger s)
        {
            ECGost3410Signer current = ActiveSigner();
            if (m_forSigning)
                throw new InvalidOperationException("OZMST signer not initialized for verification");
            return current.VerifySignature(Normalize(message, current.Order), r, s);
        }

        private void ClearState()
        {
            m_signer = null;
            m_nonceRandom = null;
            m_forSigning = false;
        }

        private ECGost3410Signer ActiveSigner()
        {
            return m_signer ?? throw new InvalidOperationException("OZMST signer not initialized");
        }

        private static ECKeyParameters CheckKeyType(bool signing, ICipherParameters parameters)
        {
            ICipherParameters key = parameters is ParametersWithRandom wrapped ? wrapped.Parameters : parameters;
            if (signing ? !(key is ECPrivateKeyParameters) : !(key is ECPublicKeyParameters))
                throw new ArgumentException("OZMST requires an EC key of the selected operation type");
            return (ECKeyParameters)key;
        }

        // Supplied 1092:2009 section 5.2.3, with this prototype's 256-bit p cap.
        private static void ValidateDomain(ECDomainParameters domain)
        {
            ECCurve curve = domain.Curve;
            if (!ECAlgorithms.IsFpCurve(curve))
                throw new ArgumentException("OZMST requires a prime field");
            BigInteger p = curve.Field.Characteristic, q = domain.N;
            BigInteger a = curve.A.ToBigInteger(), b = curve.B.ToBigInteger();
            if (p.BitLength != 256 || q.SignValue <= 0 || q.BitLength < 255 || q.BitLength > 256
                || a.SignValue <= 0 || b.SignValue <= 0 || a.CompareTo(p) >= 0 || b.CompareTo(p) >= 0
                || !p.IsProbablePrime(128) || !q.IsProbablePrime(128)
                || a.Pow(3).ShiftLeft(2).Add(b.Pow(2).Multiply(BigInteger.ValueOf(27))).Mod(p).SignValue == 0)
                throw new ArgumentException("Invalid OZMST domain bounds or curve");
            BigInteger h = domain.H;
            if (h == null)
            {
                // Hasse interval contains at most one multiple of q under these bounds.
                h = p.Add(BigInteger.One).Add(q.ShiftRight(1)).Divide(q);
            }
            BigInteger w = h.Multiply(q), distance = p.Add(BigInteger.One).Subtract(w);
            if (h.SignValue <= 0 || h.CompareTo(BigInteger.ValueOf(4)) > 0 || w.Equals(p)
                || distance.Multiply(distance).CompareTo(p.ShiftLeft(2)) > 0)
                throw new ArgumentException("Invalid OZMST group cardinality");
            BigInteger power = BigInteger.One;
            for (int i = 1; i <= 31; ++i)
            {
                power = power.Multiply(p).Mod(q);
                if (power.Equals(BigInteger.One))
                    throw new ArgumentException("Invalid OZMST embedding degree");
            }
            ECPoint generator = domain.G;
            if (generator.IsInfinity || !generator.IsValid() || !generator.Multiply(q).IsInfinity)
                throw new ArgumentException("Invalid OZMST generator");
        }

        // Keep the generic GOST arithmetic unchanged. Its C# sampler rejects zero
        // but does not reject k >= q; supplied section 7.2 requires 0 < k < q.
        private sealed class NonceRandom : SecureRandom
        {
            private readonly SecureRandom m_source;
            private readonly BigInteger m_order;
            private int m_remaining;

            internal NonceRandom(SecureRandom source, BigInteger order)
                : base((Org.BouncyCastle.Crypto.Prng.IRandomGenerator)null)
            {
                m_source = source;
                m_order = order;
            }

            // Local resource policy, not an additional normative parameter.
            internal void BeginSignature() { m_remaining = 128; }

            public override void NextBytes(byte[] bytes) => NextBytes(bytes, 0, bytes.Length);

            public override void NextBytes(byte[] bytes, int start, int length)
            {
                if (length != 32 || start < 0 || start > bytes.Length - length)
                    throw new ArgumentException("Unexpected OZMST nonce buffer");
                byte[] candidate = new byte[32];
                try
                {
                    while (m_remaining > 0)
                    {
                        --m_remaining;
                        m_source.NextBytes(candidate);
                        candidate[0] &= (byte)(255U >> (256 - m_order.BitLength));
                        BigInteger k = new BigInteger(1, candidate);
                        if (k.SignValue > 0 && k.CompareTo(m_order) < 0)
                        {
                            Array.Copy(candidate, 0, bytes, start, length);
                            return;
                        }
                    }
                    throw new InvalidOperationException("OZMST nonce sampling retries exhausted");
                }
                finally
                {
                    Array.Clear(candidate, 0, candidate.Length);
                }
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            public override void NextBytes(Span<byte> bytes)
            {
                byte[] candidate = new byte[bytes.Length];
                try
                {
                    NextBytes(candidate);
                    candidate.AsSpan().CopyTo(bytes);
                }
                finally
                {
                    Array.Clear(candidate, 0, candidate.Length);
                }
            }
#endif
        }

        internal static ISigner CreateGostMessageSigner(IDigest digest) =>
            new GostMessageSigner(new OzMSt286Algorithm2Signer(), digest);

        private sealed class MessageSigner : DsaDigestSigner
        {
            private readonly OzMSt286Algorithm2Signer m_algorithm;
            internal MessageSigner(OzMSt286Algorithm2Signer algorithm, byte[] sBox)
                : base(algorithm, new OzMSt285Algorithm2Digest(sBox), PlainDsaEncoding.Instance)
            {
                m_algorithm = algorithm;
            }
            public override void Init(bool forSigning, ICipherParameters parameters)
            {
                m_algorithm.ClearState();
                CheckKeyType(forSigning, parameters);
                base.Init(forSigning, parameters);
            }
        }

        private sealed class GostMessageSigner : Gost3410DigestSigner
        {
            private readonly OzMSt286Algorithm2Signer m_algorithm;
            internal GostMessageSigner(OzMSt286Algorithm2Signer algorithm, IDigest digest)
                : base(algorithm, digest)
            {
                m_algorithm = algorithm;
            }
            public override void Init(bool forSigning, ICipherParameters parameters)
            {
                m_algorithm.ClearState();
                CheckKeyType(forSigning, parameters);
                base.Init(forSigning, parameters);
            }
        }

        private static byte[] Normalize(byte[] message, BigInteger order)
        {
            if (message.Length == 0)
                return new byte[]{ 1 };
            BigInteger e = new BigInteger(1, message, bigEndian: false).Mod(order);
            if (e.SignValue != 0)
                return message;

            byte[] one = new byte[System.Math.Max(1, message.Length)];
            one[0] = 1;
            return one;
        }
    }
}
