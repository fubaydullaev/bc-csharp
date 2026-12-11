using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Generators
{
    /// <summary>Section 5.2.2 explicit-domain key generation; variable-time prototype.</summary>
    public sealed class OzMSt286Algorithm1KeyPairGenerator : IAsymmetricCipherKeyPairGenerator
    {
        private OzMSt286Algorithm1KeyGenerationParameters parameters;
        public void Init(KeyGenerationParameters value)
        {
            parameters=null;
            if(!(value is OzMSt286Algorithm1KeyGenerationParameters candidate))
                throw new ArgumentException("OZMST algorithm 1 generation parameters required",nameof(value));
            parameters=candidate;
        }
        public AsymmetricCipherKeyPair GenerateKeyPair()
        {
            var current=parameters ?? throw new InvalidOperationException("Generator not initialized");
            var domain=current.Parameters;
            BigInteger x=Sample(domain.Q,current.Random);
            BigInteger u=current.Mode==OzMSt286Algorithm1KeyGenerationParameters.GeneratorMode.PublicGenerator
                ? BigInteger.One : Sample(domain.Q,current.Random);
            var key=new OzMSt286Algorithm1PrivateKeyParameters(x,u,domain);
            return new AsymmetricCipherKeyPair(key.PublicKey,key);
        }
        private static BigInteger Sample(BigInteger q,SecureRandom random)
        {
            byte[] bytes=new byte[(q.BitLength+7)/8];
            int unused=bytes.Length*8-q.BitLength;
            try
            {
                for(int attempt=0;attempt<128;++attempt)
                {
                    random.NextBytes(bytes);bytes[0]&=(byte)(255>>unused);
                    var candidate=new BigInteger(1,bytes);
                    if(candidate.CompareTo(BigInteger.One)>0 && candidate.CompareTo(q)<0) return candidate;
                }
                throw new InvalidOperationException("Private scalar rejection bound exhausted");
            }
            finally { Arrays.Fill(bytes,(byte)0); }
        }
    }
}
