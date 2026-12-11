using System;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto.Signers;
namespace Org.BouncyCastle.Crypto.Parameters
{
    public sealed class OzMSt286Algorithm1Parameters : ICipherParameters
    {
        public BigInteger P { get; }
        public BigInteger Q { get; }
        public BigInteger R { get; }
        public BigInteger G { get; }
        public OzMSt286Algorithm1Parameters(BigInteger p,BigInteger q,BigInteger r,BigInteger g)
        {
            if(p==null || q==null || p.SignValue<=0 || p.BitLength<256 || p.BitLength>4096
                || q.SignValue<=0 || q.BitLength<255 || q.BitLength>256)
                throw new ArgumentException("Unsupported OZMST domain size");
            new OzMSt286Algorithm1Signer(p,q,r,g);
            if(!p.IsProbablePrime(128) || !q.IsProbablePrime(128)) throw new ArgumentException("Prime OZMST p/q required");
            P=p;Q=q;R=r;G=g;
        }
        public OzMSt286Algorithm1Signer CreateSigner() => new OzMSt286Algorithm1Signer(P,Q,R,G);
    }
}
