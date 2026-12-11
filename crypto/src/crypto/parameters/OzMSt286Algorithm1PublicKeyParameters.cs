using System;
using Org.BouncyCastle.Math;
namespace Org.BouncyCastle.Crypto.Parameters
{
    public sealed class OzMSt286Algorithm1PublicKeyParameters : OzMSt286Algorithm1KeyParameters
    {
        public BigInteger Y { get; }
        public BigInteger Z { get; }
        public OzMSt286Algorithm1PublicKeyParameters(BigInteger y,BigInteger z,OzMSt286Algorithm1Parameters parameters) : base(false,parameters)
        {
            if(!parameters.CreateSigner().IsValidPublicKey(y,z)) throw new ArgumentException("Invalid OZMST public values");
            Y=y;Z=z;
        }
    }
}
