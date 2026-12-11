using Org.BouncyCastle.Math;
namespace Org.BouncyCastle.Crypto.Parameters
{
    public sealed class OzMSt286Algorithm1PrivateKeyParameters : OzMSt286Algorithm1KeyParameters
    {
        public BigInteger X { get; }
        public BigInteger U { get; }
        public OzMSt286Algorithm1PublicKeyParameters PublicKey { get; }
        public OzMSt286Algorithm1PrivateKeyParameters(BigInteger x,BigInteger u,OzMSt286Algorithm1Parameters parameters) : base(true,parameters)
        {
            BigInteger[] values=parameters.CreateSigner().GeneratePublicKey(x,u);
            X=x;U=u;PublicKey=new OzMSt286Algorithm1PublicKeyParameters(values[0],values[1],parameters);
        }
    }
}
