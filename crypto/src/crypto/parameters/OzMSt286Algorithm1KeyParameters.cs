using System;
namespace Org.BouncyCastle.Crypto.Parameters
{
    public abstract class OzMSt286Algorithm1KeyParameters : AsymmetricKeyParameter
    {
        public OzMSt286Algorithm1Parameters Parameters { get; }
        protected OzMSt286Algorithm1KeyParameters(bool privateKey,OzMSt286Algorithm1Parameters parameters) : base(privateKey)
        {
            Parameters=parameters ?? throw new ArgumentException("Explicit domain required");
        }
    }
}
