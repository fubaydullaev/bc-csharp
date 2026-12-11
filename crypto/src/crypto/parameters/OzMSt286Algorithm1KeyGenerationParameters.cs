using System;
using Org.BouncyCastle.Security;
namespace Org.BouncyCastle.Crypto.Parameters
{
    /// <summary>Explicit-domain prototype; no production domain or security strength is asserted.</summary>
    public sealed class OzMSt286Algorithm1KeyGenerationParameters : KeyGenerationParameters
    {
        public enum GeneratorMode { PublicGenerator=1, PrivateGenerator=2 }
        public OzMSt286Algorithm1Parameters Parameters { get; }
        public GeneratorMode Mode { get; }
        public OzMSt286Algorithm1KeyGenerationParameters(SecureRandom random,
            OzMSt286Algorithm1Parameters parameters,GeneratorMode mode) : base(random,0)
        {
            Parameters=parameters ?? throw new ArgumentNullException(nameof(parameters));
            if(mode!=GeneratorMode.PublicGenerator && mode!=GeneratorMode.PrivateGenerator)
                throw new ArgumentException("Explicit generator mode required",nameof(mode));
            Mode=mode;
        }
    }
}
