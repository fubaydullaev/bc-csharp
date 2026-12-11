using System;

using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Engines
{
    /// <summary>
    /// O'zMSt 270:2024 algorithm 3 with an explicitly supplied K substitution block.
    /// The standard does not assign a universal table; callers supply eight 16-entry rows.
    /// </summary>
    public class OzMSt270Algorithm3Engine
        : Gost28147Engine
    {
        public override void Init(bool forEncryption, ICipherParameters parameters)
        {
            if (!(parameters is ParametersWithSBox withSBox))
                throw new ArgumentException("O'zMSt 270 algorithm 3 requires an explicit S-box", nameof(parameters));

            if (!(withSBox.Parameters is KeyParameter))
                throw new ArgumentException("O'zMSt 270 algorithm 3 requires a 256-bit key", nameof(parameters));

            byte[] sBox = withSBox.GetSBox();
            if (sBox.Length != 128)
                throw new ArgumentException("O'zMSt 270 algorithm 3 requires 128 S-box entries", nameof(parameters));

            for (int i = 0; i < sBox.Length; ++i)
            {
                if (sBox[i] > 15)
                    throw new ArgumentException("O'zMSt 270 S-box entries must be four-bit values", nameof(parameters));
            }

            base.Init(forEncryption, parameters);
        }

        public override string AlgorithmName => "OZMST270-ALG3";
    }
}
