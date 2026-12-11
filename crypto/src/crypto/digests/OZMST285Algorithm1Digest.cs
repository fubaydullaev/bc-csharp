using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    /// <summary>
    /// Algorithm 1, 256-bit form, using the row-major layout of Annex A.
    /// Supply a 32-byte public hashing key and 256 four-bit compression entries.
    /// RSource selects the conflicting Annex first-byte / clause second-byte rules.
    /// The legacy two-argument alias retains Annex behavior. No production OID is selected.
    /// </summary>
    public sealed class OzMSt285Algorithm1Digest : IDigest, IMemoable
    {
        private readonly int[] key = new int[32], compression = new int[256];
        private readonly int[] state = new int[32], roundKey = new int[32];
        private readonly int[] checksum = new int[32], bitLength = new int[32], pending = new int[32];
        public enum RSource { AnnexFirstByte=1, ClauseSecondByte=2 }
        private RSource rSource;
        public RSource RSelection => rSource;
        private int SelectedR => key[rSource == RSource.AnnexFirstByte ? 0 : 1];
        private int pendingLength;
        private bool seeded;

        /// <summary>Opt-in actual mixing-map policy; literal second-byte R.
        /// Not normative DIA, production parameter or strength approval.</summary>
        public static OzMSt285Algorithm1Digest CreateFunctionalChecked(byte[] hashKey,byte[] table)
        {
            if(hashKey==null || hashKey.Length!=32)throw new ArgumentException("Expected 32-byte key");
            byte[] saved=(byte[])hashKey.Clone();
            try {
                if(!Generators.OzMSt285Algorithm1KeyGeneration.Inspect(saved,
                    Generators.OzMSt285Algorithm1KeyGeneration.ElementWidth.Bytes256).FunctionalValid)
                    throw new ArgumentException("Key fails functional mixing policy");
                return new OzMSt285Algorithm1Digest(saved,table,RSource.ClauseSecondByte);
            } finally { Array.Clear(saved,0,saved.Length); }
        }

        public OzMSt285Algorithm1Digest(byte[] hashKey, byte[] table)
            : this(hashKey,table,RSource.AnnexFirstByte) {}

        // Clause mode checks second-byte R is even/in 10..120; it does not
        // certify full original key generation or a production profile.
        public OzMSt285Algorithm1Digest(byte[] hashKey, byte[] table, RSource source)
        {
            if (source != RSource.AnnexFirstByte && source != RSource.ClauseSecondByte)
                throw new ArgumentException("Explicit R source required",nameof(source));
            if (hashKey == null || hashKey.Length != 32)
                throw new ArgumentException("Algorithm 1 requires a 32-byte key", nameof(hashKey));
            int r=hashKey[source == RSource.AnnexFirstByte ? 0 : 1];
            if ((r & 1) != 0 || (source == RSource.ClauseSecondByte && (r < 10 || r > 120)))
                throw new ArgumentException("Invalid selected R",nameof(hashKey));
            if (table == null || table.Length != 256)
                throw new ArgumentException("Algorithm 1 requires 256 four-bit compression entries", nameof(table));
            for (int i = 0; i < 256; ++i)
            {
                if (table[i] > 15)
                    throw new ArgumentException("Compression entries must be four-bit values", nameof(table));
                compression[i] = table[i];
            }
            for (int i = 0; i < 32; ++i)
                key[i] = hashKey[i];
            rSource=source;
            Reset();
        }

        public OzMSt285Algorithm1Digest(OzMSt285Algorithm1Digest other)
        {
            Reset(other);
        }

        public string AlgorithmName => rSource == RSource.AnnexFirstByte ? "OZMST285-ALG1-256-EXPLICIT" : "OZMST285-ALG1-256-CLAUSE-SECOND-R";
        public int GetDigestSize() => 32;
        public int GetByteLength() => 32;

        public void Update(byte value)
        {
            addLength(1);
            append(value);
        }

        public void BlockUpdate(byte[] input, int offset, int length)
        {
            if (offset < 0 || length < 0 || offset > input.Length - length)
                throw new DataLengthException("Input buffer too short");
            addLength(length);
            for (int i = 0; i < length; ++i)
                append(input[offset + i]);
        }

        public int DoFinal(byte[] output, int offset)
        {
            if (offset < 0 || offset > output.Length - 32)
                throw new OutputLengthException("Output buffer too short");
            finish();
            for (int i = 0; i < 32; ++i)
                output[offset + i] = (byte)state[i];
            Reset();
            return 32;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            addLength(input.Length);
            foreach (byte value in input)
                append(value);
        }

        public int DoFinal(Span<byte> output)
        {
            if (output.Length < 32)
                throw new OutputLengthException("Output buffer too short");
            finish();
            for (int i = 0; i < 32; ++i)
                output[i] = (byte)state[i];
            Reset();
            return 32;
        }
#endif

        public void Reset()
        {
            Array.Clear(state, 0, state.Length);
            Array.Clear(checksum, 0, checksum.Length);
            Array.Clear(bitLength, 0, bitLength.Length);
            Array.Clear(pending, 0, pending.Length);
            copyArray(key, roundKey);
            pendingLength = 0;
            seeded = false;
        }

        public IMemoable Copy() => new OzMSt285Algorithm1Digest(this);

        public void Reset(IMemoable other)
        {
            var source = (OzMSt285Algorithm1Digest)other;
            rSource=source.rSource;
            copyArray(source.key, key);
            copyArray(source.compression, compression);
            copyArray(source.state, state);
            copyArray(source.roundKey, roundKey);
            copyArray(source.checksum, checksum);
            copyArray(source.bitLength, bitLength);
            copyArray(source.pending, pending);
            pendingLength = source.pendingLength;
            seeded = source.seeded;
        }

        private static int[] cloneArray(int[] values) => (int[])values.Clone();
        private static void copyArray(int[] source, int[] dest) => Array.Copy(source, dest, source.Length);

        private static int inverse(int value)
        {
            value &= 255;
            int result = 1;
            for (int i = 0; i < 3; ++i)
                result = (result * (2 - value * result)) & 255;
            return result;
        }

        private static int sum(int[] values)
        {
            int result = 0;
            for (int i = 0; i < 32; ++i)
                result += values[i];
            return result & 255;
        }

        private static int product(int[] values, int otherSum)
        {
            int result = 1;
            for (int i = 0; i < 32; ++i)
                result = (result * (values[i] | 1)) & 255;
            if (result == ((otherSum + 1) & 255) || result == ((-otherSum - 1) & 255))
                result = (result + 10) & 255;
            return result;
        }

        private static int[] firstPower(int[] values, int[] other, int otherSum, int k, int r)
        {
            int[] result = new int[32];
            for (int i = 0; i < 32; ++i)
            {
                int a = (otherSum | 1) + 2 * other[i];
                int b = k + (r - 2) * values[i];
                result[i] = (-a * values[i] * inverse(b)) & 255;
            }
            return result;
        }

        private static void nextPowers(int[] values, int[] other, int otherSum, int k, int r, int[] result)
        {
            for (int i = 0; i < 32; ++i)
            {
                int a = ((otherSum | 1) + 2 * other[i]) & 255;
                int b = (k - 2 * values[i]) & 255;
                int value = (-a * values[i] * inverse(b + r * values[i])) & 255;
                if (value == 0)
                    value = (a + b) & 255;
                result[i] = (-a * value * inverse(b + r * value)) & 255;
            }
        }

        private void addPair(int[] values, int[] other)
        {
            int j1 = sum(values), jn1 = sum(other);
            int k1 = product(values, jn1), kn1 = product(other, j1);
            int[] first = firstPower(values, other, jn1, k1, SelectedR);
            int[] second = firstPower(other, values, j1, kn1, SelectedR);
            int j2 = sum(first), jn2 = sum(second);
            int k2 = product(first, jn2), kn2 = product(second, j2);
            nextPowers(first, second, (jn1 + jn2) & 255, (k1 * k2) & 255, SelectedR, values);
            nextPowers(second, first, (j1 + j2) & 255, (kn1 * kn2) & 255, SelectedR, other);
        }

        private void compress(int[] other)
        {
            for (int i = 0; i < 32; ++i)
                state[i] = (compression[state[i]] << 4) | compression[other[i]];
        }

        private void mix()
        {
            int[] result = new int[32];
            for (int half = 0; half < 8; half += 4)
            {
                for (int col = 0; col < 4; ++col)
                {
                    int keySum = 0, stateSum = 0;
                    for (int i = 0; i < 4; ++i)
                    {
                        keySum += roundKey[i * 8 + col + half];
                        stateSum += state[i * 8 + col + half];
                    }
                    for (int row = 0; row < 4; ++row)
                    {
                        int index = row * 8 + col + half;
                        int total = state[index] * keySum;
                        if (row == col)
                        {
                            for (int i = 0; i < 4; ++i)
                                if (i != col)
                                    total -= state[i * 8 + i + half] * roundKey[i * 8 + col + half];
                        }
                        else
                        {
                            total += roundKey[index] * stateSum;
                            for (int i = 0; i < 4; ++i)
                                if (i != row && i != col)
                                    total -= state[row * 8 + i + half] * roundKey[i * 8 + col + half];
                        }
                        result[index] = total & 255;
                    }
                }
            }
            copyArray(result, state);
        }

        private static void shift(int[] values, bool isKey)
        {
            int[] rows = new int[32], result = new int[32];
            for (int row = 0; row < 4; ++row)
                for (int col = 0; col < 8; ++col)
                    rows[row * 8 + (col + (isKey ? 4 - row : row + 1)) % 8] = values[row * 8 + col];
            for (int row = 0; row < 4; ++row)
            {
                for (int col = 0; col < 8; ++col)
                {
                    int amount = isKey ? (col % 4 == 0 ? 0 : col % 4 - 4) : col % 4 + 1;
                    result[((row + amount + 4) % 4) * 8 + col] = rows[row * 8 + col];
                }
            }
            copyArray(result, values);
        }

        private void process(int[] block)
        {
            int[] other = cloneArray(block);
            addPair(state, other);
            compress(other);
            for (int round = 1; round <= 10; ++round)
            {
                mix();
                addPair(state, roundKey);
                shift(state, false);
                shift(roundKey, true);
                if (round == 8)
                {
                    copyArray(block, other);
                    addPair(state, other);
                    compress(other);
                }
                else
                {
                    addPair(state, roundKey);
                }
                for (int i = 0; i < 32; ++i)
                {
                    if (roundKey[i] == 0 && (key[i] & 1) == 0)
                        roundKey[i] = 2;
                    else if ((roundKey[i] & 1) != (key[i] & 1))
                        roundKey[i] = (roundKey[i] - 1) & 255;
                }
                if (round == 9)
                {
                    copyArray(block, other);
                    addPair(state, other);
                    compress(other);
                }
            }
        }

        private void absorb()
        {
            int carry = 0;
            for (int i = 31; i >= 0; --i)
            {
                int added = checksum[i] + pending[i] + carry;
                checksum[i] = added & 255;
                carry = added >> 8;
            }
            if (seeded)
                process(pending);
            else
            {
                copyArray(pending, state);
                seeded = true;
            }
            pendingLength = 0;
        }

        private void addLength(int length)
        {
            long carry = (long)length * 8;
            for (int i = 31; i >= 0 && carry != 0; --i)
            {
                carry += bitLength[i];
                bitLength[i] = (int)(carry & 255);
                carry >>= 8;
            }
        }

        private void append(byte value)
        {
            pending[pendingLength++] = value & 255;
            if (pendingLength == 32)
                absorb();
        }

        private void finish()
        {
            if (pendingLength != 0)
            {
                for (int i = pendingLength; i < 32; ++i)
                    pending[i] = 0;
                absorb();
            }
            if (seeded)
                process(bitLength);
            else
                copyArray(bitLength, state);
            process(checksum);
        }

    }
}
