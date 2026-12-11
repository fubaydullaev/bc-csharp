using System;
using System.Text;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMST285Algorithm1Test
    {
        // Annex A-compatible interpretation. Seven out-of-range printed table
        // entries use decimal 10..15, as confirmed by the worked-example states.
        private static byte[] Table()
        {
            return new byte[] {
            5, 13, 6, 11, 1, 10, 15, 8, 0, 4, 7, 9, 2, 12, 3, 14,
            8, 7, 2, 14, 15, 3, 11, 6, 1, 12, 13, 10, 5, 4, 9, 0,
            14, 2, 13, 4, 12, 7, 1, 11, 6, 9, 0, 5, 3, 10, 8, 15,
            0, 14, 9, 12, 3, 13, 7, 4, 15, 6, 5, 1, 11, 2, 10, 8,
            3, 10, 7, 2, 4, 12, 9, 1, 14, 13, 15, 8, 0, 5, 11, 6,
            2, 3, 1, 8, 0, 14, 5, 9, 12, 11, 6, 7, 10, 15, 13, 4,
            10, 4, 14, 15, 9, 5, 8, 2, 11, 0, 1, 3, 12, 6, 7, 13,
            11, 9, 10, 1, 6, 4, 13, 15, 3, 5, 14, 0, 8, 7, 2, 12,
            1, 0, 3, 7, 13, 11, 10, 12, 9, 14, 4, 6, 15, 8, 5, 2,
            4, 8, 11, 9, 14, 6, 2, 5, 10, 3, 12, 15, 7, 13, 0, 1,
            9, 12, 15, 0, 2, 1, 14, 10, 5, 8, 11, 13, 4, 3, 6, 7,
            6, 11, 8, 13, 7, 9, 0, 3, 4, 15, 10, 2, 14, 1, 12, 5,
            15, 1, 0, 5, 10, 8, 3, 7, 13, 2, 9, 12, 6, 14, 4, 11,
            12, 5, 4, 10, 11, 2, 6, 13, 8, 7, 3, 14, 1, 0, 15, 9,
            7, 15, 12, 6, 5, 0, 4, 14, 2, 10, 8, 11, 13, 9, 1, 3,
            13, 6, 5, 3, 8, 15, 12, 0, 7, 1, 2, 4, 9, 11, 14, 10
            };
        }

        private static byte[] Key() =>
            Hex.Decode("c86ed4b2756df1cd6b6eca81d441809221ab81bba0c7c15044be8feb934f95a2");

        private static byte[] Message() => Encoding.ASCII.GetBytes(
            "funksiyaxeshirovaniyainformasionnayatexnologiyakriptograficheska");

        [Test]
        public void TestWorkedExampleAndBoundaries()
        {
            int[] lengths = { 0, 1, 31, 32, 33, 63, 64 };
            // Only the full 64-byte result is published. Other results compare
            // against the independently compiled C implementation.
            string[] expected = {
                "d14b18bf8c62b00af90c47e9e6dc64a52fd578179329e35cebb57bb5e8c35a69",
                "fc32fd456d1c890e4402eaab53fd2b940785908879ef1d425c48aacd0f28d477",
                "07b87279937192911222294833b503f614ac0321d4dca50cd58eeaa1a2e37425",
                "21da1cd87f77277e4538929fa90dce72f5a113f33fcdf139f7395f8d610c1758",
                "b22ad9471261d096db0fcbc95b5a12cef9c9cd04b8d0f40dda6e2ed4367ade60",
                "87acf00a447f86cb340e98534e1c3e8ee6bd0394e7f246f84285f49d9b3a329a",
                "55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6"
            };
            var digest = new OzMSt285Algorithm1Digest(Key(), Table());
            byte[] input = Message(), output = new byte[32];
            for (int i = 0; i < lengths.Length; ++i)
            {
                digest.BlockUpdate(input, 0, lengths[i]);
                digest.DoFinal(output, 0);
                Assert.AreEqual(expected[i], Hex.ToHexString(output));
                for (int j = 0; j < lengths[i]; ++j)
                    digest.Update(input[j]);
                digest.DoFinal(output, 0);
                Assert.AreEqual(expected[i], Hex.ToHexString(output));
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                digest.BlockUpdate(input.AsSpan(0, lengths[i]));
                digest.DoFinal(output.AsSpan());
                Assert.AreEqual(expected[i], Hex.ToHexString(output));
#endif
            }
        }

        [Test]
        public void TestCopyAndFailedFinal()
        {
            byte[] key = Key(), table = Table(), input = Message();
            var digest = new OzMSt285Algorithm1Digest(key, table);
            key[0] ^= 2;
            table[0] ^= 1;
            digest.BlockUpdate(input, 0, 17);
            var copy = (OzMSt285Algorithm1Digest)digest.Copy();
            digest.BlockUpdate(input, 17, input.Length - 17);
            Assert.Throws<OutputLengthException>(() => digest.DoFinal(new byte[31], 0));
            byte[] result = new byte[32], copied = new byte[32];
            digest.DoFinal(result, 0);
            copy.BlockUpdate(input, 17, input.Length - 17);
            copy.DoFinal(copied, 0);
            Assert.AreEqual(result, copied);
            Assert.AreEqual("55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6", Hex.ToHexString(result));
            digest.BlockUpdate(input, 0, 3);
            digest.Reset(copy);
            digest.BlockUpdate(input, 0, input.Length);
            digest.DoFinal(copied, 0);
            Assert.AreEqual(result, copied);
        }

        [Test]
        public void TestParameters()
        {
            byte[] badKey = Key();
            badKey[0] |= 1;
            Assert.Throws<ArgumentException>(() => new OzMSt285Algorithm1Digest(badKey, Table()));
            byte[] badTable = Table();
            badTable[0] = 16;
            Assert.Throws<ArgumentException>(() => new OzMSt285Algorithm1Digest(Key(), badTable));
            Assert.Throws<ArgumentException>(() => new OzMSt285Algorithm1Digest(new byte[31], Table()));
            Assert.Throws<ArgumentException>(() => new OzMSt285Algorithm1Digest(Key(), new byte[255]));
        }
    }
}
