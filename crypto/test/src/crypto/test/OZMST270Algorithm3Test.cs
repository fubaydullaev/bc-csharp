using System;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMST270Algorithm3Test
    {
        [Test]
        public void TestMacWidths()
        {
            int[] bits = {1,7,8,9,16,24,31,32};
            string[] tags = {"01","6b","d7","ae01","25d7","3025d7","0d98926b","1a3025d7"};
            byte[] key = Hex.Decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            byte[] message = Hex.Decode("1032547698badcfe112233445566778899");
            for (int i = 0; i < bits.Length; ++i)
            {
                var mac = new OzMSt270Algorithm3Mac(bits[i]);
                mac.Init(new ParametersWithSBox(new KeyParameter(key), Gost28147Engine.GetSBox("E-TEST")));
                mac.BlockUpdate(message, 0, message.Length);
                byte[] tag = new byte[mac.GetMacSize()];
                Assert.Throws<OutputLengthException>(() => mac.DoFinal(new byte[tag.Length - 1], 0));
                mac.DoFinal(tag, 0);
                Assert.AreEqual(tags[i], Hex.ToHexString(tag));
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                mac.BlockUpdate(message.AsSpan()); mac.DoFinal(tag.AsSpan());
                Assert.AreEqual(tags[i], Hex.ToHexString(tag));
#endif
            }
            Assert.Throws<ArgumentException>(() => new OzMSt270Algorithm3Mac(0));
            Assert.Throws<ArgumentException>(() => new OzMSt270Algorithm3Mac(33));
        }

        [Test]
        public void TestGammaExactEndAroundCarry()
        {
            byte[] key = Hex.Decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            var p = new ParametersWithSBox(new KeyParameter(key), Gost28147Engine.GetSBox("E-TEST"));
            var block = new OzMSt270Algorithm3Engine();
            byte[] iv = new byte[8], expected = new byte[8], actual = new byte[8];
            block.Init(false, p);
            block.ProcessBlock(Hex.Decode("fffefefefcfefefe"), 0, iv, 0);
            block.Init(true, p);
            block.ProcessBlock(Hex.Decode("0000000001000000"), 0, expected, 0);
            var gamma = new GOfbBlockCipher(new OzMSt270Algorithm3Engine());
            gamma.Init(true, new ParametersWithIV(p, iv));
            gamma.ProcessBlock(new byte[8], 0, actual, 0);
            Assert.AreEqual(expected, actual);
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            gamma.Init(true, new ParametersWithIV(p, iv));
            gamma.ProcessBlock(new byte[8].AsSpan(), actual.AsSpan());
            Assert.AreEqual(expected, actual);
#endif
        }

        [Test]
        public void TestAlgorithm2AesVariants()
        {
            // O'zMSt 270 section 6. NIST SP 800-38A F.1 known-answer vectors.
            string[] keys = { "2b7e151628aed2a6abf7158809cf4f3c", "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4" };
            string[] expected = { "3ad77bb40d7a3660a89ecaf32466ef97", "bd334f1d6e45f25ff712a214571fa5cc", "f3eed1bdb5d2a03c064b5a7e3db181f8" };
            byte[] plain = Hex.Decode("6bc1bee22e409f96e93d7e117393172a");
            for (int i = 0; i < keys.Length; ++i)
            {
                var cipher = new AesEngine();
                var key = new KeyParameter(Hex.Decode(keys[i]));
                byte[] encrypted = new byte[16], recovered = new byte[16];
                cipher.Init(true, key);
                cipher.ProcessBlock(plain, 0, encrypted, 0);
                Assert.AreEqual(expected[i], Hex.ToHexString(encrypted));
                cipher.Init(false, key);
                cipher.ProcessBlock(encrypted, 0, recovered, 0);
                Assert.AreEqual(plain, recovered);
            }
        }

        [Test]
        public void TestExplicitSBoxBlockCipher()
        {
            byte[] key = Hex.Decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            byte[] plain = Hex.Decode("1032547698badcfe");
            byte[] sBox = Gost28147Engine.GetSBox("E-TEST");
            var parameters = new ParametersWithSBox(new KeyParameter(key), sBox);

            var cipher = new OzMSt270Algorithm3Engine();
            Assert.AreEqual("OZMST270-ALG3", cipher.AlgorithmName);
            byte[] encrypted = new byte[8];
            cipher.Init(true, parameters);
            cipher.ProcessBlock(plain, 0, encrypted, 0);
            // Independently calculated from the 32-round 270:2024 schedule.
            // E-TEST is only an explicit sample table, not the O'zMSt test OID.
            Assert.AreEqual("51613f881b9c196f", Hex.ToHexString(encrypted));

            byte[] decrypted = new byte[8];
            cipher.Init(false, parameters);
            cipher.ProcessBlock(encrypted, 0, decrypted, 0);
            Assert.AreEqual(plain, decrypted);
        }

        [Test]
        public void TestMissingAndInvalidSBoxRejected()
        {
            byte[] key = new byte[32];
            var cipher = new OzMSt270Algorithm3Engine();
            Assert.Throws<ArgumentException>(() => cipher.Init(true, new KeyParameter(key)));

            byte[] sBox = Gost28147Engine.GetSBox("E-TEST");
            sBox[0] = 16;
            Assert.Throws<ArgumentException>(() =>
                cipher.Init(true, new ParametersWithSBox(new KeyParameter(key), sBox)));
        }

        [Test]
        public void TestGammaAndFeedbackModes()
        {
            byte[] key = Hex.Decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            byte[] iv = Hex.Decode("0123456789abcdef");
            byte[] plain = Hex.Decode("1032547698badcfe112233445566778899");
            var parameters = new ParametersWithIV(
                new ParametersWithSBox(new KeyParameter(key), Gost28147Engine.GetSBox("E-TEST")), iv);
            var gamma = new BufferedBlockCipher(new GOfbBlockCipher(new OzMSt270Algorithm3Engine()));
            gamma.Init(true, parameters);
            byte[] encrypted = gamma.DoFinal(plain);
            Assert.AreEqual("c00b2a42706d520390cd9699087c320b5c", Hex.ToHexString(encrypted));
            gamma.Init(false, parameters);
            Assert.AreEqual(plain, gamma.DoFinal(encrypted));

            var feedback = new BufferedBlockCipher(new CfbBlockCipher(new OzMSt270Algorithm3Engine(), 64));
            feedback.Init(true, parameters);
            encrypted = feedback.DoFinal(plain);
            Assert.AreEqual("caf70a43ddace16023eb246fe3b7c82e46", Hex.ToHexString(encrypted));
            feedback.Init(false, parameters);
            Assert.AreEqual(plain, feedback.DoFinal(encrypted));
        }
        [Test]
        public void TestImitationTag()
        {
            byte[] key = Hex.Decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            byte[] message = Hex.Decode("1032547698badcfe112233445566778899");
            var mac = new OzMSt270Algorithm3Mac();
            mac.Init(new ParametersWithSBox(new KeyParameter(key),
                Gost28147Engine.GetSBox("E-TEST")));
            mac.BlockUpdate(message, 0, 5);
            mac.BlockUpdate(message, 5, message.Length - 5);
            byte[] tag = new byte[mac.GetMacSize()];
            mac.DoFinal(tag, 0);
            Assert.AreEqual("1a3025d7", Hex.ToHexString(tag));
            mac.BlockUpdate(message, 0, 8);
            Assert.Throws<DataLengthException>(() => mac.DoFinal(tag, 0));
            mac.Update(message[8]);
            Assert.AreEqual(4, mac.DoFinal(tag, 0));
        }}
}
