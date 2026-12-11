using System;
using System.Text;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.UZ;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMSTAlgorithmsTest
    {
        [Test]
        public void Test285Algorithm2EmptyInputAndCopies()
        {
            // Derived fixture checked against ozmstprov and Botan, not an official vector.
            const string expected = "891d358a84c6033cf17bac82d77bb5d6791695a08ffce3768d39fbcacf8b29bd";
            var digest = new OzMSt285Algorithm2Digest(Gost28147Engine.GetSBox("D-TEST"));
            var copy = (OzMSt285Algorithm2Digest)digest.Copy();
            Assert.AreEqual(expected, Hex.ToHexString(DigestUtilities.DoFinal(copy)));
            Assert.AreEqual(expected, Hex.ToHexString(DigestUtilities.DoFinal(digest)));
            digest.Update(1);
            digest.Reset(copy);
            Assert.AreEqual(expected, Hex.ToHexString(DigestUtilities.DoFinal(digest)));
            Assert.AreEqual(expected, Hex.ToHexString(DigestUtilities.DoFinal(
                DigestUtilities.GetDigest(UZObjectIdentifiers.OzMSt285Algorithm2ParamTest))));
            var legacy = new Gost3411Digest(Gost28147Engine.GetSBox("D-TEST"));
            Assert.AreEqual("ce85b99cc46752fffee35cab9a7b0278abb4c2d2055cff685af4912c49490f8d",
                Hex.ToHexString(DigestUtilities.DoFinal(legacy)));
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            byte[] output = new byte[32];
            digest.DoFinal(output.AsSpan());
            Assert.AreEqual(expected, Hex.ToHexString(output));
#endif
        }

        [Test]
        public void Test285Algorithm2ExplicitTable()
        {
            byte[] sBox = Gost28147Engine.GetSBox("D-TEST");
            byte[] message = Encoding.ASCII.GetBytes("This is message, length=32 bytes");
            var digest = new OzMSt285Algorithm2Digest(sBox);
            digest.BlockUpdate(message, 0, 17);
            digest.BlockUpdate(message, 17, message.Length - 17);
            Assert.AreEqual("b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa",
                Hex.ToHexString(DigestUtilities.DoFinal(digest)));

            sBox[0] = 16;
            Assert.Throws<ArgumentException>(() => new OzMSt285Algorithm2Digest(sBox));
            Assert.Throws<ArgumentException>(() => new OzMSt285Algorithm2Digest(new byte[127]));
        }

        // O'zMSt 285 algorithm 2, Annex C. The PDF prints the octets of the
        // message and digest in reverse order relative to these byte arrays.

        [Test]
        public void Test285Algorithm2PublishedVector()
        {
            byte[] message = Encoding.ASCII.GetBytes("This is message, length=32 bytes");
            const string expected = "b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa";

            byte[] digest = DigestUtilities.DoFinal(
                DigestUtilities.GetDigest(UZObjectIdentifiers.OzMSt285Algorithm2ParamTest), message);

            Assert.AreEqual(expected, Hex.ToHexString(digest));
            Assert.AreEqual(UZObjectIdentifiers.OzMSt285Algorithm2ParamTest,
                DigestUtilities.GetObjectIdentifier("OZMST285_TEST"));
        }


        [Test]
        public void Test285Algorithm2PublishedUnalignedVector()
        {
            byte[] message = Encoding.ASCII.GetBytes("Suppose the original message has length = 50 bytes");
            var digest = DigestUtilities.GetDigest(UZObjectIdentifiers.OzMSt285Algorithm2ParamTest);
            digest.BlockUpdate(message, 0, 17);
            digest.BlockUpdate(message, 17, message.Length - 17);

            Assert.AreEqual("471aba57a60a770d3a76130635c1fbea4ef14de51f78b4ae57dd893b62f55208",
                Hex.ToHexString(DigestUtilities.DoFinal(digest)));
        }

        [Test]
        public void Test286Algorithm2SignAndVerify()
        {
            // O'zMSt 286 algorithm 2, Annex B explicit test curve.
            BigInteger p = new BigInteger("8000000000000000000000000000000000000000000000000000000000000431", 16);
            BigInteger q = new BigInteger("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3", 16);
            FpCurve curve = new FpCurve(p, new BigInteger("7"),
                new BigInteger("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E", 16),
                q, BigInteger.One);
            ECPoint g = curve.CreatePoint(new BigInteger("2"),
                new BigInteger("8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", 16));
            ECDomainParameters domain = new ECDomainParameters(curve, g, q, BigInteger.One);
            BigInteger d = new BigInteger("7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28", 16);
            var privateKey = new ECPrivateKeyParameters("ECGOST3410", d, domain);
            var publicKey = new ECPublicKeyParameters("ECGOST3410", g.Multiply(d), domain);
            byte[] message = Encoding.ASCII.GetBytes("O'zMSt 286 algorithm 2 signature route");

            var signer = SignerUtilities.GetSigner(UZObjectIdentifiers.OzMSt286With285ParamTest);
            signer.Init(true, privateKey);
            signer.BlockUpdate(message, 0, message.Length);
            byte[] signature = signer.GenerateSignature();

            var verifier = SignerUtilities.GetSigner(UZObjectIdentifiers.OzMSt286With285ParamTest);
            verifier.Init(false, publicKey);
            verifier.BlockUpdate(message, 0, message.Length);
            Assert.IsTrue(verifier.VerifySignature(signature));
        }

        [Test]
        public void Test286Algorithm2SignatureOidLookup()
        {
            Assert.IsNotNull(SignerUtilities.GetSigner(UZObjectIdentifiers.OzMSt286With285ParamTest));
            Assert.AreEqual(UZObjectIdentifiers.OzMSt286With285ParamTest,
                SignerUtilities.GetObjectIdentifier("OZMST286WITH285-ALG2-TEST"));
        }

        [Test]
        public void Test286Algorithm2PublishedSignature()
        {
            // Annex B of the supplied 286-named standard document.
            BigInteger p = new BigInteger("8000000000000000000000000000000000000000000000000000000000000431", 16);
            BigInteger q = new BigInteger("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3", 16);
            FpCurve curve = new FpCurve(p, new BigInteger("7"),
                new BigInteger("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E", 16),
                q, BigInteger.One);
            ECDomainParameters domain = new ECDomainParameters(curve,
                curve.CreatePoint(new BigInteger("2"),
                    new BigInteger("8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", 16)),
                q, BigInteger.One);
            var publicKey = new ECPublicKeyParameters("ECGOST3410",
                curve.CreatePoint(
                    new BigInteger("7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B", 16),
                    new BigInteger("26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA", 16)),
                domain);
            byte[] hashLittleEndian = Hex.Decode(
                "2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5");
            Array.Reverse(hashLittleEndian);
            BigInteger r = new BigInteger(
                "41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493", 16);
            BigInteger s = new BigInteger(
                "1456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40", 16);

            var verifier = new ECGost3410Signer();
            verifier.Init(false, publicKey);
            Assert.IsTrue(verifier.VerifySignature(hashLittleEndian, r, s));
            Assert.IsFalse(verifier.VerifySignature(hashLittleEndian, r, s.Add(BigInteger.One)));
        }
        private static ECDomainParameters AnnexBDomain()
        {
            BigInteger p = new BigInteger("8000000000000000000000000000000000000000000000000000000000000431", 16);
            BigInteger q = new BigInteger("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3", 16);
            FpCurve curve = new FpCurve(p, new BigInteger("7"),
                new BigInteger("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E", 16),
                q, BigInteger.One);
            return new ECDomainParameters(curve,
                curve.CreatePoint(new BigInteger("2"),
                    new BigInteger("8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", 16)),
                q, BigInteger.One);
        }

        [Test]
        public void Test286Algorithm2ZeroDigestScalar()
        {
            ECDomainParameters domain = AnnexBDomain();
            BigInteger d = new BigInteger("7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28", 16);
            var privateKey = new ECPrivateKeyParameters("ECGOST3410", d, domain);
            var publicKey = new ECPublicKeyParameters("ECGOST3410", domain.G.Multiply(d), domain);
            byte[] zeroDigest = new byte[32];

            var signer = new OzMSt286Algorithm2Signer();
            signer.Init(true, privateKey);
            BigInteger[] signature = signer.GenerateSignature(zeroDigest);
            signer.Init(false, publicKey);
            Assert.IsTrue(signer.VerifySignature(zeroDigest, signature[0], signature[1]));
        }

        [Test]
        public void Test286ExplicitMessageSignature()
        {
            ECDomainParameters domain = AnnexBDomain();
            BigInteger d = new BigInteger("7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28", 16);
            var publicKey = new ECPublicKeyParameters("ECGOST3410", domain.G.Multiply(d), domain);
            byte[] message = Encoding.ASCII.GetBytes("This is message, length=32 bytes");
            byte[] sBox = Gost28147Engine.GetSBox("D-TEST");
            // Generated by OpenSSL with an explicit Annex C table and Annex B key.
            byte[] fixture = Hex.Decode("48072871f707b932375954267daa8a29f7f5c8eb42027380dac8268968e5cfc1"
                + "73cbe25f64b3e5692309eeae40a90a2c30f9e88f37ffabadb3f89c6e9a49637a");

            var signer = OzMSt286Algorithm2Signer.CreateMessageSigner(sBox);
            signer.Init(false, publicKey);
            signer.BlockUpdate(message, 0, message.Length);
            Assert.IsTrue(signer.VerifySignature(fixture));

            signer.Init(true, new ECPrivateKeyParameters("ECGOST3410", d, domain));
            signer.BlockUpdate(message, 0, 17);
            signer.BlockUpdate(message, 17, message.Length - 17);
            byte[] signature = signer.GenerateSignature();
            Assert.AreEqual(64, signature.Length);
            signer.Init(false, publicKey);
            signer.BlockUpdate(message, 0, message.Length);
            Assert.IsTrue(signer.VerifySignature(signature));

            byte first = sBox[0];
            sBox[0] = sBox[1];
            sBox[1] = first;
            var differentTable = OzMSt286Algorithm2Signer.CreateMessageSigner(sBox);
            differentTable.Init(false, publicKey);
            differentTable.BlockUpdate(message, 0, message.Length);
            Assert.IsFalse(differentTable.VerifySignature(fixture));
        }
    }
}
