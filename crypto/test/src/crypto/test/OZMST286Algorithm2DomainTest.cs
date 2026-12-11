// SPDX-License-Identifier: MIT
using System;
using NUnit.Framework;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMST286Algorithm2DomainTest
    {
        // Derived mathematical fixtures, not official vectors or Ozmst OID assignments.
        // Common LF corpus SHA-256: ffd78ec2e08976dee73f6ae55da00b9cb05349b926cdc2f4b29da14742862a49
        private static readonly string[][] Domains = {
            new[] { "ANNEX-B", "1", "8000000000000000000000000000000000000000000000000000000000000431", "0000000000000000000000000000000000000000000000000000000000000007", "5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e", "8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "08e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8" },
            new[] { "COFACTOR4-TEST", "1", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97", "c2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335", "295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513", "400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67", "0000000000000000000000000000000000000000000000000000000000000004", "91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28", "32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c" },
            new[] { "FIELD255-TEST", "0", "63000000000000000000000000014fb23000000000000000000000011c934985", "1e1f58d0fac687d6343eb1a1f58d75d09397829cbc14e5e0a72f0539cec00cdc", "3514e5e0a72f05397829cbc14e5ebe711d0fac687d6343eb1a1f58d1935bcbbf", "63000000000000000000000000014fb23000000000000000000000011c93497f", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000004", "0ce0ae9a7c1f59c445a5241dc67a815be0993eb61e0950e9816f709c4c8cddae" },
            new[] { "ANOMALOUS-TEST", "0", "b0000000000000000000000000000b5ac00000000000000000000000002ee1b3", "0cbc14e5e0a72f05397829cbc14e5edcc5397829cbc14e5e0a72f0539786011f", "087d6343eb1a1f58d0fac687d6343f3dd8d0fac687d6343eb1a1f58d0faeab6a", "b0000000000000000000000000000b5ac00000000000000000000000002ee1b3", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000003", "30a85def3dc4614f1f05beb2d35a89932b9032f2c288d3b4d3f75bbbd32a9472" },
            new[] { "EMBEDDING2-TEST", "0", "c0000000000000000000000000000000000000000000000000000000000272e9", "c0000000000000000000000000000000000000000000000000000000000272c6", "c000000000000000000000000000000000000000000000000000000000027287", "6000000000000000000000000000000000000000000000000000000000013975", "0000000000000000000000000000000000000000000000000000000000000002", "92b333333333333333333333333333333333333333333333333333333335122e", "7322051614d6c338412500f2dba46d95c17a6e7ef477397ea4f0f5431b17e1ee" },
            new[] { "J1728-TEST", "0", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffde7d", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000000", "7fffffffffffffffffffffffffffffffd475630c91f77dee07dc1f8a02048a8d", "0000000000000000000000000000000000000000000000000000000000000002", "df07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c01d6", "3cc0e52200481ffc0269a50d49e5f6b523a21ba0ee0c3b15d25d976c45f2c2b9" },
            new[] { "J0-SECP256K1-TEST", "0", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000007", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", "0000000000000000000000000000000000000000000000000000000000000001", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8" },
        };
        private static readonly byte[] Message = { 1, 2, 3 };

        private static ECDomainParameters Domain(int index, bool curveOrder, BigInteger cofactor)
        {
            string[] row=Domains[index];BigInteger[] v=new BigInteger[7];
            for(int i=0;i<7;++i) v[i]=new BigInteger(row[i+2],16);
            ECCurve curve=curveOrder ? new FpCurve(v[0],v[1],v[2],v[3],v[4]) : new FpCurve(v[0],v[1],v[2]);
            return new ECDomainParameters(curve,curve.CreatePoint(v[5],v[6]),v[3],cofactor);
        }
        private static ECDomainParameters Domain(int index) => Domain(index,true,new BigInteger(Domains[index][6],16));
        private static ECPrivateKeyParameters PrivateKey(ECDomainParameters domain) => new ECPrivateKeyParameters(BigInteger.One,domain);
        private static ECPublicKeyParameters PublicKey(ECDomainParameters domain) => new ECPublicKeyParameters(domain.G,domain);
        private static void Reject(OzMSt286Algorithm2Signer signer,bool signing,ICipherParameters key) =>
            Assert.Throws<ArgumentException>(()=>signer.Init(signing,key));
        private static void Inactive(OzMSt286Algorithm2Signer signer)
        {
            Assert.Throws<InvalidOperationException>(()=>{var ignored=signer.Order;});
            Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature(new byte[0]));
            Assert.Throws<InvalidOperationException>(()=>signer.VerifySignature(new byte[0],BigInteger.One,BigInteger.One));
        }
        private static void RoundTrip(ECDomainParameters domain)
        {
            var signer=new OzMSt286Algorithm2Signer();
            signer.Init(true,new ParametersWithRandom(PrivateKey(domain)));
            BigInteger[] signature=signer.GenerateSignature(Message);
            signer.Init(false,new ParametersWithRandom(PublicKey(domain)));
            Assert.IsTrue(signer.VerifySignature(Message,signature[0],signature[1]));
            Assert.IsFalse(signer.VerifySignature(new byte[]{4},signature[0],signature[1]));
        }

        // Public deterministic scalars only: these are rejection-path regressions.
        private sealed class NonceSequence : SecureRandom
        {
            private readonly BigInteger[] values;
            internal int Calls;
            internal NonceSequence(params BigInteger[] values)
                : base((Org.BouncyCastle.Crypto.Prng.IRandomGenerator)null) { this.values=values; }
            public override void NextBytes(byte[] bytes)
            {
                if (Calls >= values.Length) throw new InvalidOperationException("test entropy exhausted");
                byte[] value=values[Calls++].ToByteArrayUnsigned();
                Array.Clear(bytes,0,bytes.Length);
                Array.Copy(value,0,bytes,bytes.Length-value.Length,value.Length);
            }
            public override void NextBytes(byte[] bytes,int start,int length)
            {
                byte[] value=new byte[length];NextBytes(value);Array.Copy(value,0,bytes,start,length);
            }
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            public override void NextBytes(Span<byte> bytes)
            {
                byte[] value=new byte[bytes.Length];NextBytes(value);value.AsSpan().CopyTo(bytes);
            }
#endif
        }

        [Test] public void Test286Algorithm2NonceRange()
        {
            for(int index=0;index<2;++index)
            {
                ECDomainParameters domain=Domain(index);
                var source=new NonceSequence(BigInteger.Zero,domain.N,domain.N.Add(BigInteger.One),BigInteger.One);
                var signer=new OzMSt286Algorithm2Signer();
                signer.Init(true,new ParametersWithRandom(PrivateKey(domain),source));
                BigInteger[] signature=signer.GenerateSignature(new byte[]{1});
                BigInteger expectedR=domain.G.Normalize().AffineXCoord.ToBigInteger().Mod(domain.N);
                Assert.AreEqual(expectedR,signature[0]);
                Assert.AreEqual(expectedR.Add(BigInteger.One).Mod(domain.N),signature[1]);
                Assert.AreEqual(4,source.Calls,"zero, q and q+1 must be rejected before scalar multiplication");
                signer.Init(false,PublicKey(domain));
                Assert.IsTrue(signer.VerifySignature(new byte[]{1},signature[0],signature[1]));
            }
        }

        [Test] public void Test286Algorithm2NonceFailureRecovery()
        {
            ECDomainParameters domain=Domain(0);
            var signer=new OzMSt286Algorithm2Signer();
            BigInteger[] zeros=new BigInteger[129];
            for(int i=0;i<zeros.Length;++i) zeros[i]=BigInteger.Zero;
            zeros[128]=BigInteger.One;
            var source=new NonceSequence(zeros);
            signer.Init(true,new ParametersWithRandom(PrivateKey(domain),source));
            Assert.AreEqual("OZMST nonce sampling retries exhausted",
                Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature(new byte[]{1})).Message);
            Assert.AreEqual(128,source.Calls);Inactive(signer);

            // A valid nonce that repeatedly gives s=0 must share the same budget.
            BigInteger r=domain.G.Normalize().AffineXCoord.ToBigInteger().Mod(domain.N);
            byte[] digest=domain.N.Subtract(r).ToByteArrayUnsigned();Array.Reverse(digest);
            BigInteger[] ones=new BigInteger[129];
            for(int i=0;i<ones.Length;++i) ones[i]=BigInteger.One;
            source=new NonceSequence(ones);
            signer.Init(true,new ParametersWithRandom(PrivateKey(domain),source));
            Assert.AreEqual("OZMST nonce sampling retries exhausted",
                Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature(digest)).Message);
            Assert.AreEqual(128,source.Calls);Inactive(signer);

            ISigner[] factories={OzMSt286Algorithm2Signer.CreateMessageSigner(Gost28147Engine.GetSBox("D-TEST")),
                SignerUtilities.GetSigner("OZMST286WITH285-ALG2-TEST")};
            foreach(ISigner factory in factories)
            {
                source=new NonceSequence(zeros);
                factory.Init(true,new ParametersWithRandom(PrivateKey(domain),source));
                factory.BlockUpdate(Message,0,Message.Length);
                Assert.Catch(()=>factory.GenerateSignature());Assert.AreEqual(128,source.Calls);
                NoMessageSignature(factory);
                factory.Init(true,new ParametersWithRandom(PrivateKey(domain),new NonceSequence(BigInteger.One)));
                factory.BlockUpdate(Message,0,Message.Length);byte[] signature=factory.GenerateSignature();
                factory.Init(false,PublicKey(domain));factory.BlockUpdate(Message,0,Message.Length);
                Assert.IsTrue(factory.VerifySignature(signature));
            }

            source=new NonceSequence();
            signer.Init(true,new ParametersWithRandom(PrivateKey(domain),source));
            Assert.AreEqual("test entropy exhausted",
                Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature(new byte[]{1})).Message);
            Inactive(signer);
            signer.Init(true,new ParametersWithRandom(PrivateKey(domain),new NonceSequence(BigInteger.One,BigInteger.One)));
            for(int i=0;i<2;++i)
            {
                BigInteger[] signature=signer.GenerateSignature(new byte[]{1});
                var verifier=new OzMSt286Algorithm2Signer();verifier.Init(false,PublicKey(domain));
                Assert.IsTrue(verifier.VerifySignature(new byte[]{1},signature[0],signature[1]));
            }
        }

        [Test] public void Test286Algorithm2DomainMatrix()
        {
            for(int i=0;i<Domains.Length;++i)
            {
                ECDomainParameters domain=Domain(i);
                Assert.IsTrue(domain.G.IsValid());Assert.IsTrue(domain.G.Multiply(domain.N).IsInfinity);
                if(i<2) RoundTrip(domain);
                else
                {
                    var signer=new OzMSt286Algorithm2Signer();
                    Reject(signer,true,PrivateKey(domain));Inactive(signer);
                    Reject(signer,false,PublicKey(domain));Inactive(signer);
                }
                // Preserve existing generic signer initialization behavior.
                new ECGost3410Signer().Init(true,PrivateKey(domain));
            }
        }

        [Test] public void Test286Algorithm2FailedInitRecovery()
        {
            ECDomainParameters good=Domain(0);
            ICipherParameters[] bad={null,new KeyParameter(new byte[32]),PrivateKey(Domain(2)),PublicKey(good)};
            var signer=new OzMSt286Algorithm2Signer();Inactive(signer);
            foreach(ICipherParameters key in bad)
            {
                signer.Init(true,PrivateKey(good));Reject(signer,true,key);Inactive(signer);
                signer.Init(true,PrivateKey(good));BigInteger[] signature=signer.GenerateSignature(new byte[0]);
                signer.Init(false,PublicKey(good));Assert.IsTrue(signer.VerifySignature(new byte[0],signature[0],signature[1]));
                Reject(signer,false,PrivateKey(good));Inactive(signer);
            }
            RoundTrip(good);
        }

        [Test] public void Test286Algorithm2SubgroupAndOptionalCofactor()
        {
            RoundTrip(Domain(0,true,null));RoundTrip(Domain(1,true,null));
            Reject(new OzMSt286Algorithm2Signer(),true,PrivateKey(Domain(1,true,BigInteger.One)));
            ECDomainParameters domain=Domain(1,false,BigInteger.ValueOf(4));
            ECPoint outside=domain.Curve.CreatePoint(BigInteger.ValueOf(8),new BigInteger(
                "ed3581bec3a800b4e42f823268b76d5802ff206853353b55a2b91452f2adfd07",16));
            Assert.IsTrue(outside.IsValid());Assert.IsFalse(outside.Multiply(domain.N).IsInfinity);
            Reject(new OzMSt286Algorithm2Signer(),false,new ECPublicKeyParameters(outside,domain));
            var badGenerator=new ECDomainParameters(domain.Curve,outside,domain.N,domain.H);
            Reject(new OzMSt286Algorithm2Signer(),true,PrivateKey(badGenerator));
        }

        private static void NoMessageSignature(ISigner signer)
        {
            try {signer.GenerateSignature();Assert.Fail("message factory retained signing key");}
            catch(InvalidOperationException) { }
            catch(SignatureException) { }
        }
        [Test] public void Test286Algorithm2MessageFactoryState()
        {
            ECDomainParameters good=Domain(1);
            ISigner[] factories={OzMSt286Algorithm2Signer.CreateMessageSigner(Gost28147Engine.GetSBox("D-TEST")),
                SignerUtilities.GetSigner("OZMST286WITH285-ALG2-TEST")};
            for(int factory=0;factory<factories.Length;++factory)
            {
                ISigner signer=factories[factory];
                signer.Init(true,PrivateKey(good));signer.BlockUpdate(Message,0,Message.Length);byte[] signature=signer.GenerateSignature();
                BigInteger[] rs=factory==0 ? PlainDsaEncoding.Instance.Decode(good.N,signature) : new[]{
                    new BigInteger(1,signature,32,32),new BigInteger(1,signature,0,32)};
                var digest=new OzMSt285Algorithm2Digest(Gost28147Engine.GetSBox("D-TEST"));
                digest.BlockUpdate(Message,0,Message.Length);byte[] hash=new byte[32];digest.DoFinal(hash,0);
                var raw=new OzMSt286Algorithm2Signer();raw.Init(false,PublicKey(good));
                Assert.IsTrue(raw.VerifySignature(hash,rs[0],rs[1]));
                ICipherParameters[] bad={null,new KeyParameter(new byte[32]),PrivateKey(Domain(2)),PublicKey(good)};
                foreach(ICipherParameters key in bad)
                {
                    signer.Init(true,PrivateKey(good));signer.BlockUpdate(Message,0,Message.Length);
                    Assert.Throws<ArgumentException>(()=>signer.Init(true,key));NoMessageSignature(signer);
                    signer.Init(false,PublicKey(good));signer.BlockUpdate(Message,0,Message.Length);
                    Assert.IsTrue(signer.VerifySignature(signature));
                }
                for(int i=2;i<Domains.Length;++i)
                {
                    ECDomainParameters forbidden=Domain(i);
                    Assert.Throws<ArgumentException>(()=>signer.Init(true,PrivateKey(forbidden)));NoMessageSignature(signer);
                    Assert.Throws<ArgumentException>(()=>signer.Init(false,PublicKey(forbidden)));
                    try {Assert.IsFalse(signer.VerifySignature(signature));} catch(InvalidOperationException) { }
                }
            }
        }
    }
}
