using System;
using System.IO;
using NUnit.Framework;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMST286Algorithm1Test
    {
        private static readonly BigInteger P = H("1f84f3905b873c8b305375882f2ef26b346efd236f20c76070ae1fb02ef773cd37df3aa46463a97fadfe7672d53c6c53897c6d7a2c4255b5aa470aa3d0cd50fa5392d064bbfb6d7cefb765b3266d264e3df1811c651a0e344957c154037048e5b24d9b9b67d684573ea08a242699c47a49df55fd77b0da4b449b37806cedbf23");
        private static readonly BigInteger Q = H("a071c130a16485b29f52b17b952d1f590d758e62365494053bd0c1e71ee73011");
        private static readonly BigInteger Parameter = H("4868cd715a93c7494d08cc52815319d803c020064556d158dd7847984fcad551");
        private static readonly BigInteger G = H("17b2927e70164ca06026c34c6a93db2b6dfa0c90c981867dae4f88e058d8ddd5e03fa615f1c667ccdb79641b0e4177499cfbe4393cb0efc15994dd50b70a67ddc8cfa6dd2c9ad3cc844e90a9be39679dc86efaaa21bf149f48916c4dbc3c8e7334b01c2636617e30a299ba8c4544b6c7db895042cd7a04f7e8d6d20289c83958");
        private static readonly BigInteger X = H("3bb7bdf9acfbeccbbf5ade1249b0b5a36f59e88c146c14fe1fd4b6919d81e31");
        private static readonly BigInteger U = H("1f4cecd0426ead56109d0ff23a68211c8c241fb18d860c0169dde217060fce0");
        private static readonly BigInteger Y = H("109a0b84c75440b94869dccf7958068037378457cdd61f27b637a6c88d23beca20fc8a2045e689392e1f89c2e419c29b8d8c4d7f8d3b69395d8cc3dd991f1fcb4d902b16660287b8f73cbbccb7394e10c2bd81e1e4a232d980f071158a38fe9336e88e56e74e2c67bfb7d139aaa9a5be3e4f4841468e4c1b546696a879e52de3");
        private static readonly BigInteger Z = H("5d0a9b8c8343f0c2e157587aa51b1227b840250d0defafb250f5c7fc9be4cf2b46c82ab008cadaa87e2c39f833301cfa74a5110be0e643baca593dab0f0db1ca1d0d5b9d3b536a304d158dc4d48f5aa5a1b2b6e79d896fd3a918762d103243d6f5dce88c75e91902f45505d4dbe2085302d23df3ce2169324228ab395549496");
        private static readonly BigInteger M = H("a246751d42fb22cb23f260bb77100c48e664c7438ee13b35b1496057a3d5de3e");
        private static readonly BigInteger K = H("f498d14ede9281e0db9f367955b720eb57853ddc6de5c4f7adbe1486be6cc1dd");
        private static readonly BigInteger R = H("2b78afe53bb1acf3be4b8834441aec56e4f94d03c529b5b1bdd43a7dde7bcb836cd530bd97f2a86f1ae93524a5046f908b131987e8afffb7e655cb72c6eaf4fce5086c698a38a3334ef919801ef81f7c1ae82248774374e34a96253b8902318715cd4810a8e863040241e3a831d9f8a9f527ee184f8367b35f1e251961c8d12");
        private static readonly BigInteger S = H("521d61e03f67f32aec5909f53c789b3e334dd12eb258d5945b5267f0fd0f1c71");
        private static BigInteger H(string s) => new BigInteger(s,16);
        private static BigInteger B(long n) => BigInteger.ValueOf(n);
        private static OzMSt286Algorithm1Signer Signer() => new OzMSt286Algorithm1Signer(P,Q,Parameter,G);
        private sealed class Hash : OzMSt286Algorithm1Signer.IIntegerHash
        {
            private readonly Func<BigInteger,BigInteger> function;
            public Hash(Func<BigInteger,BigInteger> function) { this.function=function; }
            public BigInteger Calculate(BigInteger integer) => function(integer);
        }

        [Test] public void TestAnnexA()
        {
            var signer=Signer();
            Assert.AreEqual(new[]{Y,Z},signer.GeneratePublicKey(X,U));
            Assert.AreEqual(new[]{R,S},signer.GenerateSignatureWithNonce(M,X,U,K,null));
            Assert.IsTrue(signer.VerifySignature(M,new[]{Y,Z},new[]{R,S},null));
        }

        [Test] public void TestIndependentReferenceCorpus()
        {
            using (var stream=SimpleTest.GetTestDataAsStream("ozmst.ozmst286-alg1.vec"))
            {
                Assert.NotNull(stream,"Missing required independent reference corpus");
                using (var reader=new StreamReader(stream))
                {
                    string line;int count=0;OzMSt286Algorithm1Signer signer=null;
                    while ((line=reader.ReadLine())!=null)
                    {
                        if (line.StartsWith("#")) continue;
                        string[] f=line.Split('|');
                        if (f[0]=="D")
                        {
                            Assert.AreEqual(5,f.Length);Assert.IsNull(signer);
                            signer=new OzMSt286Algorithm1Signer(H(f[1]),H(f[2]),H(f[3]),H(f[4]));
                            continue;
                        }
                        Assert.AreEqual("V",f[0]);Assert.AreEqual(11,f.Length);Assert.NotNull(signer);
                        BigInteger m=H(f[1]),x=H(f[2]),u=H(f[3]),k=H(f[4]);
                        BigInteger control=f[5]=="-"?null:H(f[5]);
                        var pub=new[]{H(f[6]),H(f[7])};
                        var expected=control==null?new[]{H(f[8]),H(f[9])}:new[]{H(f[8]),H(f[9]),H(f[10])};
                        Assert.AreEqual(pub,signer.GeneratePublicKey(x,u));
                        Assert.AreEqual(expected,signer.GenerateSignatureWithNonce(m,x,u,k,control));
                        Assert.IsTrue(signer.VerifySignature(m,pub,expected,control));
                        Assert.IsFalse(signer.VerifySignature(m.Xor(BigInteger.One),pub,expected,control));
                        var altered=(BigInteger[])expected.Clone();altered[1]=altered[1].Add(BigInteger.One).Mod(Q);
                        Assert.IsFalse(signer.VerifySignature(m,pub,altered,control));
                        if (control!=null)
                        {
                            altered=(BigInteger[])expected.Clone();altered[2]=altered[2].Add(BigInteger.One).Mod(P);
                            Assert.IsFalse(signer.VerifySignature(m,pub,altered,control));
                        }
                        ++count;
                    }
                    Assert.AreEqual(40,count);
                }
            }
        }

        [Test] public void TestHashZeroAndExactInput()
        {
            int calls=0;
            var signature=Signer().GenerateSignature(M,X,U,new Hash(integer=>{
                BigInteger c=X.Add(B(calls*2));
                Assert.AreEqual(M.Add(BigInteger.One.Add(M.Multiply(Parameter)).Multiply(c)),integer);
                return calls++==0?BigInteger.Zero:K;
            }),null,2);
            Assert.AreEqual(new[]{R,S},signature);Assert.AreEqual(2,calls);
        }

        [Test] public void TestAllRetryBranchesAndWrap()
        {
            var signer=new OzMSt286Algorithm1Signer(B(23),B(11),B(2),B(4));
            int[][] cases={new[]{0,2,1,3,3},new[]{0,2,1,9,3},new[]{0,5,1,1,2},new[]{4,2,1,1,2},new[]{0,2,22,1,1}};
            foreach (int[] row in cases)
            {
                int calls=0;
                var sig=signer.GenerateSignature(B(row[0]),B(row[1]),BigInteger.One,new Hash(integer=>{++calls;return B(row[2]);}),B(row[3]),10);
                Assert.AreEqual(signer.GenerateSignatureWithNonce(B(row[0]),B(row[1]),BigInteger.One,B(row[4]),B(row[3])),sig);
                Assert.IsTrue(signer.VerifySignature(B(row[0]),signer.GeneratePublicKey(B(row[1]),BigInteger.One),sig,B(row[3])));
                Assert.AreEqual(1,calls);
            }
            Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature(B(0),B(2),B(1),new Hash(_=>B(1)),B(3),1));
        }

        [Test] public void TestMalformedAndBounds()
        {
            var signer=Signer();var pub=new[]{Y,Z};
            BigInteger[][] invalid={null,new BigInteger[0],new[]{R},new[]{BigInteger.Zero,S},new[]{R,BigInteger.Zero},
                new[]{P,S},new[]{R,Q},new[]{R.Add(P),S},new[]{R,S.Add(Q)},new[]{null,S},new[]{R,null}};
            foreach(var sig in invalid) Assert.IsFalse(signer.VerifySignature(M,pub,sig,null));
            foreach(var key in new BigInteger[][]{null,new BigInteger[0],new[]{Y},new[]{BigInteger.Zero,Z},new[]{Y,P},new[]{null,Z}})
                Assert.IsFalse(signer.VerifySignature(M,key,new[]{R,S},null));
            foreach(var bad in new[]{BigInteger.ValueOf(-1),BigInteger.One.ShiftLeft(256)})
                Assert.IsFalse(signer.VerifySignature(bad,pub,new[]{R,S},null));
            foreach(var bad in new[]{null,BigInteger.ValueOf(-1),BigInteger.One.ShiftLeft(256)})
                Assert.Throws<ArgumentException>(()=>signer.GenerateSignature(M,X,U,new Hash(_=>bad),null,2));
            Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature(M,X,U,new Hash(_=>BigInteger.Zero),null,2));
            foreach(var nonce in new[]{null,BigInteger.Zero,P})
                Assert.Throws<ArgumentException>(()=>signer.GenerateSignatureWithNonce(M,X,U,nonce,null));
            foreach(var control in new[]{BigInteger.Zero,Q})
            {
                Assert.Throws<ArgumentException>(()=>signer.GenerateSignatureWithNonce(M,X,U,K,control));
                Assert.IsFalse(signer.VerifySignature(M,pub,new[]{R,S,BigInteger.One},control));
            }
        }
    }
}
