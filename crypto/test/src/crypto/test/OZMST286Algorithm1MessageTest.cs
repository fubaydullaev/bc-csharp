using System;
using System.IO;
using System.Collections.Generic;
using NUnit.Framework;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto.Generators;
using GeneratorMode = Org.BouncyCastle.Crypto.Parameters.OzMSt286Algorithm1KeyGenerationParameters.GeneratorMode;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
using Encoding = Org.BouncyCastle.Crypto.Signers.OzMSt286Algorithm1MessageSigner.Encoding;
using InputMode = Org.BouncyCastle.Crypto.Signers.OzMSt286Algorithm1MessageSigner.InputMode;
namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMST286Algorithm1MessageTest
    {
        private OzMSt286Algorithm1Parameters domain;
        private byte[] table;
        private readonly List<string[]> rows=new List<string[]>();
        private static BigInteger H(string s) => new BigInteger(s,16);
        [OneTimeSetUp] public void Load()
        {
            using(var input=SimpleTest.GetTestDataAsStream("ozmst.ozmst286-alg1-be-java.vec"))
            {
                Assert.NotNull(input,"Required BE profile oracle");
                using(var reader=new StreamReader(input))
                {
                    string line;
                    while((line=reader.ReadLine())!=null)
                    {
                        if(line.StartsWith("# Explicit S-box: ")) { table=Hex.Decode(line.Substring(18));continue; }
                        if(line.StartsWith("#")) continue;
                        string[] f=line.Split('|');
                        if(f[0]=="D") { domain=new OzMSt286Algorithm1Parameters(H(f[1]),H(f[2]),H(f[3]),H(f[4]));continue; }
                        Assert.AreEqual("V",f[0]);Assert.AreEqual(11,f.Length);rows.Add(f);
                    }
                }
            }
            Assert.AreEqual(40,rows.Count);Assert.AreEqual(128,table.Length);
        }
        private OzMSt286Algorithm1PrivateKeyParameters Key(string[] row) => new OzMSt286Algorithm1PrivateKeyParameters(H(row[2]),H(row[3]),domain);
        private OzMSt286Algorithm1MessageSigner Signer(InputMode mode,BigInteger control) => new OzMSt286Algorithm1MessageSigner(table,Encoding.BeMinimal,mode,control);
        private static byte[] Finish(OzMSt286Algorithm1MessageSigner signer,byte[] input)
        { signer.BlockUpdate(input,0,input.Length);return signer.GenerateSignature(); }
        private static bool Verify(OzMSt286Algorithm1MessageSigner signer,byte[] input,byte[] sig)
        { signer.BlockUpdate(input,0,input.Length);return signer.VerifySignature(sig); }
        private byte[] Expected(string[] row)
        {
            int p=(domain.P.BitLength+7)/8,q=(domain.Q.BitLength+7)/8;
            byte[] result=new byte[p+q+(row[5]=="-"?0:p)];
            Array.Copy(BigIntegers.AsUnsignedByteArray(p,H(row[8])),0,result,0,p);
            Array.Copy(BigIntegers.AsUnsignedByteArray(q,H(row[9])),0,result,p,q);
            if(row[5]!="-") Array.Copy(BigIntegers.AsUnsignedByteArray(p,H(row[10])),0,result,p+q,p);
            return result;
        }
        [Test] public void SharedProfileAndMessages()
        {
            foreach(string[] row in rows)
            {
                BigInteger control=row[5]=="-"?null:H(row[5]);var key=Key(row);
                var raw=Signer(InputMode.Prehash,control);var check=Signer(InputMode.Prehash,control);
                raw.Init(true,key);check.Init(false,key.PublicKey);
                byte[] digest=BigIntegers.AsUnsignedByteArray(32,H(row[1])),expected=Expected(row);
                Assert.AreEqual(expected.Length,raw.GetMaxSignatureSize());
                raw.BlockUpdate(digest,0,7);for(int i=7;i<32;++i) raw.Update(digest[i]);
                Assert.AreEqual(expected,raw.GenerateSignature());Assert.IsTrue(Verify(check,digest,expected));
                byte[] changed=(byte[])expected.Clone();changed[changed.Length-1]^=1;
                Assert.IsFalse(Verify(check,digest,changed));Assert.IsFalse(Verify(check,digest,Arrays.CopyOf(expected,expected.Length-1)));
                Assert.IsFalse(Verify(check,digest,null));Assert.IsTrue(Verify(check,digest,expected));
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                raw.BlockUpdate(digest.AsSpan());Assert.AreEqual(expected,raw.GenerateSignature());
                check.BlockUpdate(digest.AsSpan());Assert.IsTrue(check.VerifySignature(expected));
#endif
                var messages=Signer(InputMode.Message,control);var verifyMessages=Signer(InputMode.Message,control);
                messages.Init(true,key);verifyMessages.Init(false,key.PublicKey);
                byte[] message={1,0,2,3,4,5,6,7};messages.BlockUpdate(message,0,2);
                for(int i=2;i<message.Length;++i) messages.Update(message[i]);
                byte[] sig=messages.GenerateSignature();Assert.IsTrue(Verify(verifyMessages,message,sig));
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                messages.BlockUpdate(message.AsSpan());Assert.AreEqual(sig,messages.GenerateSignature());
                verifyMessages.BlockUpdate(message.AsSpan());Assert.IsTrue(verifyMessages.VerifySignature(sig));
#endif
                var hash=new OzMSt285Algorithm2Digest(table);byte[] prehash=new byte[32];
                hash.BlockUpdate(message,0,message.Length);hash.DoFinal(prehash,0);
                Assert.AreEqual(sig,Finish(raw,prehash));Assert.AreEqual(sig,Finish(messages,message));
                Assert.IsTrue(Verify(verifyMessages,new byte[0],messages.GenerateSignature()));
            }
        }
        private sealed class FailRandom : SecureRandom
        {
            public override void NextBytes(byte[] bytes) { throw new InvalidOperationException("Randomness requested"); }
        }
        [Test] public void StateAndOwnership()
        {
            string[] row=rows[0];var key=Key(row);byte[] digest=BigIntegers.AsUnsignedByteArray(32,H(row[1]));
            byte[] mutable=(byte[])table.Clone();
            var signer=new OzMSt286Algorithm1MessageSigner(mutable,Encoding.BeMinimal,InputMode.Prehash,null);mutable[0]=16;
            Assert.Throws<InvalidOperationException>(()=>signer.Update(0));
            signer.Init(true,new ParametersWithRandom(key,new FailRandom()));Assert.AreEqual(Expected(row),Finish(signer,digest));
            signer.Update(1);signer.Reset();Assert.AreEqual(Expected(row),Finish(signer,digest));
            Assert.Throws<ArgumentException>(()=>signer.Init(true,key.PublicKey));
            Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature());
            signer.Init(true,key);signer.Clear();Assert.Throws<InvalidOperationException>(()=>signer.GetMaxSignatureSize());
            signer.Init(false,key.PublicKey);Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature());
            Assert.IsTrue(Verify(signer,digest,Expected(row)));
        }
        [Test] public void PrehashRecovery()
        {
            string[] row=rows[0];var key=Key(row);byte[] digest=BigIntegers.AsUnsignedByteArray(32,H(row[1]));
            var signer=Signer(InputMode.Prehash,null);signer.Init(true,key);
            signer.BlockUpdate(digest,0,31);Assert.Throws<DataLengthException>(()=>signer.GenerateSignature());
            Assert.AreEqual(Expected(row),Finish(signer,digest));
            Assert.Throws<DataLengthException>(()=>signer.BlockUpdate(new byte[33],0,33));
            Assert.AreEqual(Expected(row),Finish(signer,digest));
            signer.BlockUpdate(digest,0,32);Assert.Throws<DataLengthException>(()=>signer.Update(0));
            Assert.AreEqual(Expected(row),Finish(signer,digest));
            Assert.Throws<DataLengthException>(()=>signer.BlockUpdate(digest,-1,1));
            Assert.Throws<DataLengthException>(()=>signer.BlockUpdate(digest,0,-1));
            Assert.Throws<DataLengthException>(()=>signer.BlockUpdate(digest,33,0));
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<DataLengthException>(()=>signer.BlockUpdate(new byte[33].AsSpan()));
#endif
            Assert.AreEqual(Expected(row),Finish(signer,digest));
            signer.Init(false,key.PublicKey);signer.BlockUpdate(digest,0,31);
            Assert.Throws<DataLengthException>(()=>signer.VerifySignature(Expected(row)));
            Assert.IsTrue(Verify(signer,digest,Expected(row)));
        }
        [Test] public void InvalidProfileAndKeys()
        {
            Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1MessageSigner(table,(Encoding)0,InputMode.Message,null));
            Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1MessageSigner(table,Encoding.BeMinimal,(InputMode)99,null));
            Assert.Throws<ArgumentException>(()=>Signer(InputMode.Message,BigInteger.Zero));
            byte[] bad=(byte[])table.Clone();bad[0]=16;
            Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1MessageSigner(bad,Encoding.BeMinimal,InputMode.Message,null));
            Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1PrivateKeyParameters(BigInteger.One,BigInteger.One,domain));
            Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1PublicKeyParameters(BigInteger.Zero,BigInteger.One,domain));
            Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1Parameters(domain.P.ShiftLeft(4096),domain.Q,domain.R,domain.G));
            var signer=Signer(InputMode.Message,domain.Q);
            Assert.Throws<ArgumentException>(()=>signer.Init(true,Key(rows[0])));
            Assert.Throws<InvalidOperationException>(()=>signer.Update(0));
        }

        private sealed class SequenceRandom : SecureRandom
        {
            private readonly BigInteger[] values;public int Calls;private byte[] last;
            public SequenceRandom(params BigInteger[] values) { this.values=values; }
            public override void NextBytes(byte[] bytes)
            {
                last=bytes;
                if(Calls>=values.Length) { Arrays.Fill(bytes,(byte)127);throw new InvalidOperationException("Unexpected random request"); }
                byte[] value=BigIntegers.AsUnsignedByteArray(bytes.Length,values[Calls++]);
                Array.Copy(value,0,bytes,0,bytes.Length);
            }
            public void AssertWiped() { Assert.NotNull(last);foreach(byte b in last) Assert.AreEqual(0,b); }
        }
        private OzMSt286Algorithm1KeyGenerationParameters Generation(SecureRandom random,GeneratorMode mode)
            => new OzMSt286Algorithm1KeyGenerationParameters(random,domain,mode);
        [Test] public void KeyGenerationOracleAndModes()
        {
            var generator=new OzMSt286Algorithm1KeyPairGenerator();
            Assert.Throws<InvalidOperationException>(()=>generator.GenerateKeyPair());
            foreach(string[] row in rows)
            {
                BigInteger x=H(row[2]),u=H(row[3]);bool publicGenerator=u.Equals(BigInteger.One);
                var random=publicGenerator?new SequenceRandom(x):new SequenceRandom(x,u);
                generator.Init(Generation(random,publicGenerator?GeneratorMode.PublicGenerator:GeneratorMode.PrivateGenerator));
                var pair=generator.GenerateKeyPair();
                var key=(OzMSt286Algorithm1PrivateKeyParameters)pair.Private;
                var pub=(OzMSt286Algorithm1PublicKeyParameters)pair.Public;
                Assert.AreEqual(x,key.X);Assert.AreEqual(u,key.U);Assert.AreSame(key.PublicKey,pub);
                Assert.AreEqual(H(row[6]),pub.Y);Assert.AreEqual(H(row[7]),pub.Z);
                Assert.AreEqual(publicGenerator?1:2,random.Calls);random.AssertWiped();
                var signer=Signer(InputMode.Prehash,row[5]=="-"?null:H(row[5]));signer.Init(true,key);
                Assert.AreEqual(Expected(row),Finish(signer,BigIntegers.AsUnsignedByteArray(32,H(row[1]))));
            }
            var rng=new SecureRandom();
            foreach(GeneratorMode mode in new[]{GeneratorMode.PublicGenerator,GeneratorMode.PrivateGenerator})
            {
                generator.Init(Generation(rng,mode));
                var a=(OzMSt286Algorithm1PrivateKeyParameters)generator.GenerateKeyPair().Private;
                var b=(OzMSt286Algorithm1PrivateKeyParameters)generator.GenerateKeyPair().Private;
                Assert.IsTrue(a.X.CompareTo(BigInteger.One)>0 && a.X.CompareTo(domain.Q)<0);
                Assert.IsTrue(b.X.CompareTo(BigInteger.One)>0 && b.X.CompareTo(domain.Q)<0);
                Assert.AreNotEqual(a.X,b.X);
                if(mode==GeneratorMode.PublicGenerator) { Assert.AreEqual(BigInteger.One,a.U);Assert.AreEqual(domain.G,a.PublicKey.Z); }
                else { Assert.IsTrue(a.U.CompareTo(BigInteger.One)>0 && a.U.CompareTo(domain.Q)<0); }
            }
        }
        [Test] public void KeyGenerationBoundsAndFailureState()
        {
            BigInteger q=domain.Q;
            var random=new SequenceRandom(BigInteger.Zero,BigInteger.One,q,q.Add(BigInteger.One),BigInteger.Two,q.Subtract(BigInteger.One));
            var generator=new OzMSt286Algorithm1KeyPairGenerator();generator.Init(Generation(random,GeneratorMode.PrivateGenerator));
            var key=(OzMSt286Algorithm1PrivateKeyParameters)generator.GenerateKeyPair().Private;
            Assert.AreEqual(BigInteger.Two,key.X);Assert.AreEqual(q.Subtract(BigInteger.One),key.U);
            Assert.AreEqual(6,random.Calls);random.AssertWiped();
            Assert.Throws<ArgumentException>(()=>generator.Init(new KeyGenerationParameters(new SecureRandom(),0)));
            Assert.Throws<InvalidOperationException>(()=>generator.GenerateKeyPair());
            Assert.Throws<ArgumentException>(()=>generator.Init(null));
            Assert.Throws<ArgumentNullException>(()=>Generation(null,GeneratorMode.PublicGenerator));
            Assert.Throws<ArgumentException>(()=>Generation(new SecureRandom(),(GeneratorMode)0));
            Assert.Throws<ArgumentException>(()=>Generation(new SecureRandom(),(GeneratorMode)99));
            Assert.Throws<ArgumentNullException>(()=>new OzMSt286Algorithm1KeyGenerationParameters(new SecureRandom(),null,GeneratorMode.PrivateGenerator));
            BigInteger[] zeros=new BigInteger[128];for(int i=0;i<zeros.Length;++i) zeros[i]=BigInteger.Zero;
            var exhausted=new SequenceRandom(zeros);generator.Init(Generation(exhausted,GeneratorMode.PublicGenerator));
            Assert.Throws<InvalidOperationException>(()=>generator.GenerateKeyPair());Assert.AreEqual(128,exhausted.Calls);exhausted.AssertWiped();
            var failure=new SequenceRandom();generator.Init(Generation(failure,GeneratorMode.PublicGenerator));
            Assert.Throws<InvalidOperationException>(()=>generator.GenerateKeyPair());failure.AssertWiped();
            generator.Init(Generation(new SequenceRandom(BigInteger.Two),GeneratorMode.PublicGenerator));
            Assert.NotNull(generator.GenerateKeyPair());
        }
    }
}
