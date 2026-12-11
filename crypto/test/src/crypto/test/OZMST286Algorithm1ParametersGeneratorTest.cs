using System;
using System.IO;
using System.Collections.Generic;
using NUnit.Framework;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
using Generator=Org.BouncyCastle.Crypto.Generators.OzMSt286Algorithm1ParametersGenerator;
using Policy=Org.BouncyCastle.Crypto.Generators.OzMSt286Algorithm1ParametersGenerator.ModulePolicy;
using Limits=Org.BouncyCastle.Crypto.Generators.OzMSt286Algorithm1ParametersGenerator.GenerationLimits;
using Encoding=Org.BouncyCastle.Crypto.Signers.OzMSt286Algorithm1MessageSigner.Encoding;
using InputMode=Org.BouncyCastle.Crypto.Signers.OzMSt286Algorithm1MessageSigner.InputMode;
namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMST286Algorithm1ParametersGeneratorTest
    {
        private static Limits DefaultLimits() => new Limits(65536,2048,1048576);
        private sealed class Trace
        {
            public int PBits,QBits,Candidates,Draws;public Policy Policy;public BigInteger[] Domain;
            public readonly List<BigInteger[]> Entropy=new List<BigInteger[]>();
            public Trace(string size)
            {
                using(var input=SimpleTest.GetTestDataAsStream("ozmst.ozmst286-domain-entropy-"+size+".vec"))
                {
                    Assert.NotNull(input,"Required entropy trace");
                    using(var reader=new StreamReader(input))
                    {
                        string line;
                        while((line=reader.ReadLine())!=null)
                        {
                            if(line.StartsWith("#")) continue;string[] f=line.Split('|');
                            if(f[0]=="C") {
                                Assert.AreEqual(6,f.Length);PBits=int.Parse(f[1]);QBits=int.Parse(f[2]);
                                Policy=f[3]=="special-hardware"?Policy.SpecialHardware:Policy.SoftwareHybridHardware;
                                Candidates=int.Parse(f[4]);Draws=int.Parse(f[5]);
                            } else if(f[0]=="D") {
                                Assert.AreEqual(7,f.Length);Domain=new BigInteger[6];for(int i=0;i<6;++i) Domain[i]=new BigInteger(f[i+1],16);
                            } else {
                                Assert.AreEqual("E",f[0]);Assert.AreEqual(3,f.Length);
                                Entropy.Add(new[]{new BigInteger(f[1],16),new BigInteger(f[2],16)});
                            }
                        }
                    }
                }
                Assert.NotNull(Domain);Assert.AreEqual(Draws,Entropy.Count);
            }
            public Generator Create(SecureRandom random,Limits limits) => new Generator(PBits,QBits,Policy,random,limits);
        }
        private sealed class Replay : SecureRandom
        {
            private readonly Trace trace;private readonly bool inject;private bool injected;public int Position;
            private readonly List<byte[]> buffers=new List<byte[]>();
            public Replay(Trace trace,bool inject) { this.trace=trace;this.inject=inject; }
            public override void NextBytes(byte[] bytes)
            {
                buffers.Add(bytes);Arrays.Fill(bytes,(byte)127);
                Assert.Less(Position,trace.Entropy.Count,"No extra entropy requests");var row=trace.Entropy[Position];
                Assert.AreEqual(System.Math.Max(1,(row[0].Subtract(BigInteger.One).BitLength+7)/8),bytes.Length);
                BigInteger value;
                if(inject && !injected && Position==2) { value=row[0];injected=true; }
                else { value=row[1];++Position; }
                Array.Copy(BigIntegers.AsUnsignedByteArray(bytes.Length,value),bytes,bytes.Length);
            }
            public void AssertCleared() { foreach(byte[] bytes in buffers) foreach(byte b in bytes) Assert.AreEqual(0,b); }
        }
        private static void Matches(Trace trace,Generator.Result result,int extraDraws)
        {
            var d=result.Parameters;
            Assert.AreEqual(trace.Domain,new[]{d.P,d.Q,d.R,d.G,result.H,result.Cofactor});
            Assert.AreEqual(trace.Policy,result.Policy);Assert.AreEqual(trace.Candidates,result.CandidateCount);
            Assert.AreEqual(trace.Draws+extraDraws,result.RandomDrawCount);
        }
        [Test] public void ReferenceEntropyBothPolicies()
        {
            foreach(string size in new[]{"1024-256","256-255"})
            {
                var trace=new Trace(size);var random=new Replay(trace,false);
                var result=trace.Create(random,DefaultLimits()).GenerateWithProvenance();Matches(trace,result,0);
                Assert.AreEqual(trace.Draws,random.Position);random.AssertCleared();var d=result.Parameters;
                Assert.AreEqual(d.P.Subtract(BigInteger.One),d.Q.Multiply(result.Cofactor));
                Assert.AreEqual(trace.PBits,d.P.BitLength);Assert.AreEqual(trace.QBits,d.Q.BitLength);
                Assert.IsTrue(d.P.IsProbablePrime(128) && d.Q.IsProbablePrime(128));
            }
        }
        [Test] public void UniformRejectionBudgetAndCleanup()
        {
            var trace=new Trace("1024-256");var random=new Replay(trace,true);
            Matches(trace,trace.Create(random,DefaultLimits()).GenerateWithProvenance(),1);random.AssertCleared();
            var exhausted=new Replay(trace,true);
            Assert.Throws<InvalidOperationException>(()=>trace.Create(exhausted,new Limits(65536,2048,trace.Draws)).GenerateParameters());
            exhausted.AssertCleared();
        }
        private sealed class Zero : SecureRandom
        {
            public int Calls;public byte[] Last;
            public override void NextBytes(byte[] bytes) { ++Calls;Last=bytes;Arrays.Fill(bytes,(byte)0); }
        }
        [Test] public void ExhaustionAndEntropyFailure()
        {
            var zero=new Zero();var gen=new Generator(1024,256,Policy.SoftwareHybridHardware,zero,new Limits(3,1,100));
            Assert.Throws<InvalidOperationException>(()=>gen.GenerateParameters());Assert.AreEqual(3,zero.Calls);
            var drawLimited=new Generator(1024,256,Policy.SoftwareHybridHardware,zero,new Limits(100,1,1));
            Assert.Throws<InvalidOperationException>(()=>drawLimited.GenerateParameters());Assert.AreEqual(4,zero.Calls);
            var failure=new FailureRandom();var failed=new Generator(1024,256,Policy.SoftwareHybridHardware,failure,DefaultLimits());
            Assert.AreSame(failure.Error,Assert.Throws<InvalidOperationException>(()=>failed.GenerateParameters()));
            Assert.NotNull(failure.Last);foreach(byte b in failure.Last) Assert.AreEqual(0,b);
        }
        private sealed class FailureRandom : SecureRandom
        {
            public byte[] Last;public readonly InvalidOperationException Error=new InvalidOperationException("RNG failed after writing");
            public override void NextBytes(byte[] bytes) { Last=bytes;Arrays.Fill(bytes,(byte)127);throw Error; }
        }
        [Test] public void InvalidConfiguration()
        {
            var random=new Zero();
            foreach(int[] size in new[]{new[]{1023,256},new[]{4097,256},new[]{1024,254},new[]{1024,257}})
                Assert.Throws<ArgumentException>(()=>new Generator(size[0],size[1],Policy.SoftwareHybridHardware,random,DefaultLimits()));
            Assert.Throws<ArgumentException>(()=>new Generator(256,256,Policy.SpecialHardware,random,DefaultLimits()));
            Assert.Throws<ArgumentException>(()=>new Generator(255,255,Policy.SpecialHardware,random,DefaultLimits()));
            foreach(Policy policy in new[]{(Policy)0,(Policy)99})
                Assert.Throws<ArgumentException>(()=>new Generator(1024,256,policy,random,DefaultLimits()));
            Assert.Throws<ArgumentNullException>(()=>new Generator(1024,256,Policy.SoftwareHybridHardware,null,DefaultLimits()));
            Assert.Throws<ArgumentNullException>(()=>new Generator(1024,256,Policy.SoftwareHybridHardware,random,null));
            foreach(int bad in new[]{0,-1,65537}) {
                Assert.Throws<ArgumentException>(()=>new Limits(bad,1,1));Assert.Throws<ArgumentException>(()=>new Limits(1,bad,1));
            }
            foreach(int bad in new[]{0,-1,4194305}) Assert.Throws<ArgumentException>(()=>new Limits(1,1,bad));
            Assert.AreEqual(0,random.Calls);
        }
        [Test] public void FreshSoftwareDomainsAndSignatures()
        {
            var gen=new Generator(1024,256,Policy.SoftwareHybridHardware,new SecureRandom(),DefaultLimits());
            var first=gen.GenerateParameters();var second=gen.GenerateParameters();
            Assert.IsFalse(first.Q.Equals(second.Q) && first.P.Equals(second.P));byte[] table=null;
            using(var reader=new StreamReader(SimpleTest.GetTestDataAsStream("ozmst.ozmst286-alg1-be-java.vec")))
            { string line;while((line=reader.ReadLine())!=null) if(line.StartsWith("# Explicit S-box: ")) { table=Hex.Decode(line.Substring(18));break; } }
            Assert.NotNull(table);byte[] message=System.Text.Encoding.UTF8.GetBytes("Fresh generated software domain");
            foreach(var mode in new[]{OzMSt286Algorithm1KeyGenerationParameters.GeneratorMode.PublicGenerator,OzMSt286Algorithm1KeyGenerationParameters.GeneratorMode.PrivateGenerator})
            {
                var keygen=new OzMSt286Algorithm1KeyPairGenerator();
                keygen.Init(new OzMSt286Algorithm1KeyGenerationParameters(new SecureRandom(),first,mode));var pair=keygen.GenerateKeyPair();
                foreach(BigInteger control in new[]{null,BigInteger.Three})
                {
                    var sign=new OzMSt286Algorithm1MessageSigner(table,Encoding.BeMinimal,InputMode.Message,control);
                    var verify=new OzMSt286Algorithm1MessageSigner(table,Encoding.BeMinimal,InputMode.Message,control);
                    sign.Init(true,pair.Private);verify.Init(false,pair.Public);sign.BlockUpdate(message,0,message.Length);byte[] signature=sign.GenerateSignature();
                    verify.BlockUpdate(message,0,message.Length);Assert.IsTrue(verify.VerifySignature(signature));
                    message[0]^=1;verify.BlockUpdate(message,0,message.Length);Assert.IsFalse(verify.VerifySignature(signature));message[0]^=1;
                }
            }
        }
    }
}
