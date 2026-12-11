using System;
using System.IO;
using NUnit.Framework;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
using static Org.BouncyCastle.Crypto.Generators.OzMSt285Algorithm1KeyGeneration;
namespace Org.BouncyCastle.Crypto.Tests {
[TestFixture] public class OZMST285FunctionalKeyTest {
    private static ElementWidth Width(int bits) { Assert.True(bits==4||bits==8);return bits==4?ElementWidth.Nibbles128:ElementWidth.Bytes256; }
    private sealed class Entropy : SecureRandom {
        private readonly byte[][] values;
        internal byte[] Retained;
        internal int Calls;
        internal bool Fail;
        internal Entropy(params byte[][] values) { this.values=values; }
        public override void NextBytes(byte[] output) {
            Assert.AreEqual(new byte[output.Length],output,"Candidate precleared");Retained=output;++Calls;
            if(Fail) { output[0]=99;throw new InvalidOperationException("entropy failed"); }
            Assert.LessOrEqual(Calls,values.Length,"Unexpected entropy request");Assert.AreEqual(values[Calls-1].Length,output.Length);
            Array.Copy(values[Calls-1],output,output.Length);
        }
        internal void AssertCleared() { Assert.NotNull(Retained);Assert.AreEqual(new byte[Retained.Length],Retained); }
    }
    [Test] public void TestMandatoryIndependentReportsAndTraces() {
        int reports=0,traces=0;
        using(var input=SimpleTest.GetTestDataAsStream("ozmst.ozmst285-functional-keys.vec")) {
            Assert.NotNull(input,"Required functional-key corpus");using(var reader=new StreamReader(input)) {
                string line;while((line=reader.ReadLine())!=null) {
                    if(line.StartsWith("#"))continue;string[] f=line.Split('|');Assert.AreEqual(7,f.Length);ElementWidth w=Width(int.Parse(f[1]));
                    if(f[0]=="V") {
                        byte[] key=Hex.Decode(f[2]),before=(byte[])key.Clone();Report r=Inspect(key,w);
                        Assert.AreEqual(f[3]=="1",r.RInRange);Assert.AreEqual(int.Parse(f[4]),r.LeftMixingRank);Assert.AreEqual(int.Parse(f[5]),r.RightMixingRank);
                        Assert.AreEqual(f[6]=="1",r.FunctionalValid);Assert.AreEqual(before,key);++reports;
                    }else {
                        Assert.AreEqual("G",f[0]);var rng=new Entropy(Hex.Decode(f[2]),Hex.Decode(f[3]),Hex.Decode(f[4]));
                        using(Result result=Generate(w,rng,3)) {
                            Assert.AreEqual(Hex.Decode(f[5]),result.GetKey());Assert.AreEqual(int.Parse(f[6]),result.Attempts);
                            byte[] copy=result.GetKey();copy[0]^=1;Assert.AreEqual(Hex.Decode(f[5]),result.GetKey());
                        }
                        Assert.AreEqual(3,rng.Calls);rng.AssertCleared();++traces;
                    }
                }
            }
        }
        Assert.AreEqual(145,reports);Assert.AreEqual(2,traces);
    }
    private static byte[] Identity(ElementWidth w) { return Hex.Decode(w==ElementWidth.Nibbles128?"10001000010001000010001000010001":
        "0100000001000000000100000001000000000100000001000000000100000001"); }
    [Test] public void TestAllRPreimagesAndOwnedResults() {
        foreach(ElementWidth w in new[]{ElementWidth.Nibbles128,ElementWidth.Bytes256}) {
            bool nibble=w==ElementWidth.Nibbles128;int[] counts=new int[nibble?16:256];int rejected=0;
            for(int raw=0;raw<(nibble?16:256);++raw) {
                byte[] candidate=Identity(w);if(nibble)candidate[0]=(byte)(0x10|raw);else candidate[1]=(byte)raw;
                byte[] expected=(byte[])candidate.Clone();if(nibble)expected[0]=(byte)(0x10|(4+2*(raw&3)));else expected[1]=(byte)(10+2*(raw%56));
                var rng=new Entropy(candidate);bool range=nibble||raw<224;
                if(range)++counts[nibble?expected[0]&15:expected[1]];else ++rejected;
                bool valid=range&&Inspect(expected,w).FunctionalValid;Result result=null;
                try { result=Generate(w,rng,1);Assert.True(valid);Assert.AreEqual(expected,result.GetKey()); }
                catch(GenerationLimitException e) { Assert.False(valid);Assert.AreEqual(1,e.Attempts); }
                finally { if(result!=null) { result.Dispose();result.Dispose();Assert.Throws<ObjectDisposedException>(()=>result.GetKey()); } }
                rng.AssertCleared();Assert.AreEqual(1,rng.Calls);
            }
            for(int r=0;r<counts.Length;++r)Assert.AreEqual((r&1)==0 && (nibble?r>=4&&r<=10:r>=10&&r<=120)?4:0,counts[r]);
            Assert.AreEqual(nibble?0:32,rejected);
        }
    }
    [Test] public void TestLimitsEntropyFailureAndValidation() {
        foreach(ElementWidth w in new[]{ElementWidth.Nibbles128,ElementWidth.Bytes256}) {
            int size=w==ElementWidth.Nibbles128?16:32;var zeros=new Entropy(new byte[size],new byte[size]);
            Assert.AreEqual(2,Assert.Throws<GenerationLimitException>(()=>Generate(w,zeros,2)).Attempts);zeros.AssertCleared();Assert.AreEqual(2,zeros.Calls);
            var broken=new Entropy { Fail=true };Assert.AreEqual("entropy failed",Assert.Throws<InvalidOperationException>(()=>Generate(w,broken,2)).Message);
            broken.AssertCleared();Assert.AreEqual(1,broken.Calls);
            foreach(byte[] bad in new byte[][]{null,new byte[0],new byte[size-1],new byte[size+1]})Assert.Throws<ArgumentException>(()=>Inspect(bad,w));
            var unused=new Entropy();foreach(int limit in new[]{-1,0,65537})Assert.Throws<ArgumentException>(()=>Generate(w,unused,limit));Assert.AreEqual(0,unused.Calls);
            Assert.Throws<ArgumentException>(()=>Generate(w,null,1));
        }
        Assert.Throws<ArgumentException>(()=>Inspect(new byte[16],(ElementWidth)2));
        Assert.Throws<ArgumentException>(()=>Generate((ElementWidth)2,new Entropy(),1));
    }
    [Test] public void TestFreshEntropyBothWidths() {
        foreach(ElementWidth w in new[]{ElementWidth.Nibbles128,ElementWidth.Bytes256})using(Result key=Generate(w,new SecureRandom(),65536)) {
            Assert.True(Inspect(key.GetKey(),w).FunctionalValid);Assert.Greater(key.Attempts,0);
        }
    }
}}
