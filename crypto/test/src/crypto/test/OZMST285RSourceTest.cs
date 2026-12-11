using System;
using System.IO;
using System.Collections.Generic;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
using RSource=Org.BouncyCastle.Crypto.Digests.OzMSt285Algorithm1Digest.RSource;
namespace Org.BouncyCastle.Crypto.Tests {
[TestFixture] public class OZMST285RSourceTest {
    private List<string[]> Rows() {
        var rows=new List<string[]>();var unique=new HashSet<string>();
        using(var input=SimpleTest.GetTestDataAsStream("ozmst.ozmst285-r-source.vec")) {
            Assert.NotNull(input,"Required independent R-source corpus");using(var reader=new StreamReader(input)) {
                string line;while((line=reader.ReadLine())!=null) {
                    if(line.StartsWith("#"))continue;var f=line.Split('|');Assert.AreEqual(5,f.Length);
                    Assert.True(f[0]=="ANNEX-FIRST"||f[0]=="CLAUSE-SECOND");Assert.True(unique.Add(line));rows.Add(f);
                }
            }
        }
        Assert.AreEqual(80,rows.Count);return rows;
    }
    private static byte[] Finish(OzMSt285Algorithm1Digest hash) {byte[] output=new byte[32];Assert.AreEqual(32,hash.DoFinal(output,0));return output;}
    [Test] public void TestIndependentCorpusStreamingCopyReset() {
        foreach(var f in Rows()) {
            byte[] key=Hex.Decode(f[1]),table=Hex.Decode(f[2]),message=Hex.Decode(f[3]),expected=Hex.Decode(f[4]);
            Assert.AreEqual(32,key.Length);Assert.AreEqual(256,table.Length);Assert.AreEqual(32,expected.Length);Assert.LessOrEqual(message.Length,1024);
            var source=f[0]=="ANNEX-FIRST"?RSource.AnnexFirstByte:RSource.ClauseSecondByte;
            var hash=new OzMSt285Algorithm1Digest(key,table,source);Assert.AreEqual(source,hash.RSelection);
            int prefix=System.Math.Min(17,message.Length);hash.BlockUpdate(message,0,prefix);
            var copy=(OzMSt285Algorithm1Digest)hash.Copy();var reset=new OzMSt285Algorithm1Digest(key,table);reset.Reset(hash);
            Assert.AreEqual(source,copy.RSelection);Assert.AreEqual(source,reset.RSelection);key[0]^=2;table[0]^=1;
            hash.BlockUpdate(message,prefix,message.Length-prefix);Assert.AreEqual(expected,Finish(hash));
            for(int i=prefix;i<message.Length;++i)copy.Update(message[i]);Assert.AreEqual(expected,Finish(copy));
            reset.BlockUpdate(message,prefix,message.Length-prefix);Assert.AreEqual(expected,Finish(reset));
            hash.BlockUpdate(message,0,message.Length);Assert.AreEqual(expected,Finish(hash));Assert.AreEqual(source,hash.RSelection);
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            hash.BlockUpdate(message.AsSpan());Assert.Throws<OutputLengthException>(()=>hash.DoFinal(new byte[31].AsSpan()));
            byte[] spanOutput=new byte[32];hash.DoFinal(spanOutput.AsSpan());Assert.AreEqual(expected,spanOutput);
#endif
        }
    }
    [Test] public void TestAnnexAliasAndLiteralResultDiffer() {
        var f=Rows()[7];byte[] key=Hex.Decode(f[1]),table=Hex.Decode(f[2]),message=Hex.Decode(f[3]);
        var annex=new OzMSt285Algorithm1Digest(key,table);var clause=new OzMSt285Algorithm1Digest(key,table,RSource.ClauseSecondByte);
        annex.BlockUpdate(message,0,message.Length);clause.BlockUpdate(message,0,message.Length);
        Assert.AreEqual(RSource.AnnexFirstByte,annex.RSelection);
        Assert.AreEqual("55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6",Hex.ToHexString(Finish(annex)));
        Assert.AreEqual("e89afe3194f916252a6f5c1be1a620fc0feb03ff2f1a091cfca9e4f7fcc5714a",Hex.ToHexString(Finish(clause)));
        StringAssert.Contains("CLAUSE-SECOND-R",clause.AlgorithmName);
    }
    [Test] public void TestSelectedByteAndRangeValidation() {
        var f=Rows()[0];byte[] key=Hex.Decode(f[1]),table=Hex.Decode(f[2]);key[0]|=1;
        foreach(int r in new[]{10,120}){key[1]=(byte)r;Assert.AreEqual(RSource.ClauseSecondByte,new OzMSt285Algorithm1Digest(key,table,RSource.ClauseSecondByte).RSelection);}
        Assert.Throws<ArgumentException>(()=>new OzMSt285Algorithm1Digest(key,table));
        foreach(int r in new[]{0,8,9,11,121,122,255}){key[1]=(byte)r;Assert.Throws<ArgumentException>(()=>new OzMSt285Algorithm1Digest(key,table,RSource.ClauseSecondByte));}
        Assert.Throws<ArgumentException>(()=>new OzMSt285Algorithm1Digest(key,table,(RSource)0));
    }
    [Test] public void TestFailedFinalRetainsSourceAndStream() {
        var f=Rows()[17];byte[] message=Hex.Decode(f[3]),expected=Hex.Decode(f[4]);
        var hash=new OzMSt285Algorithm1Digest(Hex.Decode(f[1]),Hex.Decode(f[2]),RSource.ClauseSecondByte);hash.BlockUpdate(message,0,message.Length);
        Assert.Throws<OutputLengthException>(()=>hash.DoFinal(new byte[31],0));Assert.AreEqual(RSource.ClauseSecondByte,hash.RSelection);Assert.AreEqual(expected,Finish(hash));
        hash.Update(1);hash.Reset();hash.BlockUpdate(message,0,message.Length);Assert.AreEqual(expected,Finish(hash));
    }
}}
