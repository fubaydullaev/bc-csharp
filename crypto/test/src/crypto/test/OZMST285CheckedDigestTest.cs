using System;
using System.IO;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
namespace Org.BouncyCastle.Crypto.Tests {
[TestFixture] public class OZMST285CheckedDigestTest {
    [Test] public void testIndependentCorpusOwnershipCopyAndReset() {
        int count=0;
        using(var input=SimpleTest.GetTestDataAsStream("ozmst.ozmst285-checked-digest.vec")) { Assert.NotNull(input,"Required checked digest corpus");
        using(var reader=new StreamReader(input)) {
            string line;while((line=reader.ReadLine())!=null) {
                if(line.StartsWith("#"))continue;string[] f=line.Split('|');Assert.AreEqual(5,f.Length);Assert.AreEqual("F",f[0]);
                byte[] key=Hex.Decode(f[1]),table=Hex.Decode(f[2]),message=Hex.Decode(f[3]),expected=Hex.Decode(f[4]);Assert.AreEqual(32,expected.Length);
                OzMSt285Algorithm1Digest digest=OzMSt285Algorithm1Digest.CreateFunctionalChecked(key,table);
                Assert.AreEqual(Hex.Decode(f[1]),key);Assert.AreEqual(Hex.Decode(f[2]),table);key[1]^=1;table[0]^=1;
                Assert.AreEqual(OzMSt285Algorithm1Digest.RSource.ClauseSecondByte,digest.RSelection);
                int prefix=System.Math.Min(17,message.Length);digest.BlockUpdate(message,0,prefix);
                OzMSt285Algorithm1Digest copy=new OzMSt285Algorithm1Digest(digest);
                digest.BlockUpdate(message,prefix,message.Length-prefix);byte[] output=new byte[32];digest.DoFinal(output,0);Assert.AreEqual(expected,output);
                copy.BlockUpdate(message,prefix,message.Length-prefix);copy.DoFinal(output,0);Assert.AreEqual(expected,output);
                digest.BlockUpdate(message,0,message.Length);digest.DoFinal(output,0);Assert.AreEqual(expected,output);++count;
            }
        }
        }
        Assert.AreEqual(48,count);
    }
    [Test] public void testRejectFunctionalAndCompressionFailures() {
        byte[] key=Hex.Decode("010a000001000000000100000001000000000100000001000000000100000001"),table=new byte[256];
        foreach(byte[] bad in new byte[][]{null,new byte[0],new byte[16],new byte[31],new byte[33]})
            try{OzMSt285Algorithm1Digest.CreateFunctionalChecked(bad,table);Assert.Fail();}catch(ArgumentException){}
        byte[] singular=new byte[32];singular[1]=10;
        _ = new OzMSt285Algorithm1Digest(singular,table,OzMSt285Algorithm1Digest.RSource.ClauseSecondByte);
        byte[] annex=Hex.Decode("c86ed4b2756df1cd6b6eca81d441809221ab81bba0c7c15044be8feb934f95a2");
        _ = new OzMSt285Algorithm1Digest(annex,table);
        foreach(byte[] bad in new byte[][]{singular,annex})try{OzMSt285Algorithm1Digest.CreateFunctionalChecked(bad,table);Assert.Fail();}catch(ArgumentException){}
        foreach(byte[] bad in new byte[][]{null,new byte[255],new byte[257]})try{OzMSt285Algorithm1Digest.CreateFunctionalChecked(key,bad);Assert.Fail();}catch(ArgumentException){}
        table[17]=16;try{OzMSt285Algorithm1Digest.CreateFunctionalChecked(key,table);Assert.Fail();}catch(ArgumentException){}
        table[17]=0;key[1]=11;try{OzMSt285Algorithm1Digest.CreateFunctionalChecked(key,table);Assert.Fail();}catch(ArgumentException){}
    }
}}
