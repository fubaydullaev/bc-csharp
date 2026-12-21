using System;
using System.IO;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
namespace Org.BouncyCastle.Crypto.Tests {
[TestFixture] public class OZMST285128CoreTest {
    private static byte[] Call(byte[][] input) {return OzMSt285Algorithm1_128Core.Transform(input[0],input[1],input[2],input[3]);}
    [Test] public void TestIndependentChainedCorpusAndOwnership() {
        int count=0;byte[] previous=null;string previousKey=null;
        using(var input=SimpleTest.GetTestDataAsStream("ozmst.ozmst285-128-kernel.vec")) {
            Assert.NotNull(input,"Required independent nibble corpus");using(var reader=new StreamReader(input)) {
                string line;while((line=reader.ReadLine())!=null) {
                    if(line.StartsWith("#"))continue;var f=line.Split('|');Assert.AreEqual(6,f.Length);Assert.AreEqual("T",f[0]);
                    byte[][] values=new byte[4][],before=new byte[4][];
                    for(int i=0;i<4;++i){values[i]=Hex.Decode(f[i+1]);Assert.AreEqual(16,values[i].Length);before[i]=(byte[])values[i].Clone();}
                    byte[] expected=Hex.Decode(f[5]);Assert.AreEqual(32,expected.Length);
                    if(count%3!=0){Assert.AreEqual(previousKey,f[4]);Assert.AreEqual(Arrays.CopyOfRange(previous,0,16),values[0]);Assert.AreEqual(Arrays.CopyOfRange(previous,16,32),values[2]);}
                    byte[] actual=Call(values);Assert.AreEqual(expected,actual);for(int i=0;i<4;++i)Assert.AreEqual(before[i],values[i]);
                    previous=(byte[])actual.Clone();previousKey=f[4];actual[0]^=1;Assert.AreEqual(expected,Call(values));++count;
                }
            }
        }
        Assert.AreEqual(96,count);
    }
    [Test] public void TestAliasedInputsAndOwnedResult() {
        byte[] input=Hex.Decode("140102030405060708090a0b0c0d0e0f"),before=(byte[])input.Clone();
        byte[] output=OzMSt285Algorithm1_128Core.Transform(input,input,input,input);
        Assert.AreEqual(Hex.Decode("6cc8ae4a381a6838ab828ce825e2a66116edec6de28dc2ed6ae7626b68af84c1"),output);Assert.AreEqual(before,input);
        output[16]^=1;Assert.AreEqual(Hex.Decode("6cc8ae4a381a6838ab828ce825e2a66116edec6de28dc2ed6ae7626b68af84c1"),OzMSt285Algorithm1_128Core.Transform(input,input,input,input));
    }
    [Test] public void TestInvalidSizesAndSelectedNibble() {
        byte[] key=Hex.Decode("140102030405060708090a0b0c0d0e0f");
        for(int position=0;position<4;++position)foreach(byte[] bad in new byte[][]{null,new byte[0],new byte[15],new byte[17]}) {
            byte[][] inputs={key,key,key,key};inputs[position]=bad;Assert.Throws<ArgumentException>(()=>Call(inputs));
        }
        for(int r=0;r<16;++r) {
            byte[] candidate=(byte[])key.Clone();candidate[0]=(byte)(0x10|r);byte[] before=(byte[])candidate.Clone();
            if(r==4||r==6||r==8||r==10)Assert.AreEqual(32,OzMSt285Algorithm1_128Core.Transform(key,key,key,candidate).Length);
            else Assert.Throws<ArgumentException>(()=>OzMSt285Algorithm1_128Core.Transform(key,key,key,candidate));
            Assert.AreEqual(before,candidate);
        }
    }

    [Test] public void TestExplicitTrailerFraming()
    {
        int count=0;
        using(var input=SimpleTest.GetTestDataAsStream("ozmst.ozmst285-128-framed.vec"))
        {
            Assert.NotNull(input);
            using(var reader=new StreamReader(input))
            {
                string line;
                while ((line=reader.ReadLine())!=null)
                {
                    if (line.StartsWith("#")) continue;
                    string[] f=line.Split('|');
                    Assert.AreEqual(5,f.Length);
                    Assert.AreEqual("F",f[0]);
                    byte[] key=Hex.Decode(f[1]), message=Hex.Decode(f[2]), trailers=Hex.Decode(f[3]);
                    byte[] before=(byte[])trailers.Clone();
                    Assert.AreEqual(Hex.Decode(f[4]),OzMSt285Algorithm1_128Core.DigestFramed(message,trailers,key));
                    Assert.AreEqual(before,trailers);
                    count++;
                }
            }
        }
        Assert.AreEqual(96,count);
        byte[] good=Hex.Decode("140102030405060708090a0b0c0d0e0f");
        foreach(int length in new int[]{0,16,31,33,63,65})
            Assert.Throws<ArgumentException>(()=>OzMSt285Algorithm1_128Core.DigestFramed(new byte[0],new byte[length],good));
    }

}}
