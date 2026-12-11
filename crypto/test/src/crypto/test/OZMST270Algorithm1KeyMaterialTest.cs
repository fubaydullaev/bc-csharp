using System;
using System.IO;
using System.Collections.Generic;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
using Material=Org.BouncyCastle.Crypto.Generators.OzMSt270Algorithm1KeyMaterial;
using Schedule=Org.BouncyCastle.Crypto.Engines.OzMSt270Algorithm1Engine.Schedule;
namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture] public class OZMST270Algorithm1KeyMaterialTest
    {
        // Actual SHA/HMAC here are TEST bindings, not a standard assignment.
        private static int Initial(byte[] input,byte[] output) {
            var hash=new Sha256Digest();hash.BlockUpdate(input,0,input.Length);return hash.DoFinal(output,0);
        }
        private static int Refresh(byte[] key,byte[] input,byte[] output) {
            var hash=new HMac(new Sha256Digest());hash.Init(new KeyParameter(key));
            hash.BlockUpdate(input,0,input.Length);return hash.DoFinal(output,0);
        }
        private static void Cleared(List<byte[]> arrays) { foreach(var a in arrays)foreach(byte b in a)Assert.AreEqual(0,b); }
        [Test] public void TestIndependentHashCipherTranscript() {
            int count=0;var keys=new HashSet<string>();
            using(var input=SimpleTest.GetTestDataAsStream("ozmst.ozmst270-key-preparation.vec")) {
                Assert.NotNull(input,"Required key preparation transcript");
                using(var reader=new StreamReader(input)) {
                    string line;while((line=reader.ReadLine())!=null) {
                        if(line.StartsWith("#"))continue;var fields=line.Split('|');Assert.AreEqual(11,fields.Length);Assert.AreEqual("P",fields[0]);
                        byte[][] values=new byte[10][];for(int i=0;i<10;++i){values[i]=Hex.Decode(fields[i+1]);Assert.AreEqual(32,values[i].Length);}
                        Assert.True(keys.Add(fields[1]));byte[] material=Material.Prepare(values[0],Initial);
                        for(int stage=0;stage<3;++stage) {
                            Assert.AreEqual(values[0],Arrays.CopyOfRange(material,0,32));Assert.AreEqual(values[stage+1],Arrays.CopyOfRange(material,32,64));
                            for(int mode=0;mode<2;++mode) {
                                var engine=new OzMSt270Algorithm1Engine(mode==0?Schedule.AnnexALeft83:Schedule.ClauseRight83);
                                engine.Init(true,new KeyParameter(material));byte[] block=new byte[32];for(int i=0;i<32;++i)block[i]=(byte)i;
                                engine.ProcessBlock(block,0,block,0);Assert.AreEqual(values[4+2*stage+mode],block);
                                engine.Init(false,new KeyParameter(material));engine.ProcessBlock(block,0,block,0);
                                for(int i=0;i<32;++i)Assert.AreEqual(i,block[i]);engine.Clear();
                            }
                            if(stage<2)material=Material.Refresh(material,Refresh);
                        }
                        ++count;
                    }
                }
            }
            Assert.AreEqual(4,count);
        }
        [Test] public void TestExplicitCopyDoesNotHash() {
            byte[] key=new byte[64];Arrays.Fill(key,(byte)0x6b);
            byte[] copy=Material.Prepare(key,(input,output)=>{Assert.Fail("Must not hash");return 0;});
            Assert.AreEqual(key,copy);Assert.AreNotSame(key,copy);key[0]=0;Assert.AreEqual(0x6b,copy[0]);
        }
        [Test] public void TestCallbackArgumentsSnapshotsAndErasure() {
            var retained=new List<byte[]>();byte[] key=new byte[32];Arrays.Fill(key,(byte)9);
            byte[] prepared=Material.Prepare(key,(input,output)=>{
                Assert.AreEqual(key,input);retained.Add(input);retained.Add(output);
                Arrays.Fill(input,(byte)3);Arrays.Fill(key,(byte)7);Arrays.Fill(output,(byte)5);return 32;
            });
            Cleared(retained);for(int i=0;i<32;++i)Assert.AreEqual(9,prepared[i]);byte[] before=(byte[])prepared.Clone();retained.Clear();
            byte[] next=Material.Refresh(prepared,(k,input,output)=>{
                Assert.AreEqual(Arrays.CopyOfRange(before,0,32),k);Assert.AreEqual(Arrays.CopyOfRange(before,32,64),input);
                retained.Add(k);retained.Add(input);retained.Add(output);Arrays.Fill(k,(byte)1);Arrays.Fill(input,(byte)2);
                Arrays.Fill(prepared,(byte)0);Arrays.Fill(output,(byte)6);return 32;
            });
            Cleared(retained);for(int i=0;i<32;++i){Assert.AreEqual(9,next[i]);Assert.AreEqual(6,next[i+32]);}
        }
        [Test] public void TestBadHashLengthsAndExceptionsClearBuffers() {
            foreach(int len in new[]{-1,0,16,31,33,64}) {
                var retained=new List<byte[]>();
                Assert.Throws<ArgumentException>(()=>Material.Prepare(new byte[32],(input,output)=>{retained.Add(input);retained.Add(output);Arrays.Fill(output,(byte)7);return len;}));
                Cleared(retained);retained.Clear();
                Assert.Throws<ArgumentException>(()=>Material.Refresh(new byte[64],(k,input,output)=>{retained.Add(k);retained.Add(input);retained.Add(output);Arrays.Fill(output,(byte)7);return len;}));
                Cleared(retained);
            }
            var error=new InvalidOperationException("Test callback error");var arrays=new List<byte[]>();
            var got=Assert.Throws<InvalidOperationException>(()=>Material.Prepare(new byte[32],(input,output)=>{arrays.Add(input);arrays.Add(output);Arrays.Fill(output,(byte)7);throw error;}));
            Assert.AreSame(error,got);Cleared(arrays);arrays.Clear();
            got=Assert.Throws<InvalidOperationException>(()=>Material.Refresh(new byte[64],(k,input,output)=>{arrays.Add(k);arrays.Add(input);arrays.Add(output);Arrays.Fill(output,(byte)7);throw error;}));
            Assert.AreSame(error,got);Cleared(arrays);
        }
        [Test] public void TestInvalidInputsBeforeCallbacks() {
            foreach(var input in new byte[][]{null,new byte[0],new byte[31],new byte[33],new byte[63],new byte[65]})
                Assert.Throws<ArgumentException>(()=>Material.Prepare(input,(a,b)=>{Assert.Fail("Invalid input hashed");return 32;}));
            foreach(var input in new byte[][]{null,new byte[0],new byte[32],new byte[63],new byte[65]})
                Assert.Throws<ArgumentException>(()=>Material.Refresh(input,(a,b,c)=>{Assert.Fail("Invalid input hashed");return 32;}));
            Assert.Throws<ArgumentNullException>(()=>Material.Prepare(new byte[32],null));
            Assert.Throws<ArgumentNullException>(()=>Material.Refresh(new byte[64],null));
        }
    }
}
