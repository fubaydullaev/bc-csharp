using System;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Schedule = Org.BouncyCastle.Crypto.Engines.OzMSt270Algorithm1Engine.Schedule;
namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMST270Algorithm1Test
    {
        private static readonly byte[] Key=Hex.Decode("37b60bba0ab160cfdc18f50cdee8e04530b3f8af1432fe511fbb2029112f214347e7694669c546b6fe163a89b0d896d6238b231532c404349cb0c7aa813df96d");
        private static readonly byte[] IV=Hex.Decode("2654bb5fa375d89854ea489f9aa88416fd4debbd9b3b40334829f9ee5234c37a");
        private static readonly byte[] Plain=Hex.Decode("3031323334353637383941424344454630313233343536373839414243444546");
        private static readonly byte[] Cipher=Hex.Decode("39e22ff63f771865de95d4c9f6b3fec76cd12d1c5fd0de1a2ebadbd5a3b2fab8");
        [Test] public void TestAnnexAndSpan()
        {
            var cbc=new CbcBlockCipher(new OzMSt270Algorithm1Engine(Schedule.AnnexALeft83));
            byte[] output=new byte[32];cbc.Init(true,new ParametersWithIV(new KeyParameter(Key),IV));
            Assert.AreEqual(32,cbc.ProcessBlock(Plain,0,output,0));Assert.AreEqual(Cipher,output);
            cbc.Init(false,new ParametersWithIV(new KeyParameter(Key),IV));cbc.ProcessBlock(output,0,output,0);Assert.AreEqual(Plain,output);
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            var engine=new OzMSt270Algorithm1Engine(Schedule.AnnexALeft83);engine.Init(true,new KeyParameter(Key));
            byte[] input=(byte[])Plain.Clone();for(int i=0;i<32;++i) input[i]^=IV[i];
            engine.ProcessBlock(input.AsSpan(),input.AsSpan());Assert.AreEqual(Cipher,input);
            engine.Init(false,new KeyParameter(Key));engine.ProcessBlock(input.AsSpan(),input.AsSpan());
            for(int i=0;i<32;++i) input[i]^=IV[i];Assert.AreEqual(Plain,input);
#endif
        }
        [Test] public void TestInterpretationAndLifecycle()
        {
            Assert.Throws<ArgumentException>(()=>new OzMSt270Algorithm1Engine((Schedule)0));
            var left=new OzMSt270Algorithm1Engine(Schedule.AnnexALeft83);var right=new OzMSt270Algorithm1Engine(Schedule.ClauseRight83);
            byte[] a=new byte[32],b=new byte[32];Assert.Throws<InvalidOperationException>(()=>left.ProcessBlock(Plain,0,a,0));
            left.Init(true,new KeyParameter(Key));right.Init(true,new KeyParameter(Key));
            left.ProcessBlock(Plain,0,a,0);right.ProcessBlock(Plain,0,b,0);Assert.IsFalse(Arrays.AreEqual(a,b));
            right.Init(false,new KeyParameter(Key));right.ProcessBlock(b,0,b,0);Assert.AreEqual(Plain,b);
            left.Reset();left.ProcessBlock(Plain,0,b,0);Assert.AreEqual(a,b);
            left.Clear();Assert.Throws<InvalidOperationException>(()=>left.ProcessBlock(Plain,0,a,0));
            foreach(ICipherParameters parameter in new ICipherParameters[]{null,new KeyParameter(new byte[32]),new KeyParameter(new byte[64])})
            {
                left.Init(true,new KeyParameter(Key));Assert.Throws<ArgumentException>(()=>left.Init(true,parameter));
                Assert.Throws<InvalidOperationException>(()=>left.ProcessBlock(Plain,0,a,0));
            }
        }
        [Test] public void TestOffsetsAndBufferChecks()
        {
            var engine=new OzMSt270Algorithm1Engine(Schedule.AnnexALeft83);engine.Init(true,new KeyParameter(Key));
            byte[] input=new byte[40],output=new byte[40],expected=new byte[32];Array.Copy(Plain,0,input,4,32);
            engine.ProcessBlock(Plain,0,expected,0);engine.ProcessBlock(input,4,output,7);Assert.AreEqual(expected,Arrays.CopyOfRange(output,7,39));
            foreach(int off in new int[]{-1,9,int.MaxValue})
            {
                Assert.Throws<DataLengthException>(()=>engine.ProcessBlock(input,off,output,0));
                Assert.Throws<OutputLengthException>(()=>engine.ProcessBlock(input,0,output,off));
            }
            engine.ProcessBlock(input,4,input,4);Assert.AreEqual(expected,Arrays.CopyOfRange(input,4,36));
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<DataLengthException>(()=>engine.ProcessBlock(new byte[31].AsSpan(),output.AsSpan()));
            Assert.Throws<OutputLengthException>(()=>engine.ProcessBlock(Plain.AsSpan(),new byte[31].AsSpan()));
#endif
        }
        [Test] public void TestBufferedCbcAndEmpty()
        {
            foreach(bool encrypt in new bool[]{true,false})
            {
                var buffered=new BufferedBlockCipher(new CbcBlockCipher(new OzMSt270Algorithm1Engine(Schedule.AnnexALeft83)));
                buffered.Init(encrypt,new ParametersWithIV(new KeyParameter(Key),IV));
                byte[] input=encrypt ? Plain : Cipher,output=new byte[64];int written=buffered.ProcessBytes(input,0,7,output,0);
                written+=buffered.ProcessBytes(input,7,25,output,written);written+=buffered.DoFinal(output,written);
                Assert.AreEqual(32,written);Assert.AreEqual(encrypt ? Cipher : Plain,Arrays.CopyOfRange(output,0,written));
                Assert.AreEqual(0,buffered.DoFinal(output,0));buffered.ProcessBytes(input,0,31,output,0);
                Assert.Throws<DataLengthException>(()=>buffered.DoFinal(output,0));
            }
        }
    }
}
