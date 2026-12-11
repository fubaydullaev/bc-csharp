using System;
using System.Collections.Generic;
using System.IO;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
using Encoding = Org.BouncyCastle.Crypto.Signers.OzMSt286Algorithm1MessageSigner.Encoding;
namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class OZMST286Algorithm1FactoryTest
    {
        private const string Raw="NONEwithOZMST286-ALG1-BE-MINIMAL";
        private const string Message="OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL";
        private OzMSt286Algorithm1Parameters domain;
        private byte[] table;
        private readonly List<string[]> rows=new List<string[]>();
        private static BigInteger H(string s) => new BigInteger(s,16);
        [OneTimeSetUp] public void Load()
        {
            using(var stream=SimpleTest.GetTestDataAsStream("ozmst.ozmst286-alg1-be-java.vec"))
            {
                Assert.NotNull(stream,"Required independent BE oracle");
                using(var reader=new StreamReader(stream))
                {
                    string line;
                    while((line=reader.ReadLine())!=null)
                    {
                        if(line.StartsWith("# Explicit S-box: ")) { table=Hex.Decode(line.Substring(18));continue; }
                        if(line.StartsWith("#")) continue;
                        var f=line.Split('|');
                        if(f[0]=="D") { domain=new OzMSt286Algorithm1Parameters(H(f[1]),H(f[2]),H(f[3]),H(f[4]));continue; }
                        Assert.AreEqual("V",f[0]);Assert.AreEqual(11,f.Length);rows.Add(f);
                    }
                }
            }
            Assert.AreEqual(40,rows.Count);Assert.AreEqual(128,table.Length);
        }
        private OzMSt286Algorithm1PrivateKeyParameters Key(string[] row) => new OzMSt286Algorithm1PrivateKeyParameters(H(row[2]),H(row[3]),domain);
        private OzMSt286Algorithm1SignatureParameters Profile(OzMSt286Algorithm1KeyParameters key,string[] row) => new OzMSt286Algorithm1SignatureParameters(key,table,Encoding.BeMinimal,row[5]=="-"?null:H(row[5]));
        private byte[] Expected(string[] row)
        {
            int p=(domain.P.BitLength+7)/8,q=(domain.Q.BitLength+7)/8;byte[] output=new byte[p+q+(row[5]=="-"?0:p)];
            Array.Copy(BigIntegers.AsUnsignedByteArray(p,H(row[8])),0,output,0,p);Array.Copy(BigIntegers.AsUnsignedByteArray(q,H(row[9])),0,output,p,q);
            if(row[5]!="-") Array.Copy(BigIntegers.AsUnsignedByteArray(p,H(row[10])),0,output,p+q,p);return output;
        }
        private static byte[] Sign(ISigner signer,byte[] input) { signer.BlockUpdate(input,0,input.Length);return signer.GenerateSignature(); }
        private static bool Verify(ISigner signer,byte[] input,byte[] signature) { signer.BlockUpdate(input,0,input.Length);return signer.VerifySignature(signature); }
        [Test] public void FactoryMatchesAllIndependentProfileRecords()
        {
            foreach(var row in rows)
            {
                var key=Key(row);var profile=Profile(key,row);var raw=SignerUtilities.InitSigner(Raw.ToLowerInvariant(),true,(ICipherParameters)profile);var verify=SignerUtilities.GetSigner(Raw);verify.Init(false,new ParametersWithRandom(Profile(key.PublicKey,row),new SecureRandom()));Assert.AreEqual(Raw,raw.AlgorithmName);
                byte[] digest=BigIntegers.AsUnsignedByteArray(32,H(row[1])),expected=Expected(row);raw.BlockUpdate(digest,0,7);for(int i=7;i<32;++i) raw.Update(digest[i]);Assert.AreEqual(expected.Length,raw.GetMaxSignatureSize());Assert.AreEqual(expected,raw.GenerateSignature());Assert.IsTrue(Verify(verify,digest,expected));
                byte[] changed=(byte[])expected.Clone();changed[changed.Length-1]^=1;Assert.IsFalse(Verify(verify,digest,changed));Assert.IsFalse(Verify(verify,digest,Arrays.CopyOf(expected,expected.Length-1)));Assert.IsTrue(Verify(verify,digest,expected));
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                raw.BlockUpdate(digest.AsSpan());Assert.AreEqual(expected,raw.GenerateSignature());verify.BlockUpdate(digest.AsSpan());Assert.IsTrue(verify.VerifySignature(expected));
#endif
                var messages=SignerUtilities.InitSigner(Message,true,(ICipherParameters)profile);var check=SignerUtilities.InitSigner(Message.ToLowerInvariant(),false,(ICipherParameters)Profile(key.PublicKey,row));byte[] input={1,0,2,3,4,5,6,7};messages.Update(input[0]);messages.BlockUpdate(input,1,input.Length-1);byte[] signature=messages.GenerateSignature();Assert.IsTrue(Verify(check,input,signature));
                var hash=new OzMSt285Algorithm2Digest(table);byte[] messageHash=new byte[32];hash.BlockUpdate(input,0,input.Length);hash.DoFinal(messageHash,0);Assert.AreEqual(signature,Sign(raw,messageHash));Assert.IsTrue(Verify(verify,messageHash,signature));Assert.AreEqual(signature,Sign(messages,input));
                Assert.AreEqual(Message,messages.AlgorithmName);
            }
        }
        [Test] public void OwnedParametersAndEncodingBoundary()
        {
            var key=Key(rows[0]);byte[] source=(byte[])table.Clone();var profile=new OzMSt286Algorithm1SignatureParameters(key,source,Encoding.BeMinimal,null);source[0]=16;byte[] copy=profile.GetSBox();copy[0]=16;Assert.AreEqual(table,profile.GetSBox());var signer=SignerUtilities.InitSigner(Raw,true,(ICipherParameters)profile);Assert.AreEqual(Expected(rows[0]),Sign(signer,BigIntegers.AsUnsignedByteArray(32,H(rows[0][1]))));
            Assert.IsFalse(SignerUtilities.Algorithms.Contains(Raw));Assert.IsFalse(SignerUtilities.Algorithms.Contains(Message));Assert.IsNull(SignerUtilities.GetObjectIdentifier(Raw));Assert.IsNull(SignerUtilities.GetObjectIdentifier(Message));Assert.Throws<SecurityUtilityException>(()=>SignerUtilities.GetDefaultX509Parameters(Raw));Assert.Throws<SecurityUtilityException>(()=>SignerUtilities.GetDefaultX509Parameters(Message));Assert.Throws<SecurityUtilityException>(()=>SignerUtilities.GetSigner("OZMST286-ALG1"));
            Assert.Throws<ArgumentNullException>(()=>new OzMSt286Algorithm1SignatureParameters(null,table,Encoding.BeMinimal,null));Assert.Throws<ArgumentNullException>(()=>new OzMSt286Algorithm1SignatureParameters(key,null,Encoding.BeMinimal,null));Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1SignatureParameters(key,new byte[127],Encoding.BeMinimal,null));Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1SignatureParameters(key,table,(Encoding)0,null));Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1SignatureParameters(key,source,Encoding.BeMinimal,null));Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1SignatureParameters(key,table,Encoding.BeMinimal,BigInteger.Zero));Assert.Throws<ArgumentException>(()=>new OzMSt286Algorithm1SignatureParameters(key,table,Encoding.BeMinimal,domain.Q));
        }
        [Test] public void InitializationFailureAndInputRecovery()
        {
            var key=Key(rows[0]);var profile=Profile(key,rows[0]);var signer=SignerUtilities.GetSigner(Raw);byte[] input=BigIntegers.AsUnsignedByteArray(32,H(rows[0][1])),expected=Expected(rows[0]);signer.Reset();Assert.Throws<InvalidOperationException>(()=>signer.GetMaxSignatureSize());Assert.Throws<ArgumentException>(()=>signer.Init(true,key));Assert.Throws<InvalidOperationException>(()=>signer.Update(0));signer.Init(true,profile);signer.BlockUpdate(input,0,17);Assert.Throws<ArgumentException>(()=>signer.Init(true,Profile(key.PublicKey,rows[0])));Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature());signer.Init(true,profile);Assert.AreEqual(expected,Sign(signer,input));
            signer.BlockUpdate(input,0,31);Assert.Throws<DataLengthException>(()=>signer.GenerateSignature());Assert.AreEqual(expected,Sign(signer,input));Assert.Throws<DataLengthException>(()=>signer.BlockUpdate(new byte[33],0,33));Assert.AreEqual(expected,Sign(signer,input));Assert.Throws<DataLengthException>(()=>signer.BlockUpdate(null,0,0));Assert.AreEqual(expected,Sign(signer,input));signer.BlockUpdate(input,0,16);signer.Reset();Assert.AreEqual(expected,Sign(signer,input));signer.Init(false,Profile(key.PublicKey,rows[0]));Assert.Throws<InvalidOperationException>(()=>signer.GenerateSignature());Assert.IsTrue(Verify(signer,input,expected));Assert.Throws<ArgumentException>(()=>signer.Init(false,null));Assert.Throws<InvalidOperationException>(()=>signer.VerifySignature(expected));Assert.Throws<ArgumentNullException>(()=>SignerUtilities.InitSigner(Raw,true,(ICipherParameters)null));
        }
        [Test] public void GenericParameterInitializationPreservesEd25519()
        {
            // Existing RFC 8032 vector from Ed25519Test.BasicSigTest.
            var key=new Ed25519PrivateKeyParameters(Hex.DecodeStrict("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));byte[] expected=Hex.DecodeStrict("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");var signer=SignerUtilities.InitSigner("Ed25519",true,(ICipherParameters)key);Assert.AreEqual(expected,signer.GenerateSignature());var verify=SignerUtilities.InitSigner("Ed25519",false,(ICipherParameters)key.GeneratePublicKey());Assert.IsTrue(verify.VerifySignature(expected));Assert.IsNotNull(SignerUtilities.GetObjectIdentifier("Ed25519"));
        }
    }
}
