// SPDX-License-Identifier: MIT
using System;
using System.IO;
using System.Linq;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Security;
using GeneratorMode = Org.BouncyCastle.Crypto.Parameters.OzMSt286Algorithm1KeyGenerationParameters.GeneratorMode;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Encoding = Org.BouncyCastle.Crypto.Signers.OzMSt286Algorithm1MessageSigner.Encoding;
using InputMode = Org.BouncyCastle.Crypto.Signers.OzMSt286Algorithm1MessageSigner.InputMode;
class Ozmst286Alg1FactoryInterop
{
    sealed class SequenceRandom : SecureRandom
    {
        readonly BigInteger[] values;public int Calls;public byte[] Last;
        public SequenceRandom(params BigInteger[] values) { this.values=values; }
        public override void NextBytes(byte[] bytes)
        {
            Last=bytes;
            if(Calls>=values.Length) { Arrays.Fill(bytes,(byte)127);throw new InvalidOperationException("Unexpected RNG request"); }
            Array.Copy(BigIntegers.AsUnsignedByteArray(bytes.Length,values[Calls++]),bytes,bytes.Length);
        }
    }
    static void Check(bool b,string message) { if(!b) throw new ArgumentException(message); }
    static BigInteger N(string s) { Check(s.Length>0 && s.All(Uri.IsHexDigit),"Malformed integer");return new BigInteger(s,16); }
    static byte[] Hash(byte[] table,byte[] input)
    {
        var hash=new OzMSt285Algorithm2Digest(table);var result=new byte[32];
        hash.BlockUpdate(input,0,input.Length);hash.DoFinal(result,0);return result;
    }
    static byte[] Minimal(BigInteger value)
    {
        byte[] b=value.ToByteArray();return b.Length>1 && b[0]==0?Arrays.CopyOfRange(b,1,b.Length):b;
    }
    static byte[] Sign(ISigner signer,byte[] input)
    { signer.BlockUpdate(input,0,input.Length);return signer.GenerateSignature(); }
    static bool Verify(ISigner signer,byte[] input,byte[] sig)
    { signer.BlockUpdate(input,0,input.Length);return signer.VerifySignature(sig); }
    static void MustFail(Action action)
    { try { action(); } catch(DataLengthException) { return; }throw new Exception("Invalid prehash accepted"); }
    static int Main(string[] args)
    {
        try
        {
            Check(args.Length==1,"Expected BE profile corpus");
            OzMSt286Algorithm1Parameters domain=null;byte[] table=null;int count=0;
            foreach(string line in File.ReadLines(args[0]))
            {
                if(line.StartsWith("# Explicit S-box: ")) { Check(table==null,"Repeated S-box");table=Hex.Decode(line.Substring(18));continue; }
                if(line.StartsWith("#")) continue;
                string[] f=line.Split('|');
                if(f.Length==5 && f[0]=="D" && domain==null)
                { domain=new OzMSt286Algorithm1Parameters(N(f[1]),N(f[2]),N(f[3]),N(f[4]));continue; }
                Check(f.Length==11 && f[0]=="V" && domain!=null && table!=null && table.Length==128,"Malformed profile record");
                Check((f[5]=="-")==(f[10]=="-"),"Mismatched session record");
                BigInteger m=N(f[1]),x=N(f[2]),u=N(f[3]),control=f[5]=="-"?null:N(f[5]);
                bool publicGenerator=u.Equals(BigInteger.One);
                var rng=publicGenerator?new SequenceRandom(x):new SequenceRandom(x,u);
                var generator=new OzMSt286Algorithm1KeyPairGenerator();
                generator.Init(new OzMSt286Algorithm1KeyGenerationParameters(rng,domain,
                    publicGenerator?GeneratorMode.PublicGenerator:GeneratorMode.PrivateGenerator));
                var pair=generator.GenerateKeyPair();var key=(OzMSt286Algorithm1PrivateKeyParameters)pair.Private;
                Check(key.X.Equals(x) && key.U.Equals(u) && Object.ReferenceEquals(pair.Public,key.PublicKey),"Generated secret/pair mismatch");
                Check(rng.Calls==(publicGenerator?1:2) && rng.Last.All(b=>b==0),"RNG use/cleanup mismatch");
                Check(key.PublicKey.Y.Equals(N(f[6])) && key.PublicKey.Z.Equals(N(f[7])),"Public key mismatch");
                BigInteger integer=m.Add(BigInteger.One.Add(m.Multiply(domain.R)).Multiply(x));
                Check(new BigInteger(1,Hash(table,Minimal(integer))).Equals(N(f[4])),"Nonce hash mismatch");
                int p=(domain.P.BitLength+7)/8,q=(domain.Q.BitLength+7)/8;
                byte[] expected=new byte[p+q+(control==null?0:p)];
                Array.Copy(BigIntegers.AsUnsignedByteArray(p,N(f[8])),0,expected,0,p);
                Array.Copy(BigIntegers.AsUnsignedByteArray(q,N(f[9])),0,expected,p,q);
                if(control!=null) Array.Copy(BigIntegers.AsUnsignedByteArray(p,N(f[10])),0,expected,p+q,p);
                var signer=SignerUtilities.GetSigner("NONEwithOZMST286-ALG1-BE-MINIMAL");
                var verifier=SignerUtilities.GetSigner("NONEwithOZMST286-ALG1-BE-MINIMAL".ToLowerInvariant());
                signer.Init(true,new OzMSt286Algorithm1SignatureParameters(key,table,Encoding.BeMinimal,control));verifier.Init(false,new OzMSt286Algorithm1SignatureParameters(key.PublicKey,table,Encoding.BeMinimal,control));
                byte[] digest=BigIntegers.AsUnsignedByteArray(32,m);
                signer.BlockUpdate(digest,0,7);signer.BlockUpdate(digest,7,25);
                Check(signer.GenerateSignature().SequenceEqual(expected),"Signature mismatch");
                Check(Verify(verifier,digest,expected),"Reference verification failed");
                byte[] changed=(byte[])expected.Clone();changed[changed.Length-1]^=1;
                Check(!Verify(verifier,digest,changed),"Changed signature accepted");
                MustFail(()=>{signer.BlockUpdate(digest,0,31);signer.GenerateSignature();});
                MustFail(()=>signer.BlockUpdate(new byte[33],0,33));
                Check(Sign(signer,digest).SequenceEqual(expected),"Prehash recovery failed");
                var messages=SignerUtilities.InitSigner("OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL",true,(ICipherParameters)new OzMSt286Algorithm1SignatureParameters(key,table,Encoding.BeMinimal,control));
                var check=SignerUtilities.InitSigner("OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL",false,(ICipherParameters)new OzMSt286Algorithm1SignatureParameters(key.PublicKey,table,Encoding.BeMinimal,control));
                Check(SignerUtilities.GetObjectIdentifier(signer.AlgorithmName)==null,"Unexpected factory OID");
                byte[] message={1,0,2,3,4,5,6,7};messages.BlockUpdate(message,0,3);messages.BlockUpdate(message,3,5);
                byte[] sig=messages.GenerateSignature();
                Check(Verify(check,message,sig),"Message verification failed");
                Check(Sign(signer,Hash(table,message)).SequenceEqual(sig),"Message/prehash mismatch");
                Check(Verify(check,new byte[0],messages.GenerateSignature()),"Empty message failed");
                ++count;
            }
            Check(count==40,"Expected 40 profile cases");
            var exhausted=new SequenceRandom(Enumerable.Repeat(BigInteger.Zero,128).ToArray());
            var failureGenerator=new OzMSt286Algorithm1KeyPairGenerator();
            failureGenerator.Init(new OzMSt286Algorithm1KeyGenerationParameters(exhausted,domain,GeneratorMode.PublicGenerator));
            bool rejected=false;
            try { failureGenerator.GenerateKeyPair(); } catch(InvalidOperationException) { rejected=true; }
            Check(rejected && exhausted.Calls==128 && exhausted.Last.All(b=>b==0),"Rejection bound/cleanup failed");
            var failed=new SequenceRandom();
            failureGenerator.Init(new OzMSt286Algorithm1KeyGenerationParameters(failed,domain,GeneratorMode.PrivateGenerator));
            rejected=false;
            try { failureGenerator.GenerateKeyPair(); } catch(InvalidOperationException) { rejected=true; }
            Check(rejected && failed.Last.All(b=>b==0),"RNG exception cleanup failed");
            Console.WriteLine("40 C# factory generated-key message/prehash profile cases passed");return 0;
        }
        catch(Exception e) { Console.Error.WriteLine("Message profile rejected: "+e.Message);return 1; }
    }
}
