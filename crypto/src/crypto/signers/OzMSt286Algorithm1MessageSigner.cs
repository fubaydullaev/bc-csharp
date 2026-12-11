using System;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Signers
{
    /** Explicit BE-MINIMAL/algorithm-2-hash prototype, not an ASN.1/PKI profile. */
    public sealed class OzMSt286Algorithm1MessageSigner : ISigner
    {
        public enum Encoding { BeMinimal=1 }
        public enum InputMode { Message, Prehash }
        private const string NAME="OZMST286-ALG1-EXPLICIT-BE";
        private readonly byte[] table;
        private readonly InputMode mode;
        private readonly BigInteger control;
        private readonly OzMSt285Algorithm2Digest digest;
        private readonly byte[] prehash=new byte[32];
        private int used;
        private OzMSt286Algorithm1KeyParameters key;
        private OzMSt286Algorithm1Signer algorithm;
        private bool signing;

        public OzMSt286Algorithm1MessageSigner(byte[] table,Encoding encoding,InputMode mode,BigInteger control)
        {
            if(encoding!=Encoding.BeMinimal || (mode!=InputMode.Message && mode!=InputMode.Prehash) || table==null
                || (control!=null && (control.SignValue<=0 || control.BitLength>256)))
                throw new ArgumentException("Explicit OzMSt profile required");
            this.table=Arrays.Clone(table);this.digest=new OzMSt285Algorithm2Digest(this.table);
            this.mode=mode;this.control=control;
        }
        public string AlgorithmName => NAME;
        public void Init(bool forSigning,ICipherParameters parameters)
        {
            Clear();
            if(parameters is ParametersWithRandom) parameters=((ParametersWithRandom)parameters).Parameters;
            if((forSigning && !(parameters is OzMSt286Algorithm1PrivateKeyParameters))
                || (!forSigning && !(parameters is OzMSt286Algorithm1PublicKeyParameters)))
                throw new ArgumentException("Wrong OzMSt key type");
            OzMSt286Algorithm1KeyParameters candidate=(OzMSt286Algorithm1KeyParameters)parameters;
            OzMSt286Algorithm1Parameters domain=candidate.Parameters;
            if(control!=null && control.CompareTo(domain.Q)>=0) throw new ArgumentException("Control outside range");
            OzMSt286Algorithm1Signer next=domain.CreateSigner();
            this.key=candidate;this.algorithm=next;this.signing=forSigning;
        }
        private void Ready()
        {
            if(key==null) throw new InvalidOperationException("OZMST signer not initialized");
        }
        public void Update(byte input)
        {
            Ready();
            if(mode==InputMode.Message) { digest.Update(input);return; }
            if(used==32) { Reset();throw new DataLengthException("Prehash exceeds 32 bytes"); }
            prehash[used++]=input;
        }
        public void BlockUpdate(byte[] input,int offset,int length)
        {
            Ready();
            if(input==null || offset<0 || length<0 || offset>input.Length-length)
            { Reset();throw new DataLengthException("Invalid input range"); }
            if(mode==InputMode.Message) { digest.BlockUpdate(input,offset,length);return; }
            if(length>32-used) { Reset();throw new DataLengthException("Prehash exceeds 32 bytes"); }
            Array.Copy(input,offset,prehash,used,length);used+=length;
        }
        private byte[] Finish()
        {
            byte[] output=new byte[32];
            if(mode==InputMode.Message) digest.DoFinal(output,0);
            else
            {
                if(used!=32) { Reset();throw new DataLengthException("Prehash must be 32 bytes"); }
                Array.Copy(prehash,0,output,0,32);
            }
            Reset();return output;
        }
        private BigInteger HashInteger(BigInteger value)
        {
            byte[] encoded=value.ToByteArray(),input=encoded,output=new byte[32];
            if(encoded.Length>1 && encoded[0]==0) input=Arrays.CopyOfRange(encoded,1,encoded.Length);
            try
            {
                OzMSt285Algorithm2Digest hash=new OzMSt285Algorithm2Digest(table);
                hash.BlockUpdate(input,0,input.Length);hash.DoFinal(output,0);
                return new BigInteger(1,output);
            }
            finally { Arrays.Fill(encoded,(byte)0);Arrays.Fill(input,(byte)0);Arrays.Fill(output,(byte)0); }
        }
        private sealed class HashAdapter : OzMSt286Algorithm1Signer.IIntegerHash
        {
            private readonly OzMSt286Algorithm1MessageSigner owner;
            internal HashAdapter(OzMSt286Algorithm1MessageSigner owner) { this.owner=owner; }
            public BigInteger Calculate(BigInteger value) { return owner.HashInteger(value); }
        }
    #if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            Ready();
            if(mode==InputMode.Message) { digest.BlockUpdate(input);return; }
            if(input.Length>32-used) { Reset();throw new DataLengthException("Prehash exceeds 32 bytes"); }
            input.CopyTo(prehash.AsSpan(used));used+=input.Length;
        }
    #endif
        public int GetMaxSignatureSize()
        {
            Ready();OzMSt286Algorithm1Parameters p=key.Parameters;
            return ((p.P.BitLength+7)/8)*(control==null?1:2)+(p.Q.BitLength+7)/8;
        }
        public byte[] GenerateSignature()
        {
            Ready();if(!signing) throw new InvalidOperationException("OZMST signer is a verifier");
            byte[] hash=Finish();
            try
            {
                OzMSt286Algorithm1PrivateKeyParameters privateKey=(OzMSt286Algorithm1PrivateKeyParameters)key;
                BigInteger[] values=algorithm.GenerateSignature(new BigInteger(1,hash),privateKey.X,privateKey.U,
                    new HashAdapter(this),control,128);
                int p=(key.Parameters.P.BitLength+7)/8,q=(key.Parameters.Q.BitLength+7)/8;
                byte[] output=new byte[GetMaxSignatureSize()];int offset=0;
                for(int i=0;i<values.Length;++i)
                {
                    byte[] part=BigIntegers.AsUnsignedByteArray(i==1?q:p,values[i]);
                    Array.Copy(part,0,output,offset,part.Length);offset+=part.Length;
                }
                return output;
            }
            finally { Arrays.Fill(hash,(byte)0);Reset(); }
        }
        public bool VerifySignature(byte[] signature)
        {
            Ready();if(signing) throw new InvalidOperationException("OZMST signer is not a verifier");
            byte[] hash=Finish();
            try
            {
                if(signature==null || signature.Length!=GetMaxSignatureSize()) return false;
                int p=(key.Parameters.P.BitLength+7)/8,q=(key.Parameters.Q.BitLength+7)/8;
                BigInteger[] values=new BigInteger[control==null?2:3];
                values[0]=BigIntegers.FromUnsignedByteArray(signature,0,p);
                values[1]=BigIntegers.FromUnsignedByteArray(signature,p,q);
                if(control!=null) values[2]=BigIntegers.FromUnsignedByteArray(signature,p+q,p);
                OzMSt286Algorithm1PublicKeyParameters pub=(OzMSt286Algorithm1PublicKeyParameters)key;
                return algorithm.VerifySignature(new BigInteger(1,hash),new BigInteger[]{pub.Y,pub.Z},values,control);
            }
            finally { Arrays.Fill(hash,(byte)0);Reset(); }
        }
        public void Reset() { digest.Reset();Arrays.Fill(prehash,(byte)0);used=0; }
        // Release key references and input; explicit profile values are retained.
        public void Clear() { Reset();key=null;algorithm=null;signing=false; }
    }
}
