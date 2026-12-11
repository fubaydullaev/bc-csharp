using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
namespace Org.BouncyCastle.Crypto.Engines
{
    /**
     * Experimental variable-time O‘zMSt 270 algorithm 1 explicit-session engine.
     * Key is 64-byte K||Kf. The schedule interpretation must be selected explicitly:
     * section 5.4.5 and Annex A disagree on rotation direction. No production OID or
     * security strength is asserted. Managed BigInteger temporaries cannot be wiped.
     */
    public sealed class OzMSt270Algorithm1Engine : IBlockCipher
    {
        public enum Schedule { AnnexALeft83 = 1, ClauseRight83 = 2 }
        private const int SBOX=288, INVERSE=800, ENCRYPT_MATRIX=1312, DECRYPT_MATRIX=1344, STATE_SIZE=1376;
        private readonly Schedule schedule;
        private int[] state;
        private bool encrypting;

        public OzMSt270Algorithm1Engine(Schedule schedule)
        {
            if (schedule != Schedule.AnnexALeft83 && schedule != Schedule.ClauseRight83) throw new ArgumentException("Explicit schedule interpretation required");
            this.schedule=schedule;
        }
        public string AlgorithmName => schedule == Schedule.AnnexALeft83 ? "OZMST270-ALG1-ANNEX-A" : "OZMST270-ALG1-CLAUSE";
        public int GetBlockSize() { return 32; }
        public void Init(bool forEncryption, ICipherParameters parameters)
        {
            Clear();
            if (!(parameters is KeyParameter)) throw new ArgumentException("Explicit 64-byte K||Kf required");
            byte[] key=((KeyParameter)parameters).GetKey();
            try
            {
                if (key.Length != 64) throw new ArgumentException("Explicit 64-byte K||Kf required");
                int[] candidate=Expand(key);
                state=candidate;encrypting=forEncryption;
            }
            finally { Arrays.Fill(key,(byte)0); }
        }
        /** Reset preserves the key; use Clear for explicit erasure. */
        public void Reset() { }
        /** Explicit best-effort erasure of the owned expanded-key array. */
        public void Clear()
        {
            if (state != null) { Arrays.Fill(state,0);state=null; }
        }
        public int ProcessBlock(byte[] inBuf, int inOff, byte[] outBuf, int outOff)
        {
            if (state == null) throw new InvalidOperationException("OZMST algorithm 1 not initialized");
            if (inBuf == null || inOff < 0 || inOff > inBuf.Length-32) throw new DataLengthException("Input buffer too short");
            if (outBuf == null || outOff < 0 || outOff > outBuf.Length-32) throw new OutputLengthException("Output buffer too short");
            int[] h=new int[32];
            try
            {
                for (int i=0;i<32;++i) h[i]=inBuf[inOff+i]&255;
                Transform(h);
                for (int i=0;i<32;++i) outBuf[outOff+i]=(byte)h[i];
                return 32;
            }
            finally { Arrays.Fill(h,0); }
        }
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (state == null) throw new InvalidOperationException("OZMST algorithm 1 not initialized");
            if (input.Length < 32) throw new DataLengthException("Input buffer too short");
            if (output.Length < 32) throw new OutputLengthException("Output buffer too short");
            int[] h=new int[32];
            try
            {
                for(int i=0;i<32;++i) h[i]=input[i];
                Transform(h);
                for(int i=0;i<32;++i) output[i]=(byte)h[i];
                return 32;
            }
            finally { Arrays.Fill(h,0); }
        }
#endif
        private void Transform(int[] h)
        {
                if (encrypting)
                {
                    for (int round=0;round<8;++round)
                    {
                        AddKey(h,round);Mix(h,ENCRYPT_MATRIX);Shift(h,false);
                        for (int i=0;i<32;++i) h[i]=state[SBOX+256*(round%2)+h[i]];
                    }
                    AddKey(h,8);Mix(h,ENCRYPT_MATRIX);
                }
                else
                {
                    Mix(h,DECRYPT_MATRIX);AddKey(h,8);
                    for (int round=7;round>=0;--round)
                    {
                        for (int i=0;i<32;++i) h[i]=state[INVERSE+256*(round%2)+h[i]];
                        Shift(h,true);Mix(h,DECRYPT_MATRIX);AddKey(h,round);
                    }
                }
        }
        private void AddKey(int[] h, int round)
        { for (int i=0;i<32;++i) h[i]^=state[32*round+i]; }
        private int[] Expand(byte[] key)
        {
            byte[] kb=Arrays.CopyOfRange(key,0,32),fb=Arrays.CopyOfRange(key,32,64),tb=Arrays.CopyOfRange(key,40,64);
            byte[] bytes=null,rotated=new byte[84];int[] result=new int[STATE_SIZE],k1=null,k2=null,inverse=null;
            bool success=false;
            try
            {
                BigInteger k=new BigInteger(1,kb),f=new BigInteger(1,fb),tail=new BigInteger(1,tb);
                BigInteger expanded=k.Add(tail.Multiply(BigInteger.One.Add(f.Multiply(k))));
                if (expanded.BitLength<672) throw new ArgumentException("Session expansion shorter than 672 significant bits");
                expanded=expanded.ShiftRight(expanded.BitLength-672);bytes=BigIntegers.AsUnsignedByteArray(84,expanded);
                Substitution(bytes,76,result,SBOX,INVERSE);Substitution(bytes,80,result,SBOX+256,INVERSE+256);
                k1=SessionMatrix(bytes,44);k2=SessionMatrix(bytes,54);
                inverse=InvertDia(k1);Array.Copy(inverse,0,result,ENCRYPT_MATRIX,16);Arrays.Fill(inverse,0);
                inverse=InvertDia(k2);Array.Copy(inverse,0,result,DECRYPT_MATRIX+16,16);
                Array.Copy(k2,0,result,ENCRYPT_MATRIX+16,16);Array.Copy(k1,0,result,DECRYPT_MATRIX,16);
                int amount=schedule==Schedule.AnnexALeft83 ? 83 : 672-83;
                for (int round=0;round<9;++round)
                {
                    for(int i=0;i<32;++i) result[32*round+i]=bytes[i]&255;
                    for(int i=0;i<84;++i) rotated[i]=unchecked((byte)(((bytes[(i+amount/8)%84]&255)<<(amount%8))|
                        ((bytes[(i+amount/8+1)%84]&255)>>(8-amount%8))));
                    byte[] swap=bytes;bytes=rotated;rotated=swap;
                }
                success=true;return result;
            }
            finally
            {
                Arrays.Fill(kb,(byte)0);Arrays.Fill(fb,(byte)0);Arrays.Fill(tb,(byte)0);
                if(bytes!=null) Arrays.Fill(bytes,(byte)0);Arrays.Fill(rotated,(byte)0);
                if(k1!=null) Arrays.Fill(k1,0);if(k2!=null) Arrays.Fill(k2,0);if(inverse!=null) Arrays.Fill(inverse,0);
                if(!success) Arrays.Fill(result,0);
            }
        }
        private static int Multiply(int x,int y,int r) { return (x+y+r*x*y)%257; }
        private static void Substitution(byte[] b,int offset,int[] output,int forward,int backward)
        {
            int d=System.Math.Max(3,b[offset]&255),r=System.Math.Max(1,b[offset+1]&255),l=System.Math.Max(1,b[offset+2]&255),distance=System.Math.Max(1,b[offset+3]&255);
            if((d&1)==0) d=d%4==0 ? d-1 : d+1;
            if((d-1)%4==0) d-=2;
            for(int i=0;i<256;++i)
            {
                int x=(i+l)%256+1,value=0;
                for(int bit=7;bit>=0;--bit) { value=Multiply(value,value,r);if(((d>>bit)&1)!=0) value=Multiply(value,x,r); }
                output[forward+i]=value%256;
            }
            for(int i=1;i<256;++i)
            {
                if(output[forward+i]==i || System.Math.Abs(output[forward+i]-output[forward+i-1])<8)
                {
                    int j=(i+256-distance)%256,temp=output[forward+i];output[forward+i]=output[forward+j];output[forward+j]=temp;
                    distance=(distance+256-5)%256;
                }
            }
            for(int i=0;i<256;++i) output[backward+output[forward+i]]=i;
        }
        private static int[] SessionMatrix(byte[] source,int offset)
        {
            int[] d=new int[10];
            for(int i=0;i<10;++i) { d[i]=source[offset+i]&255;if(d[i]==0) d[i]=255; }
            if((d[6]&1)==0) --d[6];
            if(((d[6]+d[0]+d[8]+d[3]+d[5])&1)==0) d[8]=(d[8]-1)&255;
            if(((d[6]+d[1]+d[3]+d[9]+d[4])&1)==0) d[9]=(d[9]-1)&255;
            if(((d[6]+d[2]+d[3]+d[4]+d[7])&1)==0) d[7]=(d[7]-1)&255;
            int[] result={d[6],d[0],d[1],d[2],d[3],d[6],d[3],d[3],d[4],d[5],d[6],d[4],d[7],d[8],d[9],d[6]};
            Arrays.Fill(d,0);return result;
        }
        private static int[] Phi(int[] a)
        {
            int[] outBuf=new int[16];
            for(int r=0;r<4;++r) for(int c=0;c<4;++c)
            {
                int value=-a[4*r+c];if(r==c) { value=0;for(int i=0;i<4;++i) value+=a[4*i+c]; }
                outBuf[4*r+c]=value&255;
            }
            return outBuf;
        }
        private static int[] InvertDia(int[] a)
        {
            int[] transformed=Phi(a),work=new int[32],inverse=new int[16];
            try
            {
                for(int r=0;r<4;++r) for(int c=0;c<8;++c) work[8*r+c]=c<4 ? transformed[4*r+c] : (r==c-4 ? 1 : 0);
                for(int c=0;c<4;++c)
                {
                    int pivot=c;while(pivot<4 && (work[8*pivot+c]&1)==0) ++pivot;
                    if(pivot==4) throw new ArgumentException("Noninvertible session matrix");
                    for(int j=0;j<8;++j) { int temp=work[8*c+j];work[8*c+j]=work[8*pivot+j];work[8*pivot+j]=temp; }
                    int inv=1;for(int i=0;i<7;++i) inv=(inv*inv*work[8*c+c])&255;
                    for(int j=0;j<8;++j) work[8*c+j]=work[8*c+j]*inv&255;
                    for(int r=0;r<4;++r) if(r!=c)
                    {
                        int factor=work[8*r+c];for(int j=0;j<8;++j) work[8*r+j]=(work[8*r+j]-factor*work[8*c+j])&255;
                    }
                }
                for(int r=0;r<4;++r) for(int c=0;c<4;++c) inverse[4*r+c]=work[8*r+c+4];
                return Phi(inverse);
            }
            finally { Arrays.Fill(transformed,0);Arrays.Fill(work,0);Arrays.Fill(inverse,0); }
        }
        private void Mix(int[] h,int matrixOffset)
        {
            int[] outBuf=new int[32];
            for(int half=0;half<2;++half) for(int r=0;r<4;++r) for(int c=0;c<4;++c)
            {
                int ho=16*half,ko=matrixOffset+16*half,sum=0;for(int i=0;i<4;++i) sum+=state[ko+4*i+c];
                int value=h[ho+4*r+c]*sum;
                if(r==c) { for(int i=0;i<4;++i) if(i!=r) value-=h[ho+4*i+i]*state[ko+4*i+c]; }
                else
                {
                    sum=0;for(int i=0;i<4;++i) sum+=h[ho+4*i+r];value+=state[ko+4*r+c]*sum;
                    for(int i=0;i<4;++i) if(i!=r && i!=c) value-=h[ho+4*r+i]*state[ko+4*i+c];
                }
                outBuf[ho+4*r+c]=value&255;
            }
            Array.Copy(outBuf,0,h,0,32);Arrays.Fill(outBuf,0);
        }
        private static void Shift(int[] h,bool inverse)
        {
            int[] temp=new int[32],outBuf=new int[32];
            for(int r=0;r<8;++r) for(int c=0;c<4;++c) temp[4*r+c]=inverse ? h[4*r+(c+r+1)%4] : h[4*((r+8-c-1)%8)+c];
            for(int r=0;r<8;++r) for(int c=0;c<4;++c) outBuf[4*r+c]=inverse ? temp[4*((r+c+1)%8)+c] : temp[4*r+(c+4-(r+1)%4)%4];
            Array.Copy(outBuf,0,h,0,32);Arrays.Fill(temp,0);Arrays.Fill(outBuf,0);
        }
    }
}
