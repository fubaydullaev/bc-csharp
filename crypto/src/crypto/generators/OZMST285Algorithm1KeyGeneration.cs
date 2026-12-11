using System;
using Org.BouncyCastle.Security;
namespace Org.BouncyCastle.Crypto.Generators
{
/// <summary>Explicit functional policy for actual section 6.2.3 mixing maps.
/// Not normative DIA approval, a production profile or a constant-time claim.
/// Reports/attempt counts are key-derived information; do not log secrets.
/// Owned arrays are cleared; caller, RNG and runtime copies may remain.
/// </summary>
public static class OzMSt285Algorithm1KeyGeneration
{
    public enum ElementWidth { Nibbles128, Bytes256 }
    public sealed class Report
    {
        public bool RInRange { get; }
        public int LeftMixingRank { get; }
        public int RightMixingRank { get; }
        public bool FunctionalValid => RInRange && LeftMixingRank==16 && RightMixingRank==16;
        internal Report(bool r,int left,int right) { RInRange=r;LeftMixingRank=left;RightMixingRank=right; }
    }
    /// <summary>Owns storage until disposed. Returned copies belong to caller.</summary>
    public sealed class Result : IDisposable
    {
        private byte[] key;
        private readonly object sync=new object();
        public int Attempts { get; }
        internal Result(byte[] candidate,int count) { key=(byte[])candidate.Clone();Attempts=count; }
        public byte[] GetKey() { lock(sync) { if(key==null)throw new ObjectDisposedException(nameof(Result));return (byte[])key.Clone(); } }
        public void Dispose() { lock(sync) { if(key!=null) { Array.Clear(key,0,key.Length);key=null; } } }
    }
    public sealed class GenerationLimitException : InvalidOperationException
    {
        public int Attempts { get; }
        internal GenerationLimitException(int count) : base("Functional key attempt limit") { Attempts=count; }
    }
    private static int Length(ElementWidth width)
    {
        switch(width) {
        case ElementWidth.Nibbles128:return 16;
        case ElementWidth.Bytes256:return 32;
        default:throw new ArgumentException("Explicit element width required",nameof(width));
        }
    }
    public static Report Inspect(byte[] key,ElementWidth width)
    {
        int size=Length(width);
        if(key==null || key.Length!=size)throw new ArgumentException("Incorrect packed key length",nameof(key));
        int[] values=new int[32];
        try {
            for(int i=0;i<32;++i)values[i]=size==32?key[i]:((key[i/2]&255) >> ((i&1)==0?4:0))&15;
            int r=values[1];return new Report((r&1)==0 && (size==16?r>=4 && r<=10:r>=10 && r<=120),rank(values,0),rank(values,4));
        } finally { Array.Clear(values,0,values.Length); }
    }
    /// <summary>Trusted caller CSPRNG, explicit width and limit in 1..65536.
    /// Each full-key request counts, including R rejection. RNG exceptions
    /// propagate; no partial key escapes. No production strength is asserted.</summary>
    public static Result Generate(ElementWidth width,SecureRandom random,int maxAttempts)
    {
        int size=Length(width);
        if(random==null || maxAttempts<1 || maxAttempts>65536)throw new ArgumentException("Invalid generation configuration");
        byte[] candidate=new byte[size];
        try {
            for(int attempt=1;attempt<=maxAttempts;++attempt) {
                Array.Clear(candidate,0,candidate.Length);random.NextBytes(candidate);
                if(size==16)candidate[0]=(byte)((candidate[0]&240)|(4+2*(candidate[0]&3)));
                else { int raw=candidate[1];if(raw>=224)continue;candidate[1]=(byte)(10+2*(raw%56)); }
                if(Inspect(candidate,width).FunctionalValid)return new Result(candidate,attempt);
            }
            throw new GenerationLimitException(maxAttempts);
        } finally { Array.Clear(candidate,0,candidate.Length); }
    }
    private static int rank(int[] key,int half)
    {
        int[] rows=new int[16],h=new int[16],k=new int[16];
        try {
            for(int r=0;r<4;++r)for(int c=0;c<4;++c)k[4*r+c]=key[8*r+half+c]&1;
            for(int basis=0;basis<16;++basis) {
                Array.Clear(h,0,h.Length);h[basis]=1;
                for(int r=0;r<4;++r)for(int c=0;c<4;++c) {
                    int keySum=0,stateSum=0;
                    for(int i=0;i<4;++i){ keySum+=k[4*i+c];stateSum+=h[4*i+c]; }
                    int value=h[4*r+c]*keySum;
                    if(r==c) { for(int i=0;i<4;++i)if(i!=c)value-=h[4*i+i]*k[4*i+c]; }
                    else {
                        value+=k[4*r+c]*stateSum;
                        for(int i=0;i<4;++i)if(i!=r && i!=c)value-=h[4*r+i]*k[4*i+c];
                    }
                    rows[4*r+c]|=(value&1)<<basis;
                }
            }
            int rank=0;
            for(int column=0;column<16;++column) {
                int pivot=rank;
                while(pivot<16 && (rows[pivot]&(1<<column))==0)++pivot;
                if(pivot==16)continue;
                int swap=rows[rank];rows[rank]=rows[pivot];rows[pivot]=swap;
                for(int i=rank+1;i<16;++i)if((rows[i]&(1<<column))!=0)rows[i]^=rows[rank];
                ++rank;
            }
            return rank;
        } finally { Array.Clear(rows,0,rows.Length);Array.Clear(h,0,h.Length);Array.Clear(k,0,k.Length); }
    }
}
}
