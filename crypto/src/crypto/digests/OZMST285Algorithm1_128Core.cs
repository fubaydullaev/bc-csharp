using System;
namespace Org.BouncyCastle.Crypto.Digests
{
/// <summary>Explicit packed-nibble transform only, not a complete message hash/MAC.
/// Four 16-byte inputs, high nibble first, row-major 4x8. Literal second-nibble R
/// must be even in 4..10. Returns next state[16] || next round key[16]. Protect
/// the sensitive round key; this is not a wire format or original-key approval.
/// Owned scratch is cleared; complete managed/runtime erasure is not guaranteed.
/// </summary>
public static class OzMSt285Algorithm1_128Core
{
    public static byte[] Transform(byte[] state,byte[] block,byte[] roundKey,byte[] key)
    {
        Require16(state);Require16(block);Require16(roundKey);Require16(key);
        int[][] buffers=new int[9][];
        try {
            for(int i=0;i<buffers.Length;++i)buffers[i]=new int[32];
            unpack(state,buffers[0]);unpack(block,buffers[1]);unpack(roundKey,buffers[2]);unpack(key,buffers[3]);
            int r=buffers[3][1];
            if((r&1)!=0||r<4||r>10)throw new ArgumentException("Invalid second-nibble R");
            process(buffers);byte[] result=new byte[32];pack(buffers[0],result,0);pack(buffers[2],result,16);return result;
        } finally { foreach(int[] buffer in buffers)if(buffer!=null)Array.Clear(buffer,0,buffer.Length); }
    }

    /// <summary>Hash message blocks with explicitly serialized 32- or 64-byte trailers.
    /// Returns only the final 16-byte state. No normative trailer encoding is selected.</summary>
    public static byte[] DigestFramed(byte[] message, byte[] trailers, byte[] key)
    {
        Require16(key);
        if (message == null || trailers == null ||
            (trailers.Length != 32 && trailers.Length != 64))
            throw new ArgumentException("Explicit 32- or 64-byte trailers required");

        byte[] state = new byte[16], roundKey = (byte[])key.Clone(), block = new byte[16];
        int messageBlocks = message.Length / 16 + (message.Length % 16 == 0 ? 0 : 1);
        try
        {
            for (int i = 0; i < messageBlocks + trailers.Length / 16; i++)
            {
                Array.Clear(block, 0, block.Length);
                if (i < messageBlocks)
                {
                    int offset = 16 * i;
                    Array.Copy(message, offset, block, 0, System.Math.Min(16, message.Length - offset));
                }
                else
                {
                    Array.Copy(trailers, 16 * (i - messageBlocks), block, 0, 16);
                }
                if (i == 0)
                {
                    Array.Copy(block, 0, state, 0, 16);
                }
                else
                {
                    byte[] next = Transform(state, block, roundKey, key);
                    try
                    {
                        Array.Copy(next, 0, state, 0, 16);
                        Array.Copy(next, 16, roundKey, 0, 16);
                    }
                    finally
                    {
                        Array.Clear(next, 0, next.Length);
                    }
                }
            }
            return (byte[])state.Clone();
        }
        finally
        {
            Array.Clear(state, 0, state.Length);
            Array.Clear(roundKey, 0, roundKey.Length);
            Array.Clear(block, 0, block.Length);
        }
    }

    private static void Require16(byte[] value)
    { if(value==null||value.Length!=16)throw new ArgumentException("Expected 16 packed bytes"); }

    private static void unpack(byte[] input, int[] output)
    {
        for (int i=0;i<16;++i) { output[2*i]=(input[i]&255)>>4; output[2*i+1]=input[i]&15; }
    }
    private static void pack(int[] input, byte[] output, int offset)
    {
        for (int i=0;i<16;++i) output[offset+i]=(byte)((input[2*i]<<4)|input[2*i+1]);
    }
    private static int inverse(int value)
    {
        int result=1;
        for (int i=0;i<3;++i) result=(result*(2-value*result))&15;
        return result;
    }
    private static int sum(int[] values)
    {
        int result=0;for(int i=0;i<32;++i)result+=values[i];return result&15;
    }
    private static int product(int[] values,int other)
    {
        int result=1;for(int i=0;i<32;++i)result=(result*(values[i]|1))&15;
        if(result==((other+1)&15)||result==((-other-1)&15))result=(result+10)&15;
        return result;
    }
    private static void firstPower(int[] a,int[] b,int total,int k,int r,int[] output)
    {
        for(int i=0;i<32;++i)output[i]=-((total|1)+2*b[i])*a[i]*inverse(k+(r-2)*a[i])&15;
    }
    private static void nextPower(int[] a,int[] b,int total,int k,int r,int[] output)
    {
        for(int i=0;i<32;++i) {
            int aa=((total|1)+2*b[i])&15,bb=(k-2*a[i])&15;
            int value=(-aa*a[i]*inverse(bb+r*a[i]))&15;
            if(value==0)value=(aa+bb)&15;
            output[i]=(-aa*value*inverse(bb+r*value))&15;
        }
    }
    private static void pair(int[] a,int[] b,int r,int[] first,int[] second)
    {
        int ja=sum(a),jb=sum(b),ka=product(a,jb),kb=product(b,ja);
        firstPower(a,b,jb,ka,r,first);firstPower(b,a,ja,kb,r,second);
        int j2a=sum(first),j2b=sum(second),k2a=product(first,j2b),k2b=product(second,j2a);
        nextPower(first,second,(jb+j2b)&15,(ka*k2a)&15,r,a);
        nextPower(second,first,(ja+j2a)&15,(kb*k2b)&15,r,b);
    }
    private static void mix(int[] state,int[] key,int[] output)
    {
        for(int half=0;half<8;half+=4)for(int col=0;col<4;++col) {
            int keySum=0,stateSum=0;
            for(int i=0;i<4;++i) { keySum+=key[i*8+col+half];stateSum+=state[i*8+col+half]; }
            for(int row=0;row<4;++row) {
                int index=row*8+col+half,total=state[index]*keySum;
                if(row==col) {
                    for(int i=0;i<4;++i)if(i!=col)total-=state[i*8+i+half]*key[i*8+col+half];
                } else {
                    total+=key[index]*stateSum;
                    for(int i=0;i<4;++i)if(i!=row&&i!=col)total-=state[row*8+i+half]*key[i*8+col+half];
                }
                output[index]=total&15;
            }
        }
        Array.Copy(output,state,32);
    }
    private static void shift(int[] state,bool key,int[] rows,int[] output)
    {
        for(int row=0;row<4;++row)for(int col=0;col<8;++col)
            rows[row*8+(col+(key?4-row:row+1))%8]=state[row*8+col];
        for(int row=0;row<4;++row)for(int col=0;col<8;++col) {
            int amount=key?(col%4==0?0:col%4-4):col%4+1;
            output[((row+amount+4)%4)*8+col]=rows[row*8+col];
        }
        Array.Copy(output,state,32);
    }
    private static void compress(int[] state,int[] other)
    { for(int i=0;i<32;++i)state[i]^=other[i]; }
    private static void process(int[][] buffers)
    {
        int[] h=buffers[0],block=buffers[1],ke=buffers[2],key=buffers[3];
        int[] first=buffers[4],second=buffers[5],rows=buffers[6],temp=buffers[7],other=buffers[8];
        int r=key[1];Array.Copy(block,other,32);pair(h,other,r,first,second);compress(h,other);
        for(int round=1;round<=10;++round) {
            mix(h,ke,temp);pair(h,ke,r,first,second);shift(h,false,rows,temp);shift(ke,true,rows,temp);
            if(round==8) { Array.Copy(block,other,32);pair(h,other,r,first,second);compress(h,other); }
            else pair(h,ke,r,first,second);
            for(int i=0;i<32;++i) {
                if(ke[i]==0&&(key[i]&1)==0)ke[i]=2;
                else if((ke[i]&1)!=(key[i]&1))ke[i]=(ke[i]-1)&15;
            }
            if(round==9) { Array.Copy(block,other,32);pair(h,other,r,first,second);compress(h,other); }
        }
    }
}
}
