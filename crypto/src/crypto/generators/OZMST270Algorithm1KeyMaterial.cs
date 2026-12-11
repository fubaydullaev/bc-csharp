using System;

namespace Org.BouncyCastle.Crypto.Generators
{
    /// <summary>Explicit 270 algorithm 1 key preparation. No default hash/profile,
    /// refresh period or asserted security strength. Returned K || Kf is input
    /// to the explicit block engine, whose expansion validation is separate.</summary>
    public static class OzMSt270Algorithm1KeyMaterial
    {
        // Callback arrays are owned temporaries cleared after success/failure.
        // Write 32 output bytes and return 32; exceptions propagate. The caller
        // must protect any retained copies; managed runtime erasure is limited.
        public delegate int InitialHash(byte[] input, byte[] output);
        public delegate int RefreshHash(byte[] key, byte[] input, byte[] output);

        public static byte[] Prepare(byte[] input, InitialHash hash)
        {
            if (input == null || (input.Length != 32 && input.Length != 64))
                throw new ArgumentException("Expected 32 or 64 key bytes", nameof(input));
            if (input.Length == 64) return (byte[])input.Clone();
            if (hash == null) throw new ArgumentNullException(nameof(hash));
            byte[] snapshot=null, message=null, output=null;
            try
            {
                snapshot=(byte[])input.Clone(); message=(byte[])snapshot.Clone(); output=new byte[32];
                if (hash(message,output) != 32)
                    throw new ArgumentException("Hash must return exactly 32 bytes", nameof(hash));
                byte[] result=new byte[64];
                Array.Copy(snapshot,0,result,0,32); Array.Copy(output,0,result,32,32);
                return result;
            }
            finally
            {
                if (snapshot != null) Array.Clear(snapshot,0,snapshot.Length); if (message != null) Array.Clear(message,0,message.Length);
                if (output != null) Array.Clear(output,0,output.Length);
            }
        }

        // Keep K, replace Kf with keyed hash(K, previous Kf). Explicit operation;
        // no automatic refresh, IV generation, counter or peer synchronization.
        public static byte[] Refresh(byte[] input, RefreshHash hash)
        {
            if (input == null || input.Length != 64)
                throw new ArgumentException("Expected 64 key bytes", nameof(input));
            if (hash == null) throw new ArgumentNullException(nameof(hash));
            byte[] snapshot=null, key=null, message=null, output=null;
            try
            {
                snapshot=(byte[])input.Clone(); key=new byte[32]; message=new byte[32]; output=new byte[32];
                Array.Copy(snapshot,0,key,0,32); Array.Copy(snapshot,32,message,0,32);
                if (hash(key,message,output) != 32)
                    throw new ArgumentException("Hash must return exactly 32 bytes", nameof(hash));
                byte[] result=new byte[64];
                Array.Copy(snapshot,0,result,0,32); Array.Copy(output,0,result,32,32);
                return result;
            }
            finally
            {
                if (snapshot != null) Array.Clear(snapshot,0,snapshot.Length); if (key != null) Array.Clear(key,0,key.Length);
                if (message != null) Array.Clear(message,0,message.Length); if (output != null) Array.Clear(output,0,output.Length);
            }
        }
    }
}
