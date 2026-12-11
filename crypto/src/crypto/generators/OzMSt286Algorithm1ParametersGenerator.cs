using System;
using System.Collections.Generic;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Generators
{
    /// <summary>Bounded numerical source 1092:2009 section 5.2.1–2 construction.
    /// Sampling is an implementation choice. Variable-time; no hardware/hash/production approval.</summary>
    public sealed class OzMSt286Algorithm1ParametersGenerator
    {
        public enum ModulePolicy { SoftwareHybridHardware=1, SpecialHardware=2 }
        private static readonly BigInteger One=BigInteger.One,Two=BigInteger.Two;
        private static readonly int[] SmallPrimes={2,3,5,7,11,13,17,19,23,29,31,37,41,43,47};

        public sealed class GenerationLimits
        {
            public int MaxCandidates { get; }
            public int MaxModulusCandidatesPerOrder { get; }
            public int MaxRandomDraws { get; }
            public GenerationLimits(int maxCandidates,int maxModulusCandidatesPerOrder,int maxRandomDraws)
            {
                if(maxCandidates<=0 || maxCandidates>65536 || maxModulusCandidatesPerOrder<=0
                    || maxModulusCandidatesPerOrder>65536 || maxRandomDraws<=0 || maxRandomDraws>4194304)
                    throw new ArgumentException("Unsupported domain generation limits");
                MaxCandidates=maxCandidates;MaxModulusCandidatesPerOrder=maxModulusCandidatesPerOrder;
                MaxRandomDraws=maxRandomDraws;
            }
        }
        /// <summary>Provenance can be sensitive; immutable integers cannot be reliably erased.</summary>
        public sealed class Result
        {
            public OzMSt286Algorithm1Parameters Parameters { get; }
            public BigInteger H { get; }
            public BigInteger Cofactor { get; }
            public int CandidateCount { get; }
            public int RandomDrawCount { get; }
            public ModulePolicy Policy { get; }
            internal Result(OzMSt286Algorithm1Parameters parameters,BigInteger h,BigInteger cofactor,
                int candidates,int draws,ModulePolicy policy)
            {
                Parameters=parameters;H=h;Cofactor=cofactor;
                CandidateCount=candidates;RandomDrawCount=draws;Policy=policy;
            }
        }
        private readonly int pBits,qBits;
        private readonly ModulePolicy policy;
        private readonly SecureRandom random;
        private readonly GenerationLimits limits;

        public OzMSt286Algorithm1ParametersGenerator(int pBits,int qBits,ModulePolicy policy,
            SecureRandom random,GenerationLimits limits)
        {
            if((policy!=ModulePolicy.SoftwareHybridHardware && policy!=ModulePolicy.SpecialHardware)
                || (qBits!=255 && qBits!=256) || pBits<(policy==ModulePolicy.SpecialHardware?256:1024)
                || pBits>4096 || pBits<=qBits)
                throw new ArgumentException("Explicit domain sizes and module policy required");
            this.random=random ?? throw new ArgumentNullException(nameof(random));
            this.limits=limits ?? throw new ArgumentNullException(nameof(limits));
            this.pBits=pBits;this.qBits=qBits;this.policy=policy;
        }
        public OzMSt286Algorithm1Parameters GenerateParameters() => GenerateWithProvenance().Parameters;
        public Result GenerateWithProvenance()
        {
            var budget=new Budget(random,limits);
            BigInteger p=null,q=null,cofactor=null;
            for(;;)
            {
                budget.Candidate();
                q=One.ShiftLeft(qBits-1).Add(budget.Sample(One.ShiftLeft(qBits-2)).ShiftLeft(1)).Add(One);
                if(!ProbablyPrime(q,budget)) continue;
                BigInteger denominator=q.ShiftLeft(1);
                BigInteger low=One.ShiftLeft(pBits-1).Subtract(One).Add(denominator).Subtract(One).Divide(denominator);
                BigInteger high=One.ShiftLeft(pBits).Subtract(Two).Divide(denominator);
                if(low.CompareTo(high)>0) continue;
                BigInteger size=high.Subtract(low).Add(One);
                int trials=size.Min(BigInteger.ValueOf(limits.MaxModulusCandidatesPerOrder)).IntValue;
                List<BigInteger> available=null;
                if(size.CompareTo(BigInteger.ValueOf(128))<=0)
                {
                    available=new List<BigInteger>();
                    for(int i=0;i<size.IntValue;++i) available.Add(low.Add(BigInteger.ValueOf(i)));
                }
                bool found=false;
                for(int i=0;i<trials;++i)
                {
                    budget.Candidate();
                    BigInteger t;
                    if(available==null) t=low.Add(budget.Sample(size));
                    else
                    {
                        int index=budget.Sample(BigInteger.ValueOf(available.Count)).IntValue;
                        t=available[index];available.RemoveAt(index);
                    }
                    cofactor=t.ShiftLeft(1);p=cofactor.Multiply(q).Add(One);
                    if(ProbablyPrime(p,budget)) { found=true;break; }
                }
                if(found) break;
            }
            BigInteger r=budget.Sample(q.Subtract(One)).Add(One),inverse=r.ModInverse(p);
            for(;;)
            {
                budget.Candidate();
                BigInteger h=budget.Sample(p.Subtract(One)).Add(One);
                BigInteger image=One.Add(r.Multiply(h)).Mod(p);
                if(image.SignValue==0) continue;
                // f_R(a)=1+Ra identifies parametric powers with ordinary powers.
                BigInteger g=image.ModPow(cofactor,p).Subtract(One).Multiply(inverse).Mod(p);
                if(g.SignValue==0 || !One.Add(r.Multiply(g)).Mod(p).ModPow(q,p).Equals(One)) continue;
                var parameters=new OzMSt286Algorithm1Parameters(p,q,r,g);
                return new Result(parameters,h,cofactor,budget.Candidates,budget.Draws,policy);
            }
        }
        private static bool ProbablyPrime(BigInteger n,Budget budget)
        {
            foreach(int prime in SmallPrimes) if(n.Mod(BigInteger.ValueOf(prime)).SignValue==0) return false;
            for(int i=0;i<64;++i)
                if(!Primes.IsMRProbablePrimeToBase(n,budget.Sample(n.Subtract(BigInteger.Three)).Add(Two))) return false;
            return true;
        }
        private sealed class Budget
        {
            private readonly SecureRandom random;
            private readonly GenerationLimits limits;
            public int Candidates { get; private set; }
            public int Draws { get; private set; }
            public Budget(SecureRandom random,GenerationLimits limits) { this.random=random;this.limits=limits; }
            public void Candidate()
            {
                if(Candidates>=limits.MaxCandidates) throw new InvalidOperationException("Domain candidate bound exhausted");
                ++Candidates;
            }
            public BigInteger Sample(BigInteger upper)
            {
                int bits=upper.Subtract(One).BitLength;
                byte[] bytes=new byte[System.Math.Max(1,(bits+7)/8)];int unused=bytes.Length*8-bits;
                try
                {
                    for(;;)
                    {
                        if(Draws>=limits.MaxRandomDraws) throw new InvalidOperationException("Domain random draw bound exhausted");
                        ++Draws;random.NextBytes(bytes);bytes[0]&=(byte)(255>>unused);
                        var value=new BigInteger(1,bytes);
                        if(value.CompareTo(upper)<0) return value;
                    }
                }
                finally { Arrays.Fill(bytes,(byte)0); }
            }
        }
    }
}
