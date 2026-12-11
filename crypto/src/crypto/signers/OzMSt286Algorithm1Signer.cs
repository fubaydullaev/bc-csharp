using System;
using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Signers
{
    /**
     * Experimental explicit-domain O'z DSt 1092:2009 algorithm 1 integer API.
     * No byte encoding, production parameters or constant-time guarantee is implied.
     * Private scalar arguments and intermediate BigIntegers cannot be reliably wiped.
     */
    public sealed class OzMSt286Algorithm1Signer
    {
        private static readonly BigInteger ZERO = BigInteger.Zero;
        private static readonly BigInteger ONE = BigInteger.One;
        private static readonly BigInteger TWO = BigInteger.ValueOf(2);
        private readonly BigInteger p, q, parameter, generator;

        /** Caller must define the integer serialization and hash parameter profile. */
        public interface IIntegerHash
        {
            BigInteger Calculate(BigInteger integer);
        }

        /** Indicates that section 6.2 requires advancing the nonce. */
        public sealed class RetryNonceException : ArgumentException
        {
            internal RetryNonceException() : base("Nonce requires retry")
            {
            }
        }

        /** Structural domain checks only; primality/strength certification is external. */
        public OzMSt286Algorithm1Signer(BigInteger p, BigInteger q,
            BigInteger parameter, BigInteger generator)
        {
            if (p == null || q == null || parameter == null || generator == null
                || p.CompareTo(BigInteger.ValueOf(3)) <= 0 || q.CompareTo(TWO) <= 0
                || q.CompareTo(p) >= 0 || !p.Subtract(ONE).Mod(q).Equals(ZERO)
                || !PositiveBelow(parameter, q) || !PositiveBelow(generator, p))
            {
                throw new ArgumentException("Invalid explicit domain");
            }
            this.p = p;
            this.q = q;
            this.parameter = parameter;
            this.generator = generator;

            if (!Power(generator, q, parameter).Equals(ZERO))
            {
                throw new ArgumentException("Generator q-order relation failed");
            }
        }

        public bool IsValidPublicKey(BigInteger y, BigInteger z)
        {
            return Member(y, parameter) && Member(z, parameter);
        }

        public BigInteger[] GeneratePublicKey(BigInteger x, BigInteger u)
        {
            CheckPrivate(x, u);

            return new BigInteger[]{ Power(generator, x, parameter), Power(generator, u, parameter) };
        }

        /** Steps 3-9 with an explicit positive nonce. Null control selects no-session mode. */
        public BigInteger[] GenerateSignatureWithNonce(BigInteger digest, BigInteger x,
            BigInteger u, BigInteger nonce, BigInteger control)
        {
            CheckInputs(digest, x, u, control);
            if (!PositiveBelow(nonce, p))
            {
                throw new ArgumentException("Nonce outside range");
            }

            return Candidate(digest, x, u, nonce, control);
        }

        /** Full integer signing flow with an explicit hash callback and attempt bound. */
        public BigInteger[] GenerateSignature(BigInteger digest, BigInteger x, BigInteger u,
            IIntegerHash hash, BigInteger control, int maxAttempts)
        {
            CheckInputs(digest, x, u, control);
            if (hash == null || maxAttempts <= 0)
            {
                throw new ArgumentException("Hash callback and positive attempt bound required");
            }

            BigInteger c = x, k = ZERO;
            bool derive = true;
            for (int i = 0; i < maxAttempts; ++i)
            {
                if (derive)
                {
                    k = hash.Calculate(digest.Add(ONE.Add(digest.Multiply(parameter)).Multiply(c)));
                    if (k == null || k.SignValue < 0 || k.BitLength > 256)
                    {
                        throw new ArgumentException("Nonce hash must return a 256-bit integer");
                    }
                    if (k.SignValue == 0)
                    {
                        c = c.Add(TWO);
                        continue;
                    }
                    if (k.CompareTo(p) >= 0)
                    {
                        throw new ArgumentException("Nonce outside explicit domain");
                    }
                    derive = false;
                }
                try
                {
                    return Candidate(digest, x, u, k, control);
                }
                catch (RetryNonceException)
                {
                    k = k.Add(ONE).Mod(p);
                }
            }
            throw new InvalidOperationException("Signing attempt bound exhausted");
        }

        /** Canonical integer ranges and subgroup membership are required. */
        public bool VerifySignature(BigInteger digest, BigInteger[] publicKey,
            BigInteger[] signature, BigInteger control)
        {

            if (!ValidDigest(digest) || publicKey == null || publicKey.Length != 2
                || signature == null || signature.Length != (control == null ? 2 : 3)
                || (control != null && !PositiveBelow(control, q)))
            {
                return false;
            }
            BigInteger r = signature[0], s = signature[1];
            if (!PositiveBelow(r, p) || !PositiveBelow(s, q) || r.Mod(q).Equals(ZERO)
                || !Member(publicKey[0], parameter) || !Member(publicKey[1], parameter))
            {
                return false;
            }
            BigInteger rp = r.Mod(q);
            BigInteger z1 = Multiply(Power(publicKey[1], s, parameter),
                Power(publicKey[0], rp, parameter), parameter);
            if (!Multiply(z1, r, parameter).Equals(digest))
            {
                return false;
            }
            if (control == null)
            {
                return true;
            }
            BigInteger sessionParameter = parameter.Multiply(control);
            if (!Member(signature[2], sessionParameter))
            {
                return false;
            }
            BigInteger inverse = control.ModInverse(p);
            BigInteger g3 = z1.Multiply(inverse).Mod(p);
            BigInteger s1 = s.Multiply(control).Mod(q);
            BigInteger r1 = control.Add(rp.Multiply(ONE.Add(sessionParameter))).Mod(q);
            BigInteger z2 = publicKey[1].Multiply(inverse).Mod(p);
            BigInteger g4 = Multiply(Power(z2, s1, sessionParameter),
                Power(signature[2], r1, sessionParameter), sessionParameter);
            return g3.Equals(g4);
        }

        private BigInteger[] Candidate(BigInteger m, BigInteger x, BigInteger u,
            BigInteger k, BigInteger control)
        {
            BigInteger t = Power(generator, k.Negate(), parameter);
            BigInteger r = Multiply(m, t, parameter);
            BigInteger s1 = k.Subtract(r.Multiply(x)).Mod(q);
            if (r.Mod(q).Equals(ZERO) || s1.Equals(ZERO))
            {
                throw new RetryNonceException();
            }
            BigInteger s = s1.Multiply(u.ModInverse(q)).Mod(q);
            if (control == null)
            {
                return new BigInteger[]{ r, s };
            }
            BigInteger r1 = control.Add(ONE.Add(parameter.Multiply(control)).Multiply(r)).Mod(q);
            if (r1.Equals(ZERO))
            {
                throw new RetryNonceException();
            }
            BigInteger x1 = k.Subtract(s.Multiply(u).Multiply(control)).Multiply(r1.ModInverse(q)).Mod(q);
            if (x1.Equals(ZERO))
            {
                throw new RetryNonceException();
            }
            BigInteger y1 = Power(generator.Multiply(control.ModInverse(p)), x1, parameter.Multiply(control));
            return new BigInteger[]{ r, s, y1 };
        }

        private BigInteger Multiply(BigInteger a, BigInteger b, BigInteger par)
        {
            return a.Add(ONE.Add(a.Multiply(par)).Multiply(b)).Mod(p);
        }

        private BigInteger Power(BigInteger a, BigInteger exponent, BigInteger par)
        {
            // Expressed via the multiplicative isomorphism, independently of the
            // binary parametric-power formulation in the Python reference.
            BigInteger groupBase = ONE.Add(par.Multiply(a)).Mod(p);
            if (exponent.SignValue < 0)
            {
                groupBase = groupBase.ModInverse(p);
                exponent = exponent.Negate();
            }
            return groupBase.ModPow(exponent, p).Subtract(ONE).Multiply(par.ModInverse(p)).Mod(p);
        }

        private bool Member(BigInteger value, BigInteger par)
        {
            return PositiveBelow(value, p) && Power(value, q, par).Equals(ZERO);
        }

        private bool ValidDigest(BigInteger digest)
        {
            return digest != null && digest.SignValue >= 0 && digest.BitLength <= 256 && digest.CompareTo(p) < 0;
        }

        private static bool PositiveBelow(BigInteger value, BigInteger upper)
        {
            return value != null && value.SignValue > 0 && value.CompareTo(upper) < 0;
        }

        private void CheckPrivate(BigInteger x, BigInteger u)
        {
            // u=1 is allowed only for the public-generator special case.
            if (x == null || x.CompareTo(ONE) <= 0 || x.CompareTo(q) >= 0 || !PositiveBelow(u, q))
            {
                throw new ArgumentException("Private scalar outside range");
            }
        }

        private void CheckInputs(BigInteger digest, BigInteger x, BigInteger u, BigInteger control)
        {
            CheckPrivate(x, u);
            if (!ValidDigest(digest) || (control != null && !PositiveBelow(control, q)))
            {
                throw new ArgumentException("Digest/control outside range");
            }
        }

    }
}
