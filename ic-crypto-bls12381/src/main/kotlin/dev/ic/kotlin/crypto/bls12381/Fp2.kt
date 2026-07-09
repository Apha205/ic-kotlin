/*
 * Quadratic extension field Fp2 = Fp[u] / (u^2 + 1) for BLS12-381.
 *
 * Ported in behavior from the zkcrypto/ic bls12_381 crate's fp2.rs, including
 * the square-root algorithm (Algorithm 9 of https://eprint.iacr.org/2012/685.pdf).
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger

/**
 * An element c0 + c1*u of Fp2 = Fp[u] / (u^2 + 1).
 *
 * SECURITY NOTE: built on [Fp], which uses non-constant-time BigInteger
 * arithmetic; see the caveat on [Fp].
 */
public class Fp2(public val c0: Fp, public val c1: Fp) {

    public companion object {
        public val ZERO: Fp2 = Fp2(Fp.ZERO, Fp.ZERO)
        public val ONE: Fp2 = Fp2(Fp.ONE, Fp.ZERO)

        /** (p - 3) / 4, used by [sqrt]. */
        private val P_MINUS_3_DIV_4: BigInteger =
            Fp.P.subtract(BigInteger.valueOf(3)).shiftRight(2)

        /** (p - 1) / 2, used by [sqrt]. */
        private val P_MINUS_1_DIV_2: BigInteger =
            Fp.P.subtract(BigInteger.ONE).shiftRight(1)
    }

    public fun isZero(): Boolean = c0.isZero() && c1.isZero()

    public operator fun plus(other: Fp2): Fp2 = Fp2(c0 + other.c0, c1 + other.c1)

    public operator fun minus(other: Fp2): Fp2 = Fp2(c0 - other.c0, c1 - other.c1)

    public operator fun unaryMinus(): Fp2 = Fp2(-c0, -c1)

    public operator fun times(other: Fp2): Fp2 {
        // Karatsuba-style: (a0 + a1 u)(b0 + b1 u) = (a0 b0 - a1 b1) + (a0 b1 + a1 b0) u
        val aa = c0 * other.c0
        val bb = c1 * other.c1
        val sum = (c0 + c1) * (other.c0 + other.c1)
        return Fp2(aa - bb, sum - aa - bb)
    }

    /** Multiplication by a base-field element. */
    public fun mulByFp(f: Fp): Fp2 = Fp2(c0 * f, c1 * f)

    public fun square(): Fp2 {
        // (a + bu)^2 = (a+b)(a-b) + 2ab u
        val a = c0 + c1
        val b = c0 - c1
        val c = c0 + c0
        return Fp2(a * b, c * c1)
    }

    /** Returns the multiplicative inverse, or null for zero. */
    public fun invert(): Fp2? {
        // 1 / (a + bu) = (a - bu) / (a^2 + b^2)
        val t = (c0.square() + c1.square()).invert() ?: return null
        return Fp2(c0 * t, -(c1 * t))
    }

    /** Multiplication by the sextic non-residue (u + 1). */
    public fun mulByNonresidue(): Fp2 = Fp2(c0 - c1, c0 + c1)

    /** Frobenius endomorphism x -> x^p; for Fp2 this is conjugation. */
    public fun frobenius(): Fp2 = conjugate()

    /** Complex conjugation c0 - c1*u. */
    public fun conjugate(): Fp2 = Fp2(c0, -c1)

    /** Raises this element to an arbitrary non-negative exponent (variable time). */
    public fun pow(exponent: BigInteger): Fp2 {
        var result = ONE
        for (i in exponent.bitLength() - 1 downTo 0) {
            result = result.square()
            if (exponent.testBit(i)) result *= this
        }
        return result
    }

    /**
     * Returns a square root of this element, or null if it is a quadratic
     * non-residue. Port of the zkcrypto fp2.rs algorithm for p = 3 (mod 4).
     */
    public fun sqrt(): Fp2? {
        if (isZero()) return ZERO
        // a1 = self^((p - 3) / 4)
        val a1 = pow(P_MINUS_3_DIV_4)
        // x0 = self^((p + 1) / 4)
        val x0 = a1 * this
        // alpha = self^((p - 1) / 2)
        val alpha = a1 * x0
        val result = if (alpha == -ONE) {
            // The solution is x0 * u.
            Fp2(-x0.c1, x0.c0)
        } else {
            (alpha + ONE).pow(P_MINUS_1_DIV_2) * x0
        }
        return if (result.square() == this) result else null
    }

    /**
     * RFC 9380 sgn0 for m = 2: sign of c0, falling back to the sign of c1 if
     * c0 is zero.
     */
    public fun sgn0(): Int {
        val s0 = c0.sgn0()
        val z0 = c0.isZero()
        val s1 = c1.sgn0()
        return if (s0 == 1 || (z0 && s1 == 1)) 1 else 0
    }

    /**
     * Lexicographic ordering used for compressed-point y selection (matches
     * zkcrypto fp2.rs): largest if c1 > (p-1)/2, or c1 == 0 and c0 > (p-1)/2.
     */
    public fun lexicographicallyLargest(): Boolean =
        c1.lexicographicallyLargest() || (c1.isZero() && c0.lexicographicallyLargest())

    override fun equals(other: Any?): Boolean =
        other is Fp2 && c0 == other.c0 && c1 == other.c1

    override fun hashCode(): Int = 31 * c0.hashCode() + c1.hashCode()

    override fun toString(): String = "Fp2($c0 + $c1 * u)"
}
