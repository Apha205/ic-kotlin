/*
 * Dodecic extension field Fp12 = Fp6[w] / (w^2 - v) for BLS12-381.
 *
 * Ported in behavior from the zkcrypto/ic bls12_381 crate's fp12.rs.
 * Frobenius coefficients are computed at class-init from the formula
 * (u+1)^((p^i - 1) / 6) via Fp2 exponentiation to avoid transcription errors.
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger

/**
 * An element c0 + c1*w of Fp12 = Fp6[w] / (w^2 - v), where v is the generator
 * of Fp6 over Fp2 (so w^2 = v, w^6 = u + 1).
 *
 * SECURITY NOTE: built on [Fp], which uses non-constant-time BigInteger
 * arithmetic; see the caveat on [Fp].
 */
public class Fp12(public val c0: Fp6, public val c1: Fp6) {

    public companion object {
        public val ZERO: Fp12 = Fp12(Fp6.ZERO, Fp6.ZERO)
        public val ONE: Fp12 = Fp12(Fp6.ONE, Fp6.ZERO)

        private val NONRESIDUE: Fp2 = Fp2(Fp.ONE, Fp.ONE) // u + 1

        /** (u+1)^((p - 1) / 6), used by frobenius on the c1 coefficient. */
        private val FROBENIUS_COEFF: Fp2 = NONRESIDUE.pow(
            Fp.P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(6)),
        )
    }

    public fun isZero(): Boolean = c0.isZero() && c1.isZero()

    public operator fun plus(other: Fp12): Fp12 = Fp12(c0 + other.c0, c1 + other.c1)

    public operator fun minus(other: Fp12): Fp12 = Fp12(c0 - other.c0, c1 - other.c1)

    public operator fun unaryMinus(): Fp12 = Fp12(-c0, -c1)

    public operator fun times(other: Fp12): Fp12 {
        // Karatsuba: (a + bw)(c + dw) = (ac + bd*v_nr) + (ad + bc)w
        // where w^2 = v (the Fp6 element v = (0, 1, 0))
        val aa = c0 * other.c0
        val bb = c1 * other.c1
        val o = other.c0 + other.c1
        val c1New = (c0 + c1) * o - aa - bb
        val c0New = aa + bb.mulByNonresidue()
        return Fp12(c0New, c1New)
    }

    public fun square(): Fp12 {
        val ab = c0 * c1
        val c0c1 = c0 + c1
        val c0New = (c0 + c1.mulByNonresidue()) * c0c1 - ab - ab.mulByNonresidue()
        val c1New = ab + ab
        return Fp12(c0New, c1New)
    }

    /** Returns the multiplicative inverse, or null for zero. */
    public fun invert(): Fp12? {
        val t = (c0.square() - (c1.square()).mulByNonresidue()).invert() ?: return null
        return Fp12(c0 * t, -(c1 * t))
    }

    /** Complex conjugation in Fp12 (negate the w-component). */
    public fun conjugate(): Fp12 = Fp12(c0, -c1)

    /**
     * Frobenius endomorphism x -> x^p. Applies Fp6 Frobenius to each
     * coefficient, then multiplies c1 by (u+1)^((p-1)/6).
     */
    public fun frobenius(): Fp12 {
        val f0 = c0.frobenius()
        val f1 = c1.frobenius()
        // c1's three Fp2 coefficients are scaled by FROBENIUS_COEFF^1, ^3, ^5
        // But the simplest correct route: frobenius of Fp6 handles c1's sub-coefficients.
        // We then multiply the entire c1 by (u+1)^((p-1)/6).
        val fc = FROBENIUS_COEFF
        return Fp12(
            f0,
            Fp6(f1.c0 * fc, f1.c1 * fc, f1.c2 * fc),
        )
    }

    /** Sparse multiplication by (c0, c1, 0 ; 0, c4, 0) in the line-function representation. */
    public fun mulBy014(d0: Fp2, d1: Fp2, d4: Fp2): Fp12 {
        val aa = c0.mulBy01(d0, d1)
        val bb = c1.mulBy1(d4)
        val o = d1 + d4
        val nc1 = (c1 + c0).mulBy01(d0, o) - aa - bb
        val nc0 = bb.mulByNonresidue() + aa
        return Fp12(nc0, nc1)
    }

    /** Raises this element to an arbitrary non-negative exponent (variable time). */
    public fun pow(exponent: BigInteger): Fp12 {
        if (exponent.signum() == 0) return ONE
        var result = ONE
        for (i in exponent.bitLength() - 1 downTo 0) {
            result = result.square()
            if (exponent.testBit(i)) result *= this
        }
        return result
    }

    override fun equals(other: Any?): Boolean =
        other is Fp12 && c0 == other.c0 && c1 == other.c1

    override fun hashCode(): Int = 31 * c0.hashCode() + c1.hashCode()

    override fun toString(): String = "Fp12($c0, $c1)"
}
