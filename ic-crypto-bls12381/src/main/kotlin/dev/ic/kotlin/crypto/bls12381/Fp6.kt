/*
 * Sextic extension field Fp6 = Fp2[v] / (v^3 - (u + 1)) for BLS12-381.
 *
 * Ported in behavior from the zkcrypto/ic bls12_381 crate's fp6.rs. Frobenius
 * coefficients are computed once at class initialization from the defining
 * formula (u+1)^((p-1)/3) and (u+1)^(2(p-1)/3) via generic Fp2 exponentiation,
 * avoiding hand-transcription errors.
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger

/**
 * An element c0 + c1*v + c2*v^2 of Fp6 = Fp2[v] / (v^3 - (u + 1)).
 *
 * SECURITY NOTE: built on [Fp], which uses non-constant-time BigInteger
 * arithmetic; see the caveat on [Fp].
 */
public class Fp6(public val c0: Fp2, public val c1: Fp2, public val c2: Fp2) {

    public companion object {
        public val ZERO: Fp6 = Fp6(Fp2.ZERO, Fp2.ZERO, Fp2.ZERO)
        public val ONE: Fp6 = Fp6(Fp2.ONE, Fp2.ZERO, Fp2.ZERO)

        private val NONRESIDUE: Fp2 = Fp2(Fp.ONE, Fp.ONE) // u + 1

        /** gamma1 = (u+1)^((p-1)/3), the Frobenius coefficient applied to c1. */
        private val FROBENIUS_COEFF_C1: Fp2 = NONRESIDUE.pow(
            Fp.P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(3)),
        )

        /** gamma2 = (u+1)^(2(p-1)/3), the Frobenius coefficient applied to c2. */
        private val FROBENIUS_COEFF_C2: Fp2 = NONRESIDUE.pow(
            Fp.P.subtract(BigInteger.ONE).multiply(BigInteger.valueOf(2)).divide(BigInteger.valueOf(3)),
        )
    }

    public fun isZero(): Boolean = c0.isZero() && c1.isZero() && c2.isZero()

    public operator fun plus(other: Fp6): Fp6 =
        Fp6(c0 + other.c0, c1 + other.c1, c2 + other.c2)

    public operator fun minus(other: Fp6): Fp6 =
        Fp6(c0 - other.c0, c1 - other.c1, c2 - other.c2)

    public operator fun unaryMinus(): Fp6 = Fp6(-c0, -c1, -c2)

    public operator fun times(other: Fp6): Fp6 {
        // Schoolbook multiplication with reduction v^3 = u + 1.
        val aa = c0 * other.c0
        val bb = c1 * other.c1
        val cc = c2 * other.c2
        val t1 = ((c1 + c2) * (other.c1 + other.c2) - bb - cc).mulByNonresidue() + aa
        val t2 = (c0 + c1) * (other.c0 + other.c1) - aa - bb + cc.mulByNonresidue()
        val t3 = (c0 + c2) * (other.c0 + other.c2) - aa - cc + bb
        return Fp6(t1, t2, t3)
    }

    public fun square(): Fp6 = this * this

    /** Returns the multiplicative inverse, or null for zero. */
    public fun invert(): Fp6? {
        val a = c0.square() - (c1 * c2).mulByNonresidue()
        val b = c2.square().mulByNonresidue() - (c0 * c1)
        val c = c1.square() - (c0 * c2)
        val t = ((c2 * b + c1 * c).mulByNonresidue() + c0 * a).invert() ?: return null
        return Fp6(a * t, b * t, c * t)
    }

    /**
     * Multiplication by the quadratic non-residue v: given a + bv + cv^2,
     * produces c(u+1) + av + bv^2.
     */
    public fun mulByNonresidue(): Fp6 = Fp6(c2.mulByNonresidue(), c0, c1)

    /** Sparse multiplication by an element with only a c1 coefficient. */
    public fun mulBy1(b1: Fp2): Fp6 =
        Fp6((c2 * b1).mulByNonresidue(), c0 * b1, c1 * b1)

    /** Sparse multiplication by an element with only c0 and c1 coefficients. */
    public fun mulBy01(b0: Fp2, b1: Fp2): Fp6 {
        val aa = c0 * b0
        val bb = c1 * b1
        val t1 = (c2 * b1).mulByNonresidue() + aa
        val t2 = (b0 + b1) * (c0 + c1) - aa - bb
        val t3 = c2 * b0 + bb
        return Fp6(t1, t2, t3)
    }

    /** Frobenius endomorphism x -> x^p. */
    public fun frobenius(): Fp6 = Fp6(
        c0.frobenius(),
        c1.frobenius() * FROBENIUS_COEFF_C1,
        c2.frobenius() * FROBENIUS_COEFF_C2,
    )

    override fun equals(other: Any?): Boolean =
        other is Fp6 && c0 == other.c0 && c1 == other.c1 && c2 == other.c2

    override fun hashCode(): Int =
        31 * (31 * c0.hashCode() + c1.hashCode()) + c2.hashCode()

    override fun toString(): String = "Fp6($c0, $c1, $c2)"
}
