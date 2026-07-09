/*
 * Optimal ate pairing for BLS12-381.
 *
 * Ported in behavior from the zkcrypto/ic bls12_381 crate's pairings.rs. The
 * Miller loop uses the standard iteration over BLS_X = 0xd201000000010000
 * bits with projective G2 line-evaluation formulas from
 * https://eprint.iacr.org/2010/354.pdf (Algorithms 26 and 27).
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger

/**
 * An element of the target group Gt = Fp12 / (cyclotomic subgroup after final
 * exponentiation). Represents the output of the pairing function.
 *
 * SECURITY NOTE: see [Fp] for constant-time caveats.
 */
public class Gt private constructor(public val value: Fp12) {

    public companion object {
        public val IDENTITY: Gt = Gt(Fp12.ONE)

        /**
         * Serializes [Gt] to 576 bytes (12 Fp elements, 48 bytes each) in the
         * order matching DFINITY's ic_bls12_381:
         * [c1.c2.c1, c1.c2.c0, c1.c1.c1, c1.c1.c0, c1.c0.c1, c1.c0.c0,
         *  c0.c2.c1, c0.c2.c0, c0.c1.c1, c0.c1.c0, c0.c0.c1, c0.c0.c0]
         */
        private fun fp12ToBytes(f: Fp12): ByteArray {
            val out = ByteArray(576)
            val elements = arrayOf(
                f.c1.c2.c1, f.c1.c2.c0, f.c1.c1.c1, f.c1.c1.c0, f.c1.c0.c1, f.c1.c0.c0,
                f.c0.c2.c1, f.c0.c2.c0, f.c0.c1.c1, f.c0.c1.c0, f.c0.c0.c1, f.c0.c0.c0,
            )
            for (i in elements.indices) {
                System.arraycopy(elements[i].toBytes(), 0, out, i * 48, 48)
            }
            return out
        }

        public fun fromFp12(f: Fp12): Gt = Gt(f)
    }

    public fun isIdentity(): Boolean = value == Fp12.ONE

    /** Serializes to 576 bytes. */
    public fun toBytes(): ByteArray = fp12ToBytes(value)

    /** Variable-time exponentiation by a scalar. */
    public fun pow(s: Scalar): Gt = Gt(value.pow(s.value))

    override fun equals(other: Any?): Boolean = other is Gt && value == other.value

    override fun hashCode(): Int = value.hashCode()
}

/**
 * Pairing operations for BLS12-381.
 */
public object Pairing {

    /**
     * BLS parameter |x| (the absolute value; x itself is negative).
     * Bit pattern: 0xd201000000010000. Since this exceeds Long.MAX_VALUE,
     * we store it as its two's-complement signed Long representation.
     * We always use `ushr` for bit extraction so the sign bit doesn't matter.
     */
    private val BLS_X: Long = -3314367850767908864L // bits = 0xd201000000010000

    // -----------------------------------------------------------------
    // Line evaluation helpers (projective G2 coordinates)
    // -----------------------------------------------------------------

    private class G2Proj(var x: Fp2, var y: Fp2, var z: Fp2)

    /**
     * Doubling step: doubles the G2 projective point in place, returns
     * line evaluation coefficients (c0, c1, c2) used in ell().
     */
    private fun doublingStep(r: G2Proj): Triple<Fp2, Fp2, Fp2> {
        // Algorithm 26, https://eprint.iacr.org/2010/354.pdf
        val tmp0 = r.x.square()
        val tmp1 = r.y.square()
        val tmp2 = tmp1.square()
        val tmp3Partial = (tmp1 + r.x).square() - tmp0 - tmp2
        val tmp3 = tmp3Partial + tmp3Partial
        val tmp4 = tmp0 + tmp0 + tmp0
        val tmp6 = r.x + tmp4
        val tmp5 = tmp4.square()
        val zsquared = r.z.square()

        r.x = tmp5 - tmp3 - tmp3
        r.z = (r.z + r.y).square() - tmp1 - zsquared
        r.y = (tmp3 - r.x) * tmp4
        val tmp2x8 = tmp2 + tmp2
        val tmp2x4 = tmp2x8 + tmp2x8
        val tmp2x8f = tmp2x4 + tmp2x4
        r.y = r.y - tmp2x8f

        val c2tmp = tmp4 * zsquared
        val c1 = -(c2tmp + c2tmp)

        val tmp6sq = tmp6.square() - tmp0 - tmp5
        val tmp1x4 = tmp1 + tmp1
        val tmp1x4f = tmp1x4 + tmp1x4
        val c2 = tmp6sq - tmp1x4f

        val c0tmp = r.z * zsquared
        val c0 = c0tmp + c0tmp

        return Triple(c0, c1, c2)
    }

    /**
     * Addition step: adds affine G2 point q to projective r in place,
     * returns line evaluation coefficients.
     */
    private fun additionStep(r: G2Proj, q: G2Affine): Triple<Fp2, Fp2, Fp2> {
        // Algorithm 27, https://eprint.iacr.org/2010/354.pdf
        val zsquared = r.z.square()
        val ysquared = q.y.square()
        val t0 = zsquared * q.x
        val t1 = ((q.y + r.z).square() - ysquared - zsquared) * zsquared
        val t2 = t0 - r.x
        val t3 = t2.square()
        val t4Partial = t3 + t3
        val t4 = t4Partial + t4Partial
        val t5 = t4 * t2
        val t6 = t1 - r.y - r.y
        val t9 = t6 * q.x
        val t7 = t4 * r.x
        r.x = t6.square() - t5 - t7 - t7
        r.z = (r.z + t2).square() - zsquared - t3
        val t10 = q.y + r.z
        val t8 = (t7 - r.x) * t6
        val t0b = r.y * t5
        val t0c = t0b + t0b
        r.y = t8 - t0c
        val t10sq = t10.square() - ysquared
        val ztsquared = r.z.square()
        val t10f = t10sq - ztsquared
        val c2 = (t9 + t9) - t10f
        val c0 = r.z + r.z
        val c1 = -(t6 + t6)

        return Triple(c0, c1, c2)
    }

    /**
     * Multiplies the Fp12 accumulator by a line function evaluated at the G1 point.
     * The line function has the form c0*y_P + c1*x_P + c2 in the sparse Fp12 representation.
     */
    private fun ell(f: Fp12, coeffs: Triple<Fp2, Fp2, Fp2>, pxFp: Fp, pyFp: Fp): Fp12 {
        val (c0, c1, c2) = coeffs
        // c0 * y_P, c1 * x_P (scale Fp2 by a base-field element)
        val c0Scaled = c0.mulByFp(pyFp)
        val c1Scaled = c1.mulByFp(pxFp)
        return f.mulBy014(c2, c1Scaled, c0Scaled)
    }

    /**
     * Internal affine G2 representation for the miller loop q parameter.
     */
    private class G2Affine(val x: Fp2, val y: Fp2)

    // -----------------------------------------------------------------
    // Miller loop
    // -----------------------------------------------------------------

    /**
     * Performs the Miller loop for one pairing (P, Q). Returns an Fp12 element
     * that must be passed through final exponentiation to produce a Gt element.
     */
    public fun millerLoop(p: G1Point, q: G2Point): Fp12 {
        if (p.isIdentity() || q.isIdentity()) return Fp12.ONE

        // Convert P to affine
        val pAffine = run {
            val zInv = p.z.invert()!!
            Pair(p.x * zInv, p.y * zInv)
        }
        // Convert Q to affine
        val qAffine = run {
            val zInv = q.z.invert()!!
            G2Affine(q.x * zInv, q.y * zInv)
        }

        val r = G2Proj(qAffine.x, qAffine.y, Fp2.ONE)
        var f = Fp12.ONE

        var foundOne = false
        // Iterate over the bits of BLS_X >> 1 (from MSB to LSB of the 63 remaining bits)
        for (b in 63 downTo 0) {
            val bit = ((BLS_X ushr 1) ushr b) and 1L == 1L
            if (!foundOne) {
                foundOne = bit
                continue
            }

            val dCoeffs = doublingStep(r)
            f = ell(f, dCoeffs, pAffine.first, pAffine.second)

            if (bit) {
                val aCoeffs = additionStep(r, qAffine)
                f = ell(f, aCoeffs, pAffine.first, pAffine.second)
            }

            f = f.square()
        }

        // Final doubling step
        val dCoeffs = doublingStep(r)
        f = ell(f, dCoeffs, pAffine.first, pAffine.second)

        // BLS_X is negative, so conjugate
        f = f.conjugate()

        return f
    }

    /**
     * Multi-Miller loop: computes the product of Miller loops for multiple pairs.
     */
    public fun multiMillerLoop(pairs: List<Pair<G1Point, G2Point>>): Fp12 {
        // Filter out identity pairs.
        data class PreparedPair(val px: Fp, val py: Fp, val qAffine: G2Affine, val r: G2Proj)

        val prepared = pairs.mapNotNull { (p, q) ->
            if (p.isIdentity() || q.isIdentity()) return@mapNotNull null
            val pzInv = p.z.invert()!!
            val qzInv = q.z.invert()!!
            val qAff = G2Affine(q.x * qzInv, q.y * qzInv)
            PreparedPair(p.x * pzInv, p.y * pzInv, qAff, G2Proj(qAff.x, qAff.y, Fp2.ONE))
        }

        if (prepared.isEmpty()) return Fp12.ONE

        var f = Fp12.ONE
        var foundOne = false

        for (b in 63 downTo 0) {
            val bit = ((BLS_X ushr 1) ushr b) and 1L == 1L
            if (!foundOne) {
                foundOne = bit
                continue
            }

            for (pp in prepared) {
                val dCoeffs = doublingStep(pp.r)
                f = ell(f, dCoeffs, pp.px, pp.py)
            }

            if (bit) {
                for (pp in prepared) {
                    val aCoeffs = additionStep(pp.r, pp.qAffine)
                    f = ell(f, aCoeffs, pp.px, pp.py)
                }
            }

            f = f.square()
        }

        // Final doubling
        for (pp in prepared) {
            val dCoeffs = doublingStep(pp.r)
            f = ell(f, dCoeffs, pp.px, pp.py)
        }

        // BLS_X is negative
        f = f.conjugate()

        return f
    }

    // -----------------------------------------------------------------
    // Final exponentiation
    // -----------------------------------------------------------------

    /**
     * Performs the final exponentiation to map a Miller loop result to Gt.
     * Easy part: f^(p^6 - 1) * f^(p^2 + 1)
     * Hard part: uses the cyclotomic exponentiation chain with |x|.
     *
     * Direct port of zkcrypto pairings.rs MillerLoopResult::final_exponentiation.
     */
    public fun finalExponentiation(f: Fp12): Gt {
        // Easy part
        var t0 = f.frobenius().frobenius().frobenius().frobenius().frobenius().frobenius()
        var t1 = f.invert() ?: return Gt.IDENTITY
        var t2 = t0 * t1 // f^(p^6 - 1)
        t1 = t2
        t2 = t2.frobenius().frobenius()
        t2 = t2 * t1 // f^((p^6-1)(p^2+1))

        // Hard part
        var fv = t2
        t1 = cyclotomicSquare(t2).conjugate()
        var t3 = cyclotomicExp(t2)
        var t4 = t1 * t3
        t1 = cyclotomicExp(t4)
        t4 = t4.conjugate()
        fv = fv * t4
        t4 = cyclotomicSquare(t3)
        t0 = cyclotomicExp(t1)
        t3 = t3 * t0
        t3 = t3.frobenius().frobenius()
        fv = fv * t3
        t4 = t4 * cyclotomicExp(t0)
        fv = fv * cyclotomicExp(t4)
        t4 = t4 * t2.conjugate()
        t2 = t2 * t1
        t2 = t2.frobenius().frobenius().frobenius()
        fv = fv * t2
        t4 = t4.frobenius()
        fv = fv * t4

        return Gt.fromFp12(fv)
    }

    private fun cyclotomicSquare(f: Fp12): Fp12 {
        // Adaptation of Algorithm 5.5.4, Guide to Pairing-Based Cryptography
        var z0 = f.c0.c0
        var z4 = f.c0.c1
        var z3 = f.c0.c2
        var z2 = f.c1.c0
        var z1 = f.c1.c1
        var z5 = f.c1.c2

        val (t0, t1) = fp4Square(z0, z1)
        z0 = t0 - z0; z0 = z0 + z0 + t0
        z1 = t1 + z1; z1 = z1 + z1 + t1

        val (t0b, t1b) = fp4Square(z2, z3)
        val (t2, t3) = fp4Square(z4, z5)

        z4 = t0b - z4; z4 = z4 + z4 + t0b
        z5 = t1b + z5; z5 = z5 + z5 + t1b

        val t0c = t3.mulByNonresidue()
        z2 = t0c + z2; z2 = z2 + z2 + t0c
        z3 = t2 - z3; z3 = z3 + z3 + t2

        return Fp12(Fp6(z0, z4, z3), Fp6(z2, z1, z5))
    }

    private fun fp4Square(a: Fp2, b: Fp2): Pair<Fp2, Fp2> {
        val t0 = a.square()
        val t1 = b.square()
        val t2 = t1.mulByNonresidue()
        val c0 = t2 + t0
        val t2b = a + b
        val t2c = t2b.square() - t0 - t1
        return Pair(c0, t2c)
    }

    private fun cyclotomicExp(f: Fp12): Fp12 {
        val x = BLS_X
        var tmp = Fp12.ONE
        var foundOne = false
        for (i in 63 downTo 0) {
            val bit = ((x ushr i) and 1L) == 1L
            if (foundOne) {
                tmp = cyclotomicSquare(tmp)
            } else {
                foundOne = bit
            }
            if (bit) {
                tmp = tmp * f
            }
        }
        // x is negative, so conjugate
        return tmp.conjugate()
    }

    // -----------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------

    /** Computes the optimal ate pairing e(P, Q). */
    public fun pairing(p: G1Point, q: G2Point): Gt {
        val ml = millerLoop(p, q)
        return finalExponentiation(ml)
    }

    /**
     * Verifies a BLS signature with the augmented scheme (draft-irtf-cfrg-bls-signature-05 4.2.2).
     *
     * H = hashToG1(pk_compressed || message, "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_AUG_")
     * Checks e(sig, -G2) * e(H, pk) == 1 via multi-Miller loop.
     *
     * Rejects identity public keys.
     */
    public fun verifyBlsSignatureAugmented(
        publicKey: G2Point,
        message: ByteArray,
        signature: G1Point,
    ): Boolean {
        if (publicKey.isIdentity()) return false

        val dst = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_AUG_".toByteArray(Charsets.US_ASCII)
        val pkCompressed = publicKey.toCompressed()
        val hashInput = pkCompressed + message

        val h = HashToCurve.hashToG1(hashInput, dst)

        // e(sig, -G2_gen) * e(H, pk) == 1
        val negG2 = -G2Point.GENERATOR
        val ml = multiMillerLoop(
            listOf(
                Pair(signature, negG2),
                Pair(h, publicKey),
            ),
        )
        val gt = finalExponentiation(ml)
        return gt.isIdentity()
    }
}
