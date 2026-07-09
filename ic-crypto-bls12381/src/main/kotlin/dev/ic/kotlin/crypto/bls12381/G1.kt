/*
 * G1 group operations on the BLS12-381 curve y^2 = x^3 + 4 over Fp.
 *
 * Ported in behavior from the zkcrypto/ic bls12_381 crate's g1.rs. The
 * projective coordinate formulas come from https://eprint.iacr.org/2015/1060.pdf
 * (Algorithm 7 for addition, Algorithm 9 for doubling).
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger

/**
 * A point on the BLS12-381 G1 curve (y^2 = x^3 + 4 over Fp) in Jacobian-like
 * projective coordinates (X : Y : Z) where affine = (X/Z, Y/Z) for the
 * Algorithm 7/9 formulas used here (which actually use a complete formula with
 * identity handling).
 *
 * The identity (point at infinity) is represented as (0 : 1 : 0).
 *
 * SECURITY NOTE: scalar multiplication uses a constant-bit-count Montgomery
 * ladder over all 255 scalar bits, but the underlying [Fp] arithmetic is
 * NOT constant-time because it uses [BigInteger]. See [Fp] for caveats.
 */
public class G1Point private constructor(
    public val x: Fp,
    public val y: Fp,
    public val z: Fp,
) {

    public companion object {
        private val B: Fp = Fp.of(BigInteger.valueOf(4))

        /** 3*b = 12 used in the complete addition formulas. */
        private fun mulBy3B(a: Fp): Fp {
            val a2 = a + a
            val a4 = a2 + a2
            return a4 + a4 + a4 // 12 * original value
        }

        public val IDENTITY: G1Point = G1Point(Fp.ZERO, Fp.ONE, Fp.ZERO)

        public val GENERATOR: G1Point = run {
            val gx = Fp.ofHex(
                "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
            )
            val gy = Fp.ofHex(
                "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
            )
            G1Point(gx, gy, Fp.ONE)
        }

        /** Cofactor h_eff used by hash-to-curve cofactor clearing. */
        public val COFACTOR: BigInteger = BigInteger("d201000000010001", 16)

        /**
         * Constructs a G1 point from affine coordinates without on-curve or
         * subgroup validation. Used only by [HashToCurve] where the point is
         * known to be valid by construction.
         */
        public fun fromAffineUnchecked(x: Fp, y: Fp): G1Point = G1Point(x, y, Fp.ONE)

        /**
         * Decompresses a 48-byte compressed G1 point. Returns null on any
         * validation failure (bad flags, x >= p, not on curve, wrong subgroup).
         */
        public fun fromCompressed(bytes: ByteArray): G1Point? {
            if (bytes.size != 48) return null
            val flagByte = bytes[0].toInt() and 0xFF
            val compression = (flagByte shr 7) and 1
            val infinity = (flagByte shr 6) and 1
            val sortFlag = (flagByte shr 5) and 1

            if (compression != 1) return null // must be compressed

            // Mask out the 3 flag bits to get the x coordinate.
            val xBytes = bytes.copyOf()
            xBytes[0] = (xBytes[0].toInt() and 0x1F).toByte()

            if (infinity == 1) {
                // Point at infinity: all remaining bytes must be zero, sort flag 0.
                if (sortFlag != 0) return null
                if (xBytes.any { it.toInt() != 0 }) return null
                return IDENTITY
            }

            val xFp = Fp.fromBytes(xBytes) ?: return null

            // Compute y^2 = x^3 + 4
            val y2 = xFp.square() * xFp + B
            val yFp = y2.sqrt() ?: return null

            // Select the y with the correct "largest" flag.
            val finalY = if (yFp.lexicographicallyLargest() == (sortFlag == 1)) yFp else -yFp

            val pt = G1Point(xFp, finalY, Fp.ONE)
            // Subgroup check: multiply by r == identity.
            if (!pt.isInSubgroup()) return null
            return pt
        }
    }

    /** Whether this point is the identity (point at infinity). */
    public fun isIdentity(): Boolean = z.isZero()

    /** Whether this point satisfies y^2 = x^3 + 4 (in projective form). */
    public fun isOnCurve(): Boolean {
        if (isIdentity()) return true
        // Check Y^2 * Z = X^3 + 4 * Z^3 (complete formula identity holds for projective)
        // Actually, in the Algorithm 7/9 representation, affine = (X/Z, Y/Z):
        // Y^2/Z^2 = X^3/Z^3 + 4 => Y^2 Z = X^3 + 4 Z^3
        val lhs = y.square() * z
        val rhs = x.square() * x + B * z.square() * z
        return lhs == rhs
    }

    /** Subgroup check: [r]*P == identity. */
    public fun isInSubgroup(): Boolean = scalarMul(Scalar.R) == IDENTITY

    /** Point doubling (Algorithm 9 from eprint 2015/1060). */
    public fun double(): G1Point {
        if (isIdentity()) return this

        val t0 = y.square()
        var z3 = t0 + t0; z3 = z3 + z3; z3 = z3 + z3
        val t1 = y * z
        val t2Tmp = z.square()
        val t2 = mulBy3B(t2Tmp)
        val x3tmp = t2 * z3
        var y3 = t0 + t2
        val z3f = t1 * z3
        var t1b = t2 + t2
        val t2b = t1b + t2
        val t0b = t0 - t2b
        y3 = t0b * y3
        val y3f = x3tmp + y3
        val t1c = x * y
        val x3f = t0b * t1c
        val x3ff = x3f + x3f

        return G1Point(x3ff, y3f, z3f)
    }

    /** Point addition (Algorithm 7 from eprint 2015/1060). */
    public operator fun plus(rhs: G1Point): G1Point {
        if (isIdentity()) return rhs
        if (rhs.isIdentity()) return this

        val t0 = x * rhs.x
        val t1 = y * rhs.y
        val t2 = z * rhs.z
        var t3 = x + y
        var t4 = rhs.x + rhs.y
        t3 = t3 * t4
        t4 = t0 + t1
        t3 = t3 - t4
        t4 = y + z
        var x3 = rhs.y + rhs.z
        t4 = t4 * x3
        x3 = t1 + t2
        t4 = t4 - x3
        x3 = x + z
        var y3 = rhs.x + rhs.z
        x3 = x3 * y3
        y3 = t0 + t2
        y3 = x3 - y3
        x3 = t0 + t0
        val t0b = x3 + t0
        val t2b = mulBy3B(t2)
        var z3 = t1 + t2b
        val t1b = t1 - t2b
        val y3b = mulBy3B(y3)
        x3 = t4 * y3b
        val t2c = t3 * t1b
        x3 = t2c - x3
        y3 = y3b * t0b
        val t1c = t1b * z3
        y3 = t1c + y3
        val t0c = t0b * t3
        z3 = z3 * t4
        z3 = z3 + t0c

        return G1Point(x3, y3, z3)
    }

    /** Point negation (negate the Y coordinate). */
    public operator fun unaryMinus(): G1Point = G1Point(x, -y, z)

    /**
     * Scalar multiplication using a Montgomery ladder over all bits of the
     * scalar field order (255 bits). Always processes the same number of
     * bits regardless of the scalar value for timing-attack resistance at
     * the algorithmic level (although [Fp] arithmetic is not constant-time).
     */
    public fun scalarMul(s: BigInteger): G1Point {
        var r0 = IDENTITY
        var r1 = this
        for (i in 254 downTo 0) {
            if (s.testBit(i)) {
                r0 = r0 + r1
                r1 = r1.double()
            } else {
                r1 = r0 + r1
                r0 = r0.double()
            }
        }
        return r0
    }

    /** Convenience overload accepting a [Scalar]. */
    public fun scalarMul(s: Scalar): G1Point = scalarMul(s.value)

    /** Converts to affine (X/Z, Y/Z). Returns (0, 0) for identity (used internally). */
    private fun toAffine(): Pair<Fp, Fp> {
        if (isIdentity()) return Pair(Fp.ZERO, Fp.ZERO)
        val zInv = z.invert()!!
        return Pair(x * zInv, y * zInv)
    }

    /**
     * Compresses this point to a 48-byte encoding with the standard BLS12-381
     * flags (bit 7 = compression flag = 1, bit 6 = infinity, bit 5 = largest-y).
     */
    public fun toCompressed(): ByteArray {
        if (isIdentity()) {
            val out = ByteArray(48)
            out[0] = 0xC0.toByte() // compression + infinity
            return out
        }
        val (ax, ay) = toAffine()
        val out = ax.toBytes()
        var flags = 0x80 // compression flag
        if (ay.lexicographicallyLargest()) flags = flags or 0x20
        out[0] = (out[0].toInt() or flags).toByte()
        return out
    }

    override fun equals(other: Any?): Boolean {
        if (other !is G1Point) return false
        if (isIdentity() && other.isIdentity()) return true
        if (isIdentity() || other.isIdentity()) return false
        // Cross-multiply: X1 * Z2 == X2 * Z1 && Y1 * Z2 == Y2 * Z1
        return (x * other.z == other.x * z) && (y * other.z == other.y * z)
    }

    override fun hashCode(): Int {
        val (ax, ay) = toAffine()
        return 31 * ax.hashCode() + ay.hashCode()
    }

    override fun toString(): String {
        if (isIdentity()) return "G1(identity)"
        val (ax, ay) = toAffine()
        return "G1($ax, $ay)"
    }
}
