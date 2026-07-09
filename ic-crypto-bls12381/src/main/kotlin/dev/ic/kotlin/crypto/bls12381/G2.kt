/*
 * G2 group operations on the BLS12-381 twist curve y^2 = x^3 + 4(u+1) over Fp2.
 *
 * Ported in behavior from the zkcrypto/ic bls12_381 crate's g2.rs. Projective
 * coordinate formulas from https://eprint.iacr.org/2015/1060.pdf.
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger

/**
 * A point on the BLS12-381 G2 twist curve y^2 = x^3 + 4(u+1) over Fp2 in
 * projective coordinates (X : Y : Z) with affine = (X/Z, Y/Z).
 *
 * The identity is (0 : 1 : 0).
 *
 * SECURITY NOTE: see [G1Point] and [Fp] for the same constant-time caveats.
 */
public class G2Point private constructor(
    public val x: Fp2,
    public val y: Fp2,
    public val z: Fp2,
) {

    public companion object {
        private val B: Fp2 = Fp2(Fp.of(BigInteger.valueOf(4)), Fp.of(BigInteger.valueOf(4)))

        /** 3*B = Fp2(12, 12); multiplication by this constant. */
        private val THREE_B: Fp2 = Fp2(Fp.of(BigInteger.valueOf(12)), Fp.of(BigInteger.valueOf(12)))

        /** Multiply an Fp2 element by 3*B (the curve constant). */
        private fun mulBy3B(a: Fp2): Fp2 = THREE_B * a

        public val IDENTITY: G2Point = G2Point(Fp2.ZERO, Fp2.ONE, Fp2.ZERO)

        public val GENERATOR: G2Point = run {
            val x0 = Fp.ofHex(
                "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
            )
            val x1 = Fp.ofHex(
                "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
            )
            val y0 = Fp.ofHex(
                "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
            )
            val y1 = Fp.ofHex(
                "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
            )
            G2Point(Fp2(x0, x1), Fp2(y0, y1), Fp2.ONE)
        }

        /**
         * Decompresses a 96-byte compressed G2 point (c1 || c0 layout, flags on
         * first byte). Returns null on any validation failure.
         */
        public fun fromCompressed(bytes: ByteArray): G2Point? {
            if (bytes.size != 96) return null
            val flagByte = bytes[0].toInt() and 0xFF
            val compression = (flagByte shr 7) and 1
            val infinity = (flagByte shr 6) and 1
            val sortFlag = (flagByte shr 5) and 1

            if (compression != 1) return null

            val xBytes = bytes.copyOf()
            xBytes[0] = (xBytes[0].toInt() and 0x1F).toByte()

            if (infinity == 1) {
                if (sortFlag != 0) return null
                if (xBytes.any { it.toInt() != 0 }) return null
                return IDENTITY
            }

            // First 48 bytes = c1, next 48 bytes = c0
            val c1Bytes = xBytes.sliceArray(0 until 48)
            val c0Bytes = xBytes.sliceArray(48 until 96)

            val xc1 = Fp.fromBytes(c1Bytes) ?: return null
            val xc0 = Fp.fromBytes(c0Bytes) ?: return null
            val xFp2 = Fp2(xc0, xc1)

            // Compute y^2 = x^3 + 4(u+1)
            val y2 = xFp2.square() * xFp2 + B
            val yFp2 = y2.sqrt() ?: return null

            // Select y with correct lexicographic flag.
            val finalY = if (yFp2.lexicographicallyLargest() == (sortFlag == 1)) yFp2 else -yFp2

            val pt = G2Point(xFp2, finalY, Fp2.ONE)
            if (!pt.isInSubgroup()) return null
            return pt
        }
    }

    public fun isIdentity(): Boolean = z.isZero()

    public fun isOnCurve(): Boolean {
        if (isIdentity()) return true
        val lhs = y.square() * z
        val rhs = x.square() * x + B * z.square() * z
        return lhs == rhs
    }

    public fun isInSubgroup(): Boolean = scalarMul(Scalar.R) == IDENTITY

    /** Point doubling (Algorithm 9). */
    public fun double(): G2Point {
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

        return G2Point(x3ff, y3f, z3f)
    }

    /** Point addition (Algorithm 7). */
    public operator fun plus(rhs: G2Point): G2Point {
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

        return G2Point(x3, y3, z3)
    }

    public operator fun unaryMinus(): G2Point = G2Point(x, -y, z)

    /** Scalar multiplication via Montgomery ladder over 255 bits. */
    public fun scalarMul(s: BigInteger): G2Point {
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

    public fun scalarMul(s: Scalar): G2Point = scalarMul(s.value)

    private fun toAffine(): Pair<Fp2, Fp2> {
        if (isIdentity()) return Pair(Fp2.ZERO, Fp2.ZERO)
        val zInv = z.invert()!!
        return Pair(x * zInv, y * zInv)
    }

    /**
     * Compresses to 96 bytes. Layout: c1(48 bytes) || c0(48 bytes) with flags
     * on the first byte: bit7 compression, bit6 infinity, bit5 largest-y.
     */
    public fun toCompressed(): ByteArray {
        if (isIdentity()) {
            val out = ByteArray(96)
            out[0] = 0xC0.toByte()
            return out
        }
        val (ax, ay) = toAffine()
        val c1Bytes = ax.c1.toBytes()
        val c0Bytes = ax.c0.toBytes()
        val out = ByteArray(96)
        System.arraycopy(c1Bytes, 0, out, 0, 48)
        System.arraycopy(c0Bytes, 0, out, 48, 48)
        var flags = 0x80
        if (ay.lexicographicallyLargest()) flags = flags or 0x20
        out[0] = (out[0].toInt() or flags).toByte()
        return out
    }

    override fun equals(other: Any?): Boolean {
        if (other !is G2Point) return false
        if (isIdentity() && other.isIdentity()) return true
        if (isIdentity() || other.isIdentity()) return false
        return (x * other.z == other.x * z) && (y * other.z == other.y * z)
    }

    override fun hashCode(): Int {
        val (ax, ay) = toAffine()
        return 31 * ax.hashCode() + ay.hashCode()
    }

    override fun toString(): String {
        if (isIdentity()) return "G2(identity)"
        val (ax, ay) = toAffine()
        return "G2($ax, $ay)"
    }
}
