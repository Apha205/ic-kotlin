/*
 * Base field Fp for BLS12-381.
 *
 * Ported in behavior from the zkcrypto/ic bls12_381 crate's fp.rs
 * (https://github.com/zkcrypto/bls12_381), with arithmetic expressed over
 * java.math.BigInteger instead of a 6-limb Montgomery representation.
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger

/**
 * An element of the BLS12-381 base field Fp, where
 * p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624
 *     1eabfffeb153ffffb9feffffffffaaab.
 *
 * Instances are immutable and always hold a canonical value in `[0, p)`.
 *
 * SECURITY NOTE: this implementation uses [BigInteger] arithmetic, which is
 * NOT constant-time. Timing side channels may leak information about secret
 * values. A Montgomery-form `long[6]` limb representation with constant-time
 * arithmetic is the planned v0.2 hardening for this module.
 */
public class Fp private constructor(public val value: BigInteger) {

    public companion object {
        /** The field modulus p. */
        public val P: BigInteger = BigInteger(
            "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624" +
                "1eabfffeb153ffffb9feffffffffaaab",
            16,
        )

        /** (p + 1) / 4, the exponent used for square roots since p = 3 (mod 4). */
        private val P_PLUS_1_DIV_4: BigInteger = P.add(BigInteger.ONE).shiftRight(2)

        /** (p - 1) / 2, threshold used for lexicographic ordering of y coordinates. */
        public val P_MINUS_1_DIV_2: BigInteger = P.subtract(BigInteger.ONE).shiftRight(1)

        /** The additive identity. */
        public val ZERO: Fp = Fp(BigInteger.ZERO)

        /** The multiplicative identity. */
        public val ONE: Fp = Fp(BigInteger.ONE)

        /** Creates an element from an arbitrary integer, reducing mod p. */
        public fun of(v: BigInteger): Fp = Fp(v.mod(P))

        /** Creates an element from a hex string (no 0x prefix), reducing mod p. */
        public fun ofHex(hex: String): Fp = of(BigInteger(hex, 16))

        /**
         * Deserializes a 48-byte big-endian encoding. Returns null if the input
         * is not exactly 48 bytes or encodes a value >= p.
         */
        public fun fromBytes(bytes: ByteArray): Fp? {
            if (bytes.size != 48) return null
            val v = BigInteger(1, bytes)
            if (v >= P) return null
            return Fp(v)
        }
    }

    /** Whether this element is zero. */
    public fun isZero(): Boolean = value.signum() == 0

    public operator fun plus(other: Fp): Fp = of(value.add(other.value))

    public operator fun minus(other: Fp): Fp = of(value.subtract(other.value))

    public operator fun unaryMinus(): Fp = if (isZero()) this else Fp(P.subtract(value))

    public operator fun times(other: Fp): Fp = of(value.multiply(other.value))

    /** Returns this element squared. */
    public fun square(): Fp = of(value.multiply(value))

    /** Returns the multiplicative inverse, or null if this element is zero. */
    public fun invert(): Fp? = if (isZero()) null else Fp(value.modInverse(P))

    /**
     * Returns a square root of this element, or null if it is a quadratic
     * non-residue. Since p = 3 (mod 4) the candidate is `a^((p+1)/4)`, verified
     * by squaring. The returned root is not sign-normalized.
     */
    public fun sqrt(): Fp? {
        val candidate = Fp(value.modPow(P_PLUS_1_DIV_4, P))
        return if (candidate.square() == this) candidate else null
    }

    /** Raises this element to an arbitrary non-negative exponent (variable time). */
    public fun pow(exponent: BigInteger): Fp = Fp(value.modPow(exponent, P))

    /** RFC 9380 sgn0: the least significant bit of the canonical representative. */
    public fun sgn0(): Int = if (value.testBit(0)) 1 else 0

    /** Whether this element is strictly greater than (p - 1) / 2. */
    public fun lexicographicallyLargest(): Boolean = value > P_MINUS_1_DIV_2

    /** Serializes to a 48-byte big-endian encoding. */
    public fun toBytes(): ByteArray {
        val out = ByteArray(48)
        val raw = value.toByteArray()
        // BigInteger.toByteArray may include a leading zero sign byte or be short.
        val start = if (raw.size > 48) raw.size - 48 else 0
        val copyLen = raw.size - start
        System.arraycopy(raw, start, out, 48 - copyLen, copyLen)
        return out
    }

    override fun equals(other: Any?): Boolean = other is Fp && value == other.value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String = "Fp(0x${value.toString(16)})"
}
