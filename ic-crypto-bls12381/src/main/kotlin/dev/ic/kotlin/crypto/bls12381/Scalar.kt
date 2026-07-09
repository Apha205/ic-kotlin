/*
 * Scalar field Fr (order r) for BLS12-381.
 *
 * Ported in behavior from the zkcrypto/ic bls12_381 crate's scalar.rs and
 * hash_to_curve/map_scalar.rs.
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger
import java.security.MessageDigest

/**
 * An element of the scalar field Fr of BLS12-381, where
 * r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001.
 *
 * Instances are immutable and always hold a value in `[0, r)`.
 *
 * SECURITY NOTE: uses non-constant-time [BigInteger] arithmetic. See [Fp] for caveats.
 */
public class Scalar private constructor(public val value: BigInteger) {

    public companion object {
        /** The group order. */
        public val R: BigInteger = BigInteger(
            "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
            16,
        )

        public val ZERO: Scalar = Scalar(BigInteger.ZERO)
        public val ONE: Scalar = Scalar(BigInteger.ONE)

        /** Creates a scalar from an arbitrary integer, reducing mod r. */
        public fun of(v: BigInteger): Scalar = Scalar(v.mod(R))

        /**
         * Deserializes a 32-byte big-endian encoding. Returns null if the value
         * is >= r.
         */
        public fun fromBytes(bytes: ByteArray): Scalar? {
            if (bytes.size != 32) return null
            val v = BigInteger(1, bytes)
            if (v >= R) return null
            return Scalar(v)
        }

        /**
         * Deserializes a wide (e.g. 64 byte) big-endian encoding, reducing mod r.
         */
        public fun fromBytesWide(bytes: ByteArray): Scalar {
            val v = BigInteger(1, bytes)
            return of(v)
        }

        /**
         * RFC 9380 hash_to_field for the scalar field with L = 48, count = 1.
         * Uses expand_message_xmd with SHA-256.
         */
        public fun hashToScalar(input: ByteArray, domainSep: ByteArray): Scalar {
            val uniform = HashToCurve.expandMessageXmd(input, domainSep, 48)
            return fromBytesWide(uniform)
        }
    }

    public fun isZero(): Boolean = value.signum() == 0

    public operator fun plus(other: Scalar): Scalar = of(value.add(other.value))

    public operator fun minus(other: Scalar): Scalar = of(value.subtract(other.value))

    public operator fun unaryMinus(): Scalar = if (isZero()) this else Scalar(R.subtract(value))

    public operator fun times(other: Scalar): Scalar = of(value.multiply(other.value))

    public fun invert(): Scalar? = if (isZero()) null else Scalar(value.modInverse(R))

    /** Serializes to a 32-byte big-endian encoding. */
    public fun toBytes(): ByteArray {
        val out = ByteArray(32)
        val raw = value.toByteArray()
        val start = if (raw.size > 32) raw.size - 32 else 0
        val copyLen = raw.size - start
        System.arraycopy(raw, start, out, 32 - copyLen, copyLen)
        return out
    }

    override fun equals(other: Any?): Boolean = other is Scalar && value == other.value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String = "Scalar(0x${value.toString(16)})"
}
