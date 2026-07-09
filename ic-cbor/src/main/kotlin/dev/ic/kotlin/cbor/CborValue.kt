package dev.ic.kotlin.cbor

import java.math.BigInteger

/**
 * An in-memory representation of a CBOR data item (RFC 8949).
 *
 * This is a minimal model sufficient for Internet Computer agent envelopes
 * and certificates: unsigned/negative integers, byte strings, text strings,
 * arrays, maps, tags, booleans, null, and 64-bit floats.
 */
public sealed class CborValue {

    /**
     * An unsigned integer (major type 0) whose value fits in a non-negative [Long]
     * (i.e. up to 2^63 - 1). Larger u64 values are represented by [CborBigUnsigned].
     */
    public data class CborUnsigned(public val value: Long) : CborValue() {
        init {
            require(value >= 0) { "CborUnsigned requires a non-negative value, got $value" }
        }
    }

    /**
     * An unsigned integer (major type 0) that does not fit in a non-negative [Long],
     * covering the full u64 range up to 2^64 - 1.
     */
    public data class CborBigUnsigned(public val value: BigInteger) : CborValue() {
        init {
            require(value.signum() >= 0 && value.bitLength() <= 64) {
                "CborBigUnsigned requires a value in [0, 2^64), got $value"
            }
        }
    }

    /**
     * A negative integer (major type 1). [value] is the logical value and must be
     * negative; the encoded argument is `-1 - value`. Supports down to [Long.MIN_VALUE].
     */
    public data class CborNegative(public val value: Long) : CborValue() {
        init {
            require(value < 0) { "CborNegative requires a negative value, got $value" }
        }
    }

    /** A byte string (major type 2). */
    public class CborByteString(public val bytes: ByteArray) : CborValue() {
        override fun equals(other: Any?): Boolean =
            this === other || (other is CborByteString && bytes.contentEquals(other.bytes))

        override fun hashCode(): Int = bytes.contentHashCode()

        override fun toString(): String = "CborByteString(${bytes.joinToString("") { "%02x".format(it) }})"
    }

    /** A UTF-8 text string (major type 3). */
    public data class CborTextString(public val value: String) : CborValue()

    /** An array of data items (major type 4). */
    public data class CborArray(public val items: List<CborValue>) : CborValue()

    /**
     * A map of data items (major type 5). Insertion order of [entries] is preserved
     * in this model; [CborEncoder] re-sorts keys canonically when encoding.
     */
    public data class CborMap(public val entries: Map<CborValue, CborValue>) : CborValue()

    /** A tagged data item (major type 6), e.g. the self-describe tag 55799. */
    public data class CborTag(public val tag: Long, public val value: CborValue) : CborValue() {
        init {
            require(tag >= 0) { "CBOR tag must be non-negative, got $tag" }
        }
    }

    /** A boolean simple value (major type 7, simple values 20/21). */
    public data class CborBoolean(public val value: Boolean) : CborValue()

    /** The null simple value (major type 7, simple value 22). */
    public object CborNull : CborValue() {
        override fun toString(): String = "CborNull"
    }

    /** A floating-point number (major type 7). Encoded as a 64-bit float. */
    public data class CborFloat(public val value: Double) : CborValue()

    public companion object {
        /** The CBOR self-describe tag (55799); IC certificates are wrapped in it. */
        public const val SELF_DESCRIBE_TAG: Long = 55799L
    }
}
