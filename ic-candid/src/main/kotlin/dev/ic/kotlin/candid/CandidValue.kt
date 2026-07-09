package dev.ic.kotlin.candid

import java.math.BigInteger

/**
 * A dynamically-typed Candid value, mirroring the value grammar of the Candid
 * wire format (referencecode/candid-master/spec/Candid.md; modeled after
 * `IDLValue` in referencecode/candid-master/rust/candid/src/types/value.rs).
 *
 * Normalization: `vec nat8` is always represented as [CandidBlob]. A
 * [CandidVec] whose items are all [CandidNat8] is normalized to [CandidBlob]
 * by the encoder and never produced by the decoder.
 */
public sealed class CandidValue {

    /** The `null` value. */
    public object CandidNull : CandidValue() {
        override fun toString(): String = "CandidNull"
    }

    /** A `bool` value. */
    public data class CandidBool(public val value: Boolean) : CandidValue()

    /** An unbounded `nat` value (must be non-negative). */
    public data class CandidNat(public val value: BigInteger) : CandidValue() {
        init {
            require(value.signum() >= 0) { "nat must be non-negative, got $value" }
        }
    }

    /** An unbounded `int` value. */
    public data class CandidInt(public val value: BigInteger) : CandidValue()

    /** A `nat8` value. */
    public data class CandidNat8(public val value: UByte) : CandidValue()

    /** A `nat16` value. */
    public data class CandidNat16(public val value: UShort) : CandidValue()

    /** A `nat32` value. */
    public data class CandidNat32(public val value: UInt) : CandidValue()

    /** A `nat64` value. */
    public data class CandidNat64(public val value: ULong) : CandidValue()

    /** An `int8` value. */
    public data class CandidInt8(public val value: Byte) : CandidValue()

    /** An `int16` value. */
    public data class CandidInt16(public val value: Short) : CandidValue()

    /** An `int32` value. */
    public data class CandidInt32(public val value: Int) : CandidValue()

    /** An `int64` value. */
    public data class CandidInt64(public val value: Long) : CandidValue()

    /** A `float32` value. */
    public data class CandidFloat32(public val value: Float) : CandidValue()

    /** A `float64` value. */
    public data class CandidFloat64(public val value: Double) : CandidValue()

    /** A `text` value. */
    public data class CandidText(public val value: String) : CandidValue()

    /** The `reserved` value (carries no data). */
    public object CandidReserved : CandidValue() {
        override fun toString(): String = "CandidReserved"
    }

    /**
     * The `empty` type. No value of type `empty` can ever exist on the wire;
     * this object models the type in contexts such as the element type of an
     * empty vector. Attempting to encode it as a value fails.
     */
    public object CandidEmpty : CandidValue() {
        override fun toString(): String = "CandidEmpty"
    }

    /** An `opt` value; [value] is `null` for `none`. */
    public data class CandidOpt(public val value: CandidValue?) : CandidValue()

    /** A `vec` value. `vec nat8` is normalized to [CandidBlob] instead. */
    public data class CandidVec(public val items: List<CandidValue>) : CandidValue()

    /**
     * A `record` value; keys are the 32-bit field ids (see [fieldId]).
     * Fields are kept sorted ascending by id, as the wire format requires.
     */
    public class CandidRecord(fields: Map<UInt, CandidValue>) : CandidValue() {
        /** The record's fields, sorted ascending by field id. */
        public val fields: Map<UInt, CandidValue> = fields.toSortedMap(compareBy { it })

        override fun equals(other: Any?): Boolean =
            this === other || (other is CandidRecord && fields == other.fields)

        override fun hashCode(): Int = fields.hashCode()

        override fun toString(): String = "CandidRecord($fields)"
    }

    /** A `variant` value: the chosen alternative's field id [tag] and its [value]. */
    public data class CandidVariant(public val tag: UInt, public val value: CandidValue) : CandidValue()

    /** A `principal` reference value. */
    public data class CandidPrincipal(public val principal: Principal) : CandidValue()

    /** A `vec nat8` value stored compactly as a byte array (blob shorthand). */
    public class CandidBlob(public val bytes: ByteArray) : CandidValue() {
        override fun equals(other: Any?): Boolean =
            this === other || (other is CandidBlob && bytes.contentEquals(other.bytes))

        override fun hashCode(): Int = bytes.contentHashCode()

        override fun toString(): String = "CandidBlob(${bytes.joinToString("") { "%02x".format(it) }})"
    }

    /** A `func` reference value: the target [principal] and [method] name. */
    public data class CandidFunc(public val principal: Principal, public val method: String) : CandidValue()

    /** A `service` reference value: the service's [principal]. */
    public data class CandidService(public val principal: Principal) : CandidValue()
}

/**
 * Computes the Candid field hash of [name]:
 * `hash(name) = fold(c in utf8(name)) { h -> h * 223 + c } mod 2^32`.
 *
 * Ported from `idl_hash` in referencecode/candid-master/rust/candid/src/lib.rs.
 */
public fun fieldId(name: String): UInt {
    var hash = 0u
    for (byte in name.toByteArray(Charsets.UTF_8)) {
        hash = hash * 223u + (byte.toInt() and 0xff).toUInt()
    }
    return hash
}
