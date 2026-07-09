package dev.ic.kotlin.candid

import java.math.BigInteger

/**
 * Hand-written, reflection-free [CandidCodec] adapters for common Kotlin types,
 * plus the [optional] and [vec] combinators.
 */
public object CandidCodecs {

    /** Maps Kotlin [Unit] to Candid `null`. */
    public val unit: CandidCodec<Unit> = object : CandidCodec<Unit> {
        override fun encode(value: Unit): CandidValue = CandidValue.CandidNull
        override fun decode(value: CandidValue): Unit = when (value) {
            is CandidValue.CandidNull, is CandidValue.CandidReserved -> Unit
            else -> throw CandidDecodeException("Expected null, got $value")
        }
    }

    /** Maps Kotlin [Boolean] to Candid `bool`. */
    public val bool: CandidCodec<Boolean> = object : CandidCodec<Boolean> {
        override fun encode(value: Boolean): CandidValue = CandidValue.CandidBool(value)
        override fun decode(value: CandidValue): Boolean =
            (value as? CandidValue.CandidBool)?.value
                ?: throw CandidDecodeException("Expected bool, got $value")
    }

    /** Maps Kotlin [String] to Candid `text`. */
    public val text: CandidCodec<String> = object : CandidCodec<String> {
        override fun encode(value: String): CandidValue = CandidValue.CandidText(value)
        override fun decode(value: CandidValue): String =
            (value as? CandidValue.CandidText)?.value
                ?: throw CandidDecodeException("Expected text, got $value")
    }

    /** Maps a non-negative [BigInteger] to Candid `nat`. */
    public val nat: CandidCodec<BigInteger> = object : CandidCodec<BigInteger> {
        override fun encode(value: BigInteger): CandidValue = CandidValue.CandidNat(value)
        override fun decode(value: CandidValue): BigInteger =
            (value as? CandidValue.CandidNat)?.value
                ?: throw CandidDecodeException("Expected nat, got $value")
    }

    /** Maps a [BigInteger] to Candid `int`. */
    public val int: CandidCodec<BigInteger> = object : CandidCodec<BigInteger> {
        override fun encode(value: BigInteger): CandidValue = CandidValue.CandidInt(value)
        override fun decode(value: CandidValue): BigInteger =
            (value as? CandidValue.CandidInt)?.value
                ?: throw CandidDecodeException("Expected int, got $value")
    }

    /** Maps Kotlin [UByte] to Candid `nat8`. */
    public val nat8: CandidCodec<UByte> = object : CandidCodec<UByte> {
        override fun encode(value: UByte): CandidValue = CandidValue.CandidNat8(value)
        override fun decode(value: CandidValue): UByte =
            (value as? CandidValue.CandidNat8)?.value
                ?: throw CandidDecodeException("Expected nat8, got $value")
    }

    /** Maps Kotlin [UShort] to Candid `nat16`. */
    public val nat16: CandidCodec<UShort> = object : CandidCodec<UShort> {
        override fun encode(value: UShort): CandidValue = CandidValue.CandidNat16(value)
        override fun decode(value: CandidValue): UShort =
            (value as? CandidValue.CandidNat16)?.value
                ?: throw CandidDecodeException("Expected nat16, got $value")
    }

    /** Maps Kotlin [UInt] to Candid `nat32`. */
    public val nat32: CandidCodec<UInt> = object : CandidCodec<UInt> {
        override fun encode(value: UInt): CandidValue = CandidValue.CandidNat32(value)
        override fun decode(value: CandidValue): UInt =
            (value as? CandidValue.CandidNat32)?.value
                ?: throw CandidDecodeException("Expected nat32, got $value")
    }

    /** Maps Kotlin [ULong] to Candid `nat64`. */
    public val nat64: CandidCodec<ULong> = object : CandidCodec<ULong> {
        override fun encode(value: ULong): CandidValue = CandidValue.CandidNat64(value)
        override fun decode(value: CandidValue): ULong =
            (value as? CandidValue.CandidNat64)?.value
                ?: throw CandidDecodeException("Expected nat64, got $value")
    }

    /** Maps Kotlin [Byte] to Candid `int8`. */
    public val int8: CandidCodec<Byte> = object : CandidCodec<Byte> {
        override fun encode(value: Byte): CandidValue = CandidValue.CandidInt8(value)
        override fun decode(value: CandidValue): Byte =
            (value as? CandidValue.CandidInt8)?.value
                ?: throw CandidDecodeException("Expected int8, got $value")
    }

    /** Maps Kotlin [Short] to Candid `int16`. */
    public val int16: CandidCodec<Short> = object : CandidCodec<Short> {
        override fun encode(value: Short): CandidValue = CandidValue.CandidInt16(value)
        override fun decode(value: CandidValue): Short =
            (value as? CandidValue.CandidInt16)?.value
                ?: throw CandidDecodeException("Expected int16, got $value")
    }

    /** Maps Kotlin [Int] to Candid `int32`. */
    public val int32: CandidCodec<Int> = object : CandidCodec<Int> {
        override fun encode(value: Int): CandidValue = CandidValue.CandidInt32(value)
        override fun decode(value: CandidValue): Int =
            (value as? CandidValue.CandidInt32)?.value
                ?: throw CandidDecodeException("Expected int32, got $value")
    }

    /** Maps Kotlin [Long] to Candid `int64`. */
    public val int64: CandidCodec<Long> = object : CandidCodec<Long> {
        override fun encode(value: Long): CandidValue = CandidValue.CandidInt64(value)
        override fun decode(value: CandidValue): Long =
            (value as? CandidValue.CandidInt64)?.value
                ?: throw CandidDecodeException("Expected int64, got $value")
    }

    /** Maps Kotlin [Float] to Candid `float32`. */
    public val float32: CandidCodec<Float> = object : CandidCodec<Float> {
        override fun encode(value: Float): CandidValue = CandidValue.CandidFloat32(value)
        override fun decode(value: CandidValue): Float =
            (value as? CandidValue.CandidFloat32)?.value
                ?: throw CandidDecodeException("Expected float32, got $value")
    }

    /** Maps Kotlin [Double] to Candid `float64`. */
    public val float64: CandidCodec<Double> = object : CandidCodec<Double> {
        override fun encode(value: Double): CandidValue = CandidValue.CandidFloat64(value)
        override fun decode(value: CandidValue): Double =
            (value as? CandidValue.CandidFloat64)?.value
                ?: throw CandidDecodeException("Expected float64, got $value")
    }

    /** Maps Kotlin [ByteArray] to Candid `vec nat8` (blob). */
    public val blob: CandidCodec<ByteArray> = object : CandidCodec<ByteArray> {
        override fun encode(value: ByteArray): CandidValue = CandidValue.CandidBlob(value)
        override fun decode(value: CandidValue): ByteArray = when (value) {
            is CandidValue.CandidBlob -> value.bytes
            is CandidValue.CandidVec ->
                // Accept un-normalized vec nat8 (e.g. an empty vec) as a blob.
                ByteArray(value.items.size) { i ->
                    val item = value.items[i] as? CandidValue.CandidNat8
                        ?: throw CandidDecodeException("Expected vec nat8, got ${value.items[i]}")
                    item.value.toByte()
                }
            else -> throw CandidDecodeException("Expected blob, got $value")
        }
    }

    /** Maps [Principal] to Candid `principal`. */
    public val principal: CandidCodec<Principal> = object : CandidCodec<Principal> {
        override fun encode(value: Principal): CandidValue = CandidValue.CandidPrincipal(value)
        override fun decode(value: CandidValue): Principal =
            (value as? CandidValue.CandidPrincipal)?.principal
                ?: throw CandidDecodeException("Expected principal, got $value")
    }

    /** Wraps [codec] so that `T?` maps to Candid `opt`. */
    public fun <T : Any> optional(codec: CandidCodec<T>): CandidCodec<T?> = object : CandidCodec<T?> {
        override fun encode(value: T?): CandidValue =
            CandidValue.CandidOpt(value?.let { codec.encode(it) })

        override fun decode(value: CandidValue): T? = when (value) {
            is CandidValue.CandidOpt -> value.value?.let { codec.decode(it) }
            is CandidValue.CandidNull -> null
            else -> throw CandidDecodeException("Expected opt, got $value")
        }
    }

    /** Wraps [codec] so that `List<T>` maps to Candid `vec`. */
    public fun <T> vec(codec: CandidCodec<T>): CandidCodec<List<T>> = object : CandidCodec<List<T>> {
        override fun encode(value: List<T>): CandidValue =
            CandidValue.CandidVec(value.map { codec.encode(it) })

        override fun decode(value: CandidValue): List<T> = when (value) {
            is CandidValue.CandidVec -> value.items.map { codec.decode(it) }
            // vec nat8 is normalized to a blob; expand it back for element codecs.
            is CandidValue.CandidBlob ->
                value.bytes.map { codec.decode(CandidValue.CandidNat8(it.toUByte())) }
            else -> throw CandidDecodeException("Expected vec, got $value")
        }
    }
}
