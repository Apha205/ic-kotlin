package dev.ic.kotlin.candid

import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class CandidCodecsTest {

    private fun <T> roundTrip(codec: CandidCodec<T>, value: T): T =
        codec.decode(codec.encode(value))

    @Test
    fun primitiveCodecsRoundTrip() {
        assertEquals(Unit, roundTrip(CandidCodecs.unit, Unit))
        assertEquals(true, roundTrip(CandidCodecs.bool, true))
        assertEquals("hello", roundTrip(CandidCodecs.text, "hello"))
        assertEquals(BigInteger.TEN, roundTrip(CandidCodecs.nat, BigInteger.TEN))
        assertEquals(BigInteger.valueOf(-7), roundTrip(CandidCodecs.int, BigInteger.valueOf(-7)))
        assertEquals(255u.toUByte(), roundTrip(CandidCodecs.nat8, 255u.toUByte()))
        assertEquals(65535u.toUShort(), roundTrip(CandidCodecs.nat16, 65535u.toUShort()))
        assertEquals(4294967295u, roundTrip(CandidCodecs.nat32, 4294967295u))
        assertEquals(ULong.MAX_VALUE, roundTrip(CandidCodecs.nat64, ULong.MAX_VALUE))
        assertEquals((-128).toByte(), roundTrip(CandidCodecs.int8, (-128).toByte()))
        assertEquals(Short.MIN_VALUE, roundTrip(CandidCodecs.int16, Short.MIN_VALUE))
        assertEquals(Int.MIN_VALUE, roundTrip(CandidCodecs.int32, Int.MIN_VALUE))
        assertEquals(Long.MIN_VALUE, roundTrip(CandidCodecs.int64, Long.MIN_VALUE))
        assertEquals(1.5f, roundTrip(CandidCodecs.float32, 1.5f))
        assertEquals(-2.25, roundTrip(CandidCodecs.float64, -2.25))
        assertContentEquals(byteArrayOf(1, 2, 3), roundTrip(CandidCodecs.blob, byteArrayOf(1, 2, 3)))
        assertEquals(Principal.anonymous(), roundTrip(CandidCodecs.principal, Principal.anonymous()))
    }

    @Test
    fun optionalCombinator() {
        val codec = CandidCodecs.optional(CandidCodecs.text)
        assertEquals("x", roundTrip(codec, "x"))
        assertNull(roundTrip(codec, null))
        assertEquals(CandidValue.CandidOpt(null), codec.encode(null))
    }

    @Test
    fun vecCombinator() {
        val codec = CandidCodecs.vec(CandidCodecs.text)
        assertEquals(listOf("a", "b"), roundTrip(codec, listOf("a", "b")))
        assertEquals(emptyList(), roundTrip(codec, emptyList()))
    }

    @Test
    fun vecOfNat8DecodesFromNormalizedBlob() {
        // Encoding a vec nat8 through the wire normalizes it to a blob; the vec
        // combinator must still decode it element-wise.
        val codec = CandidCodecs.vec(CandidCodecs.nat8)
        val wire = CandidEncoder.encode(listOf(codec.encode(listOf(1u.toUByte(), 2u.toUByte()))))
        val decoded = CandidDecoder.decode(wire).single()
        assertEquals(listOf(1u.toUByte(), 2u.toUByte()), codec.decode(decoded))
    }

    @Test
    fun blobCodecAcceptsVecNat8() {
        val vec = CandidValue.CandidVec(listOf(CandidValue.CandidNat8(9u)))
        assertContentEquals(byteArrayOf(9), CandidCodecs.blob.decode(vec))
    }

    @Test
    fun typeMismatchThrows() {
        assertFailsWith<CandidDecodeException> { CandidCodecs.text.decode(CandidValue.CandidBool(true)) }
        assertFailsWith<CandidDecodeException> { CandidCodecs.nat.decode(CandidValue.CandidInt(BigInteger.ONE)) }
        assertFailsWith<CandidDecodeException> {
            CandidCodecs.vec(CandidCodecs.text).decode(CandidValue.CandidText("nope"))
        }
    }

    @Test
    fun endToEndThroughWire() {
        val args = listOf(
            CandidCodecs.text.encode("counter"),
            CandidCodecs.optional(CandidCodecs.nat64).encode(42uL),
            CandidCodecs.principal.encode(Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")),
        )
        val decoded = CandidDecoder.decode(CandidEncoder.encode(args))
        assertEquals("counter", CandidCodecs.text.decode(decoded[0]))
        assertEquals(42uL, CandidCodecs.optional(CandidCodecs.nat64).decode(decoded[1]))
        assertEquals("ryjl3-tyaaa-aaaaa-aaaba-cai", CandidCodecs.principal.decode(decoded[2]).toText())
    }
}
