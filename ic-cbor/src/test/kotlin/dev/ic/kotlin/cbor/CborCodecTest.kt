package dev.ic.kotlin.cbor

import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class CborCodecTest {

    private fun hex(s: String): ByteArray =
        ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun roundTrip(value: CborValue) {
        val encoded = CborEncoder.encode(value)
        assertEquals(value, CborDecoder.decode(encoded))
        // Re-encoding the decoded value must be byte-identical (deterministic).
        assertContentEquals(encoded, CborEncoder.encode(CborDecoder.decode(encoded)))
    }

    @Test
    fun roundTripEachType() {
        roundTrip(CborValue.CborUnsigned(0))
        roundTrip(CborValue.CborUnsigned(Long.MAX_VALUE))
        roundTrip(CborValue.CborBigUnsigned(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)))
        roundTrip(CborValue.CborNegative(-1))
        roundTrip(CborValue.CborNegative(Long.MIN_VALUE))
        roundTrip(CborValue.CborByteString(byteArrayOf(0, -1, 127)))
        roundTrip(CborValue.CborTextString("hello, IC ü"))
        roundTrip(CborValue.CborArray(listOf(CborValue.CborNull, CborValue.CborBoolean(true))))
        roundTrip(
            CborValue.CborMap(
                linkedMapOf<CborValue, CborValue>(
                    CborValue.CborTextString("key") to CborValue.CborUnsigned(42),
                    CborValue.CborUnsigned(7) to CborValue.CborByteString(byteArrayOf(9)),
                ),
            ),
        )
        roundTrip(CborValue.CborTag(55799, CborValue.CborMap(emptyMap())))
        roundTrip(CborValue.CborBoolean(false))
        roundTrip(CborValue.CborNull)
        roundTrip(CborValue.CborFloat(-0.5))
    }

    @Test
    fun canonicalMapOrdering() {
        // Keys must sort bytewise on their encoded form. Encoded text strings carry a
        // length prefix, so "a" (0x6161) and "b" (0x6162) both sort before "aa" (0x626161).
        val map = CborValue.CborMap(
            linkedMapOf<CborValue, CborValue>(
                CborValue.CborTextString("aa") to CborValue.CborUnsigned(3),
                CborValue.CborTextString("b") to CborValue.CborUnsigned(2),
                CborValue.CborTextString("a") to CborValue.CborUnsigned(1),
            ),
        )
        val encoded = CborEncoder.encode(map)
        assertEquals("a3616101616202626161 03".replace(" ", ""), encoded.joinToString("") { "%02x".format(it) })
        // Integer keys encode shorter than text keys and sort first.
        val mixed = CborValue.CborMap(
            linkedMapOf<CborValue, CborValue>(
                CborValue.CborTextString("a") to CborValue.CborUnsigned(1),
                CborValue.CborUnsigned(10) to CborValue.CborUnsigned(0),
            ),
        )
        assertEquals("a20a00616101", CborEncoder.encode(mixed).joinToString("") { "%02x".format(it) })
    }

    @Test
    fun selfDescribeTagDecode() {
        // 55799 = 0xd9d9f7 prefix, wrapping the empty map.
        val decoded = CborDecoder.decode(hex("d9d9f7a0"))
        assertEquals(CborValue.CborTag(CborValue.SELF_DESCRIBE_TAG, CborValue.CborMap(emptyMap())), decoded)
    }

    @Test
    fun rejectsTrailingBytes() {
        assertFailsWith<CborException> { CborDecoder.decode(hex("0000")) }
    }

    @Test
    fun rejectsTruncatedInput() {
        assertFailsWith<CborException> { CborDecoder.decode(hex("19")) }
        assertFailsWith<CborException> { CborDecoder.decode(hex("4403")) }
        assertFailsWith<CborException> { CborDecoder.decode(ByteArray(0)) }
    }

    @Test
    fun rejectsExcessiveNesting() {
        val bytes = ByteArray(200) { 0x81.toByte() } + byteArrayOf(0x00)
        assertFailsWith<CborException> { CborDecoder.decode(bytes) }
    }

    @Test
    fun decodesDeeplyNestedWithinLimit() {
        val depth = 100
        val bytes = ByteArray(depth) { 0x81.toByte() } + byteArrayOf(0x00)
        var value = CborDecoder.decode(bytes)
        repeat(depth) {
            value = (value as CborValue.CborArray).items.single()
        }
        assertEquals(CborValue.CborUnsigned(0), value)
    }
}
