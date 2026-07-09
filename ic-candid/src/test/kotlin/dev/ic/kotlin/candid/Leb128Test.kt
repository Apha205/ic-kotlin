package dev.ic.kotlin.candid

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class Leb128Test {

    private fun encodeUnsigned(value: Long): ByteArray {
        val out = ByteArrayOutputStream()
        Leb128.writeUnsigned(out, value)
        return out.toByteArray()
    }

    private fun encodeSigned(value: Long): ByteArray {
        val out = ByteArrayOutputStream()
        Leb128.writeSigned(out, value)
        return out.toByteArray()
    }

    @Test
    fun unsignedKnownVectors() {
        assertContentEquals(byteArrayOf(0x00), encodeUnsigned(0))
        assertContentEquals(byteArrayOf(0x7f), encodeUnsigned(127))
        assertContentEquals(byteArrayOf(0x80.toByte(), 0x01), encodeUnsigned(128))
        assertContentEquals(byteArrayOf(0xe5.toByte(), 0x8e.toByte(), 0x26), encodeUnsigned(624485))
    }

    @Test
    fun signedKnownVectors() {
        assertContentEquals(byteArrayOf(0x00), encodeSigned(0))
        assertContentEquals(byteArrayOf(0x7f), encodeSigned(-1))
        assertContentEquals(byteArrayOf(0x3f), encodeSigned(63))
        assertContentEquals(byteArrayOf(0x40), encodeSigned(-64))
        assertContentEquals(byteArrayOf(0xc0.toByte(), 0xbb.toByte(), 0x78), encodeSigned(-123456))
    }

    @Test
    fun unsignedRoundTripLong() {
        for (v in longArrayOf(0, 1, 127, 128, 255, 300, 624485, Int.MAX_VALUE.toLong(), Long.MAX_VALUE)) {
            assertEquals(v, Leb128.readUnsignedLong(ByteCursor(encodeUnsigned(v))))
        }
    }

    @Test
    fun signedRoundTripLong() {
        for (v in longArrayOf(0, 1, -1, 63, -64, 64, -65, -123456, Long.MAX_VALUE, Long.MIN_VALUE)) {
            assertEquals(v, Leb128.readSignedLong(ByteCursor(encodeSigned(v))))
        }
    }

    @Test
    fun bigIntegerRoundTrip() {
        val values = listOf(
            BigInteger.ZERO,
            BigInteger.valueOf(624485),
            BigInteger("18446744073709551615"),
            BigInteger.ONE.shiftLeft(200),
        )
        for (v in values) {
            val out = ByteArrayOutputStream()
            Leb128.writeUnsigned(out, v)
            assertEquals(v, Leb128.readUnsignedBig(ByteCursor(out.toByteArray())))
        }
        val signedValues = listOf(
            BigInteger.valueOf(-1),
            BigInteger.valueOf(-123456),
            BigInteger.ONE.shiftLeft(200).negate(),
            BigInteger.ONE.shiftLeft(200),
        )
        for (v in signedValues) {
            val out = ByteArrayOutputStream()
            Leb128.writeSigned(out, v)
            assertEquals(v, Leb128.readSignedBig(ByteCursor(out.toByteArray())))
        }
    }

    @Test
    fun unsignedLongOverflowRejected() {
        // 2^63 needs 64 bits and must not fit in the Long fast path.
        val out = ByteArrayOutputStream()
        Leb128.writeUnsigned(out, BigInteger.ONE.shiftLeft(63))
        assertFailsWith<CandidDecodeException> { Leb128.readUnsignedLong(ByteCursor(out.toByteArray())) }
        // An unterminated 11-byte sequence overflows too.
        val bytes = ByteArray(11) { 0xff.toByte() }
        assertFailsWith<CandidDecodeException> { Leb128.readUnsignedLong(ByteCursor(bytes)) }
    }

    @Test
    fun truncatedInputRejected() {
        assertFailsWith<CandidDecodeException> { Leb128.readUnsignedLong(ByteCursor(byteArrayOf(0x80.toByte()))) }
        assertFailsWith<CandidDecodeException> { Leb128.readSignedLong(ByteCursor(ByteArray(0))) }
    }
}
