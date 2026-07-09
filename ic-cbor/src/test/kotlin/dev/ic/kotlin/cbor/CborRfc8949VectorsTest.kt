package dev.ic.kotlin.cbor

import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Test vectors from RFC 8949 Appendix A. */
class CborRfc8949VectorsTest {

    private fun hex(s: String): ByteArray {
        val clean = s.replace(" ", "")
        return ByteArray(clean.length / 2) { clean.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    private fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun assertEncodes(expectedHex: String, value: CborValue) {
        assertEquals(expectedHex, toHex(CborEncoder.encode(value)))
        assertEquals(value, CborDecoder.decode(hex(expectedHex)))
    }

    @Test
    fun unsignedIntegers() {
        assertEncodes("00", CborValue.CborUnsigned(0))
        assertEncodes("01", CborValue.CborUnsigned(1))
        assertEncodes("0a", CborValue.CborUnsigned(10))
        assertEncodes("17", CborValue.CborUnsigned(23))
        assertEncodes("1818", CborValue.CborUnsigned(24))
        assertEncodes("1819", CborValue.CborUnsigned(25))
        assertEncodes("1864", CborValue.CborUnsigned(100))
        assertEncodes("1903e8", CborValue.CborUnsigned(1000))
        assertEncodes("1a000f4240", CborValue.CborUnsigned(1000000))
        assertEncodes("1b000000e8d4a51000", CborValue.CborUnsigned(1000000000000L))
    }

    @Test
    fun maxU64() {
        assertEncodes(
            "1bffffffffffffffff",
            CborValue.CborBigUnsigned(BigInteger("18446744073709551615")),
        )
    }

    @Test
    fun negativeIntegers() {
        assertEncodes("20", CborValue.CborNegative(-1))
        assertEncodes("29", CborValue.CborNegative(-10))
        assertEncodes("3863", CborValue.CborNegative(-100))
        assertEncodes("3903e7", CborValue.CborNegative(-1000))
    }

    @Test
    fun byteStrings() {
        assertEncodes("40", CborValue.CborByteString(ByteArray(0)))
        assertEncodes("4401020304", CborValue.CborByteString(byteArrayOf(1, 2, 3, 4)))
    }

    @Test
    fun textStrings() {
        assertEncodes("60", CborValue.CborTextString(""))
        assertEncodes("6161", CborValue.CborTextString("a"))
        assertEncodes("6449455446", CborValue.CborTextString("IETF"))
        assertEncodes("62225c", CborValue.CborTextString("\"\\"))
        assertEncodes("62c3bc", CborValue.CborTextString("ü"))
    }

    @Test
    fun arrays() {
        assertEncodes("80", CborValue.CborArray(emptyList()))
        assertEncodes(
            "83010203",
            CborValue.CborArray(
                listOf(CborValue.CborUnsigned(1), CborValue.CborUnsigned(2), CborValue.CborUnsigned(3)),
            ),
        )
        assertEncodes(
            "8301820203820405",
            CborValue.CborArray(
                listOf(
                    CborValue.CborUnsigned(1),
                    CborValue.CborArray(listOf(CborValue.CborUnsigned(2), CborValue.CborUnsigned(3))),
                    CborValue.CborArray(listOf(CborValue.CborUnsigned(4), CborValue.CborUnsigned(5))),
                ),
            ),
        )
    }

    @Test
    fun maps() {
        assertEncodes("a0", CborValue.CborMap(emptyMap()))
        assertEncodes(
            "a26161016162820203",
            CborValue.CborMap(
                linkedMapOf<CborValue, CborValue>(
                    CborValue.CborTextString("a") to CborValue.CborUnsigned(1),
                    CborValue.CborTextString("b") to
                        CborValue.CborArray(listOf(CborValue.CborUnsigned(2), CborValue.CborUnsigned(3))),
                ),
            ),
        )
    }

    @Test
    fun simpleValues() {
        assertEncodes("f4", CborValue.CborBoolean(false))
        assertEncodes("f5", CborValue.CborBoolean(true))
        assertEncodes("f6", CborValue.CborNull)
    }

    @Test
    fun floats() {
        assertEncodes("fb3ff199999999999a", CborValue.CborFloat(1.1))
        assertEncodes("fb7e37e43c8800759c", CborValue.CborFloat(1.0e300))
        // f32 decode
        assertEquals(CborValue.CborFloat(100000.0), CborDecoder.decode(hex("fa47c35000")))
    }

    @Test
    fun halfPrecisionFloatRejected() {
        assertFailsWith<CborException> { CborDecoder.decode(hex("f90000")) }
    }

    @Test
    fun indefiniteLengthDecode() {
        // (_ h'0102', h'030405') -> h'0102030405'
        assertEquals(
            CborValue.CborByteString(byteArrayOf(1, 2, 3, 4, 5)),
            CborDecoder.decode(hex("5f42010243030405ff")),
        )
        // [_ 1, [2, 3]]
        assertEquals(
            CborValue.CborArray(
                listOf(
                    CborValue.CborUnsigned(1),
                    CborValue.CborArray(listOf(CborValue.CborUnsigned(2), CborValue.CborUnsigned(3))),
                ),
            ),
            CborDecoder.decode(hex("9f01820203ff")),
        )
        // {_ "a": 1}
        assertEquals(
            CborValue.CborMap(mapOf(CborValue.CborTextString("a") to CborValue.CborUnsigned(1))),
            CborDecoder.decode(hex("bf6161 01ff")),
        )
    }
}
