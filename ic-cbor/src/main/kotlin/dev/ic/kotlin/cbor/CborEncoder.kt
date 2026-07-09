package dev.ic.kotlin.cbor

import java.io.ByteArrayOutputStream
import java.math.BigInteger

/**
 * Encodes a [CborValue] to deterministic, canonical CBOR bytes per
 * RFC 8949 section 4.2.1:
 *
 * - integers use the shortest-form argument encoding,
 * - all lengths are definite,
 * - map keys are sorted bytewise-lexicographically by their canonical encoding.
 */
public object CborEncoder {

    /** Encodes [value] to canonical CBOR bytes. */
    public fun encode(value: CborValue): ByteArray {
        val out = ByteArrayOutputStream()
        writeValue(out, value)
        return out.toByteArray()
    }

    private fun writeValue(out: ByteArrayOutputStream, value: CborValue) {
        when (value) {
            is CborValue.CborUnsigned -> writeTypeAndArgument(out, 0, value.value)
            is CborValue.CborBigUnsigned -> writeTypeAndBigArgument(out, 0, value.value)
            is CborValue.CborNegative -> {
                // Encoded argument is -1 - value; for Long.MIN_VALUE this is 2^63 - 1
                // which still fits in an unsigned Long argument.
                writeTypeAndArgument(out, 1, -1L - value.value)
            }
            is CborValue.CborByteString -> {
                writeTypeAndArgument(out, 2, value.bytes.size.toLong())
                out.write(value.bytes)
            }
            is CborValue.CborTextString -> {
                val utf8 = value.value.toByteArray(Charsets.UTF_8)
                writeTypeAndArgument(out, 3, utf8.size.toLong())
                out.write(utf8)
            }
            is CborValue.CborArray -> {
                writeTypeAndArgument(out, 4, value.items.size.toLong())
                for (item in value.items) writeValue(out, item)
            }
            is CborValue.CborMap -> {
                writeTypeAndArgument(out, 5, value.entries.size.toLong())
                val encodedEntries = value.entries.map { (k, v) -> encode(k) to v }
                    .sortedWith { a, b -> compareBytes(a.first, b.first) }
                for ((encodedKey, v) in encodedEntries) {
                    out.write(encodedKey)
                    writeValue(out, v)
                }
            }
            is CborValue.CborTag -> {
                writeTypeAndArgument(out, 6, value.tag)
                writeValue(out, value.value)
            }
            is CborValue.CborBoolean -> out.write(if (value.value) 0xf5 else 0xf4)
            is CborValue.CborNull -> out.write(0xf6)
            is CborValue.CborFloat -> {
                out.write(0xfb)
                val bits = java.lang.Double.doubleToLongBits(value.value)
                for (shift in 56 downTo 0 step 8) {
                    out.write(((bits ushr shift) and 0xff).toInt())
                }
            }
        }
    }

    /**
     * Writes the initial byte(s) for [majorType] with unsigned argument [argument],
     * using the shortest form. [argument] is interpreted as unsigned 64-bit.
     */
    private fun writeTypeAndArgument(out: ByteArrayOutputStream, majorType: Int, argument: Long) {
        val mt = majorType shl 5
        when {
            argument in 0..23 -> out.write(mt or argument.toInt())
            argument in 0..0xff -> {
                out.write(mt or 24)
                out.write(argument.toInt())
            }
            argument in 0..0xffff -> {
                out.write(mt or 25)
                out.write((argument ushr 8).toInt())
                out.write((argument and 0xff).toInt())
            }
            argument in 0..0xffffffffL -> {
                out.write(mt or 26)
                for (shift in 24 downTo 0 step 8) out.write(((argument ushr shift) and 0xff).toInt())
            }
            else -> {
                // Covers arguments >= 2^32, including values with the top bit set
                // (negative as signed Long) which represent u64 values >= 2^63.
                out.write(mt or 27)
                for (shift in 56 downTo 0 step 8) out.write(((argument ushr shift) and 0xff).toInt())
            }
        }
    }

    private fun writeTypeAndBigArgument(out: ByteArrayOutputStream, majorType: Int, argument: BigInteger) {
        // For 2^63 <= argument < 2^64, toLong() yields the correct unsigned bit pattern,
        // which writeTypeAndArgument treats as unsigned.
        writeTypeAndArgument(out, majorType, argument.toLong())
    }

    private fun compareBytes(a: ByteArray, b: ByteArray): Int {
        val minLen = minOf(a.size, b.size)
        for (i in 0 until minLen) {
            val cmp = (a[i].toInt() and 0xff).compareTo(b[i].toInt() and 0xff)
            if (cmp != 0) return cmp
        }
        return a.size.compareTo(b.size)
    }
}
