package dev.ic.kotlin.cbor

import java.math.BigInteger

/**
 * Decodes CBOR bytes (RFC 8949) into a [CborValue] tree.
 *
 * Supports all integer widths, definite- and indefinite-length byte strings,
 * text strings, arrays and maps, tags (including the self-describe tag 55799),
 * booleans, null, and 32/64-bit floats. Half-precision (f16) floats and
 * unknown simple values are rejected with [CborException]. Nesting is capped
 * at [MAX_NESTING_DEPTH] to prevent stack overflow on adversarial input.
 */
public object CborDecoder {

    /** Maximum allowed nesting depth of arrays/maps/tags. */
    public const val MAX_NESTING_DEPTH: Int = 128

    private const val BREAK = 0xff

    /**
     * Decodes [bytes] into a [CborValue].
     *
     * @throws CborException if the input is malformed, truncated, contains
     *   unsupported constructs, or has trailing bytes after the data item.
     */
    public fun decode(bytes: ByteArray): CborValue {
        val cursor = Cursor(bytes)
        val value = readValue(cursor, 0)
        if (cursor.position != bytes.size) {
            throw CborException("Trailing bytes after CBOR value at offset ${cursor.position}")
        }
        return value
    }

    private class Cursor(val bytes: ByteArray) {
        var position: Int = 0

        fun readByte(): Int {
            if (position >= bytes.size) throw CborException("Unexpected end of CBOR input at offset $position")
            return bytes[position++].toInt() and 0xff
        }

        fun peekByte(): Int {
            if (position >= bytes.size) throw CborException("Unexpected end of CBOR input at offset $position")
            return bytes[position].toInt() and 0xff
        }

        fun readBytes(count: Int): ByteArray {
            if (count < 0 || position + count > bytes.size) {
                throw CborException("Unexpected end of CBOR input: need $count bytes at offset $position")
            }
            val result = bytes.copyOfRange(position, position + count)
            position += count
            return result
        }
    }

    private fun readValue(cursor: Cursor, depth: Int): CborValue {
        if (depth > MAX_NESTING_DEPTH) {
            throw CborException("CBOR nesting depth exceeds $MAX_NESTING_DEPTH")
        }
        val initial = cursor.readByte()
        val majorType = initial ushr 5
        val additional = initial and 0x1f
        return when (majorType) {
            0 -> {
                val arg = readArgument(cursor, additional)
                if (arg >= 0) CborValue.CborUnsigned(arg)
                else CborValue.CborBigUnsigned(BigInteger.valueOf(arg).add(TWO_POW_64))
            }
            1 -> {
                val arg = readArgument(cursor, additional)
                if (arg >= 0) CborValue.CborNegative(-1L - arg)
                else throw CborException("Negative integer below Long.MIN_VALUE is not supported")
            }
            2 -> CborValue.CborByteString(readChunkedString(cursor, additional, majorType = 2))
            3 -> CborValue.CborTextString(String(readChunkedString(cursor, additional, majorType = 3), Charsets.UTF_8))
            4 -> {
                val items = ArrayList<CborValue>()
                if (additional == 31) {
                    while (cursor.peekByte() != BREAK) items.add(readValue(cursor, depth + 1))
                    cursor.readByte()
                } else {
                    val count = readLength(cursor, additional)
                    repeat(count) { items.add(readValue(cursor, depth + 1)) }
                }
                CborValue.CborArray(items)
            }
            5 -> {
                val entries = LinkedHashMap<CborValue, CborValue>()
                if (additional == 31) {
                    while (cursor.peekByte() != BREAK) {
                        val key = readValue(cursor, depth + 1)
                        val v = readValue(cursor, depth + 1)
                        entries[key] = v
                    }
                    cursor.readByte()
                } else {
                    val count = readLength(cursor, additional)
                    repeat(count) {
                        val key = readValue(cursor, depth + 1)
                        val v = readValue(cursor, depth + 1)
                        entries[key] = v
                    }
                }
                CborValue.CborMap(entries)
            }
            6 -> {
                val tag = readArgument(cursor, additional)
                if (tag < 0) throw CborException("CBOR tag exceeding 2^63 - 1 is not supported")
                CborValue.CborTag(tag, readValue(cursor, depth + 1))
            }
            7 -> readSimpleOrFloat(cursor, additional)
            else -> throw CborException("Invalid CBOR major type $majorType")
        }
    }

    /** Reads the argument for [additional] info; result is the raw u64 bit pattern in a Long. */
    private fun readArgument(cursor: Cursor, additional: Int): Long = when {
        additional < 24 -> additional.toLong()
        additional == 24 -> cursor.readByte().toLong()
        additional == 25 -> ((cursor.readByte().toLong() shl 8) or cursor.readByte().toLong())
        additional == 26 -> {
            var v = 0L
            repeat(4) { v = (v shl 8) or cursor.readByte().toLong() }
            v
        }
        additional == 27 -> {
            var v = 0L
            repeat(8) { v = (v shl 8) or cursor.readByte().toLong() }
            v
        }
        else -> throw CborException("Invalid CBOR additional information $additional")
    }

    private fun readLength(cursor: Cursor, additional: Int): Int {
        val arg = readArgument(cursor, additional)
        if (arg < 0 || arg > Int.MAX_VALUE) throw CborException("CBOR length $arg is too large")
        return arg.toInt()
    }

    private fun readChunkedString(cursor: Cursor, additional: Int, majorType: Int): ByteArray {
        if (additional != 31) {
            return cursor.readBytes(readLength(cursor, additional))
        }
        // Indefinite-length string: concatenation of definite-length chunks of the same major type.
        val out = java.io.ByteArrayOutputStream()
        while (true) {
            val initial = cursor.readByte()
            if (initial == BREAK) break
            val chunkMajor = initial ushr 5
            val chunkAdditional = initial and 0x1f
            if (chunkMajor != majorType || chunkAdditional == 31) {
                throw CborException("Invalid chunk in indefinite-length string")
            }
            out.write(cursor.readBytes(readLength(cursor, chunkAdditional)))
        }
        return out.toByteArray()
    }

    private fun readSimpleOrFloat(cursor: Cursor, additional: Int): CborValue = when (additional) {
        20 -> CborValue.CborBoolean(false)
        21 -> CborValue.CborBoolean(true)
        22 -> CborValue.CborNull
        25 -> throw CborException("Half-precision (f16) floats are not supported")
        26 -> {
            var bits = 0
            repeat(4) { bits = (bits shl 8) or cursor.readByte() }
            CborValue.CborFloat(java.lang.Float.intBitsToFloat(bits).toDouble())
        }
        27 -> {
            var bits = 0L
            repeat(8) { bits = (bits shl 8) or cursor.readByte().toLong() }
            CborValue.CborFloat(java.lang.Double.longBitsToDouble(bits))
        }
        else -> throw CborException("Unsupported CBOR simple value with additional info $additional")
    }

    private val TWO_POW_64 = BigInteger.ONE.shiftLeft(64)
}
