package dev.ic.kotlin.candid

import java.io.ByteArrayOutputStream
import java.math.BigInteger

/**
 * Unsigned LEB128 and signed SLEB128 variable-length integer codecs used by
 * the Candid binary format.
 *
 * Ported from referencecode/candid-master/rust/candid/src/types/leb128.rs.
 */
internal object Leb128 {

    /** Writes the unsigned LEB128 encoding of [value] (interpreted as non-negative). */
    fun writeUnsigned(out: ByteArrayOutputStream, value: Long) {
        require(value >= 0) { "LEB128 requires a non-negative value, got $value" }
        var v = value
        while (true) {
            val byte = (v and 0x7f).toInt()
            v = v ushr 7
            if (v == 0L) {
                out.write(byte)
                return
            }
            out.write(byte or 0x80)
        }
    }

    /** Writes the unsigned LEB128 encoding of a non-negative [BigInteger]. */
    fun writeUnsigned(out: ByteArrayOutputStream, value: BigInteger) {
        require(value.signum() >= 0) { "LEB128 requires a non-negative value, got $value" }
        var v = value
        while (true) {
            val byte = v.and(BigInteger.valueOf(0x7f)).toInt()
            v = v.shiftRight(7)
            if (v.signum() == 0) {
                out.write(byte)
                return
            }
            out.write(byte or 0x80)
        }
    }

    /** Writes the signed SLEB128 encoding of [value]. */
    fun writeSigned(out: ByteArrayOutputStream, value: Long) {
        var v = value
        while (true) {
            val byte = (v and 0x7f).toInt()
            v = v shr 7
            val signBitClear = byte and 0x40 == 0
            if ((v == 0L && signBitClear) || (v == -1L && !signBitClear)) {
                out.write(byte)
                return
            }
            out.write(byte or 0x80)
        }
    }

    /** Writes the signed SLEB128 encoding of a [BigInteger]. */
    fun writeSigned(out: ByteArrayOutputStream, value: BigInteger) {
        var v = value
        val minusOne = BigInteger.valueOf(-1)
        while (true) {
            val byte = v.and(BigInteger.valueOf(0x7f)).toInt()
            v = v.shiftRight(7)
            val signBitClear = byte and 0x40 == 0
            if ((v.signum() == 0 && signBitClear) || (v == minusOne && !signBitClear)) {
                out.write(byte)
                return
            }
            out.write(byte or 0x80)
        }
    }

    /**
     * Reads an unsigned LEB128 value that must fit in a non-negative [Long]
     * (at most 63 bits). Throws [CandidDecodeException] on overflow or truncation.
     */
    fun readUnsignedLong(input: ByteCursor): Long {
        var result = 0L
        var shift = 0
        while (true) {
            val byte = input.readByte()
            val payload = (byte and 0x7f).toLong()
            if (shift > 63 || (shift == 63 && payload > 0)) {
                // Only non-negative Long values (63 bits) are accepted here.
                throw CandidDecodeException("Unsigned LEB128 value overflows Long")
            }
            result = result or (payload shl shift)
            if (byte and 0x80 == 0) return result
            shift += 7
        }
    }

    /** Reads an unsigned LEB128 value of arbitrary size as a [BigInteger]. */
    fun readUnsignedBig(input: ByteCursor): BigInteger {
        var result = BigInteger.ZERO
        var shift = 0
        while (true) {
            val byte = input.readByte()
            if (shift > MAX_BIG_SHIFT) throw CandidDecodeException("LEB128 value is unreasonably large")
            result = result.or(BigInteger.valueOf((byte and 0x7f).toLong()).shiftLeft(shift))
            if (byte and 0x80 == 0) return result
            shift += 7
        }
    }

    /**
     * Reads a signed SLEB128 value that must fit in a [Long] (at most 10 bytes).
     * Throws [CandidDecodeException] on overflow or truncation.
     */
    fun readSignedLong(input: ByteCursor): Long {
        var result = 0L
        var shift = 0
        var byte: Int
        while (true) {
            byte = input.readByte()
            if (shift >= 70) throw CandidDecodeException("Signed LEB128 value overflows Long")
            if (shift <= 63) {
                result = result or ((byte and 0x7f).toLong() shl shift)
            }
            shift += 7
            if (byte and 0x80 == 0) break
        }
        if (shift < 64 && byte and 0x40 != 0) {
            result = result or (-1L shl shift)
        }
        return result
    }

    /** Reads a signed SLEB128 value of arbitrary size as a [BigInteger]. */
    fun readSignedBig(input: ByteCursor): BigInteger {
        var result = BigInteger.ZERO
        var shift = 0
        var byte: Int
        while (true) {
            byte = input.readByte()
            if (shift > MAX_BIG_SHIFT) throw CandidDecodeException("SLEB128 value is unreasonably large")
            result = result.or(BigInteger.valueOf((byte and 0x7f).toLong()).shiftLeft(shift))
            shift += 7
            if (byte and 0x80 == 0) break
        }
        if (byte and 0x40 != 0) {
            result = result.subtract(BigInteger.ONE.shiftLeft(shift))
        }
        return result
    }

    /** Cap on BigInteger LEB128 size (bits) to bound memory on hostile input. */
    private const val MAX_BIG_SHIFT = 4 * 1024 * 1024 * 7
}

/** A simple forward-only cursor over a byte array used by the Candid decoder. */
internal class ByteCursor(private val bytes: ByteArray) {
    var position: Int = 0
        private set

    val remaining: Int get() = bytes.size - position

    fun readByte(): Int {
        if (position >= bytes.size) {
            throw CandidDecodeException("Unexpected end of Candid input at offset $position")
        }
        return bytes[position++].toInt() and 0xff
    }

    fun readBytes(count: Int): ByteArray {
        if (count < 0 || count > bytes.size - position) {
            throw CandidDecodeException("Unexpected end of Candid input: need $count bytes at offset $position")
        }
        val result = bytes.copyOfRange(position, position + count)
        position += count
        return result
    }
}
