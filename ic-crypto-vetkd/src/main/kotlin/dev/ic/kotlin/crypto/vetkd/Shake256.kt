/*
 * Minimal SHAKE-256 (Keccak[c=512]) XOF implementation for IBE mask generation.
 */
package dev.ic.kotlin.crypto.vetkd

/**
 * Minimal SHAKE-256 XOF. Absorbs input and then squeezes arbitrary-length output.
 */
internal class Shake256 {
    private val state = LongArray(25)
    private val buffer = ByteArray(RATE)
    private var bufferPos = 0
    private var finalized = false

    /** Absorbs input bytes into the sponge. */
    fun update(data: ByteArray): Shake256 {
        var offset = 0
        var remaining = data.size
        while (remaining > 0) {
            val toCopy = minOf(remaining, RATE - bufferPos)
            System.arraycopy(data, offset, buffer, bufferPos, toCopy)
            bufferPos += toCopy
            offset += toCopy
            remaining -= toCopy
            if (bufferPos == RATE) {
                absorbBlock()
                bufferPos = 0
            }
        }
        return this
    }

    /** Squeezes [len] bytes of output. */
    fun squeeze(len: Int): ByteArray {
        if (!finalized) {
            // Pad: SHAKE uses 0x1F suffix + multi-rate padding
            buffer[bufferPos] = 0x1F
            for (i in bufferPos + 1 until RATE) buffer[i] = 0
            buffer[RATE - 1] = (buffer[RATE - 1].toInt() or 0x80).toByte()
            absorbBlock()
            bufferPos = 0
            finalized = true
        }

        val output = ByteArray(len)
        var outputOffset = 0
        var squeezePos = bufferPos

        while (outputOffset < len) {
            if (squeezePos == RATE) {
                keccakF1600(state)
                squeezePos = 0
            }
            val available = RATE - squeezePos
            val toCopy = minOf(available, len - outputOffset)
            // Extract bytes from state
            for (i in 0 until toCopy) {
                val laneIdx = (squeezePos + i) / 8
                val byteIdx = (squeezePos + i) % 8
                output[outputOffset + i] = ((state[laneIdx] ushr (byteIdx * 8)) and 0xFF).toByte()
            }
            squeezePos += toCopy
            outputOffset += toCopy
        }
        bufferPos = squeezePos
        return output
    }

    private fun absorbBlock() {
        for (i in 0 until RATE / 8) {
            var lane = 0L
            for (b in 0 until 8) {
                lane = lane or ((buffer[i * 8 + b].toLong() and 0xFF) shl (b * 8))
            }
            state[i] = state[i] xor lane
        }
        keccakF1600(state)
    }

    companion object {
        /** SHAKE-256 rate = 1088 bits = 136 bytes. */
        private const val RATE = 136

        private val RC = longArrayOf(
            0x0000000000000001L, 0x0000000000008082L, -0x7FFFFFFFFFFF7F76L, -0x7FFFFFFF7FFF8000L,
            0x000000000000808BL, 0x0000000080000001L, -0x7FFFFFFF7FFF7F7FL, -0x7FFFFFFFFFFF7FF7L,
            0x000000000000008AL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000AL,
            0x000000008000808BL, -0x7FFFFFFFFFFFFF75L, -0x7FFFFFFFFFFF7F77L, -0x7FFFFFFFFFFF7FFDL,
            -0x7FFFFFFFFFFF7FFEL, -0x7FFFFFFFFFFFFF80L, 0x000000000000800AL, -0x7FFFFFFF7FFFFFF6L,
            -0x7FFFFFFF7FFF7F7FL, -0x7FFFFFFFFFFF7F80L, 0x0000000080000001L, -0x7FFFFFFF7FFF7FF8L,
        )

        private fun keccakF1600(a: LongArray) {
            for (round in 0 until 24) {
                // Theta
                val c = LongArray(5)
                for (x in 0 until 5) c[x] = a[x] xor a[x + 5] xor a[x + 10] xor a[x + 15] xor a[x + 20]
                val d = LongArray(5)
                for (x in 0 until 5) d[x] = c[(x + 4) % 5] xor rotl64(c[(x + 1) % 5], 1)
                for (x in 0 until 5) for (y in 0 until 5) a[x + 5 * y] = a[x + 5 * y] xor d[x]

                // Rho and Pi
                val b = LongArray(25)
                for (x in 0 until 5) for (y in 0 until 5) {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(a[x + 5 * y], ROT_OFFSETS[x + 5 * y])
                }

                // Chi
                for (x in 0 until 5) for (y in 0 until 5) {
                    a[x + 5 * y] = b[x + 5 * y] xor (b[(x + 1) % 5 + 5 * y].inv() and b[(x + 2) % 5 + 5 * y])
                }

                // Iota
                a[0] = a[0] xor RC[round]
            }
        }

        private fun rotl64(x: Long, n: Int): Long =
            if (n == 0) x else (x shl n) or (x ushr (64 - n))

        private val ROT_OFFSETS = intArrayOf(
            0, 1, 62, 28, 27,
            36, 44, 6, 55, 20,
            3, 10, 43, 25, 39,
            41, 45, 15, 21, 8,
            18, 2, 61, 56, 14,
        )
    }
}
