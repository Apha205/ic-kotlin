package dev.ic.kotlin.candid

import java.security.MessageDigest
import java.util.zip.CRC32

/**
 * An Internet Computer principal identifier: an opaque byte string of at most
 * 29 bytes, with a textual representation of CRC32-prefixed lowercase base32
 * grouped by dashes (e.g. `"aaaaa-aa"` for the management canister and
 * `"2vxsx-fae"` for the anonymous principal).
 *
 * Ported from referencecode/candid-master/rust/ic_principal/src/lib.rs
 * (re-exported by referencecode/candid-master/rust/candid/src/types/principal.rs).
 */
public class Principal private constructor(private val rawBytes: ByteArray) {

    /** The principal's raw bytes (a defensive copy), between 0 and 29 bytes long. */
    public val bytes: ByteArray get() = rawBytes.copyOf()

    /** The number of raw bytes in this principal. */
    public val length: Int get() = rawBytes.size

    /**
     * Renders this principal in its canonical textual form: base32 (lowercase,
     * no padding) of `crc32(bytes) + bytes`, with a dash every 5 characters.
     */
    public fun toText(): String {
        val crc = CRC32()
        crc.update(rawBytes)
        val checksum = crc.value
        val payload = ByteArray(4 + rawBytes.size)
        payload[0] = (checksum ushr 24).toByte()
        payload[1] = (checksum ushr 16).toByte()
        payload[2] = (checksum ushr 8).toByte()
        payload[3] = checksum.toByte()
        System.arraycopy(rawBytes, 0, payload, 4, rawBytes.size)
        val base32 = base32Encode(payload)
        val sb = StringBuilder(base32.length + base32.length / 5)
        for (i in base32.indices) {
            if (i > 0 && i % 5 == 0) sb.append('-')
            sb.append(base32[i])
        }
        return sb.toString()
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is Principal && rawBytes.contentEquals(other.rawBytes))

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun toString(): String = toText()

    public companion object {
        /** Maximum length in bytes of a principal. */
        public const val MAX_LENGTH_IN_BYTES: Int = 29

        private const val SELF_AUTHENTICATING_TAG: Byte = 2
        private const val ANONYMOUS_TAG: Byte = 4
        private const val BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

        /** The anonymous principal (`"2vxsx-fae"`), a single byte `0x04`. */
        public fun anonymous(): Principal = Principal(byteArrayOf(ANONYMOUS_TAG))

        /** The IC management canister principal (`"aaaaa-aa"`), the empty byte string. */
        public fun managementCanister(): Principal = Principal(ByteArray(0))

        /**
         * Derives a self-authenticating principal from a DER-encoded public key:
         * `SHA-224(publicKeyDer)` followed by the tag byte `0x02` (29 bytes total).
         */
        public fun selfAuthenticating(publicKeyDer: ByteArray): Principal {
            val hash = MessageDigest.getInstance("SHA-224").digest(publicKeyDer)
            return Principal(hash + SELF_AUTHENTICATING_TAG)
        }

        /**
         * Constructs a principal from raw [bytes].
         *
         * @throws IllegalArgumentException if [bytes] is longer than [MAX_LENGTH_IN_BYTES].
         */
        public fun fromBytes(bytes: ByteArray): Principal {
            require(bytes.size <= MAX_LENGTH_IN_BYTES) {
                "Principal bytes may be at most $MAX_LENGTH_IN_BYTES bytes, got ${bytes.size}"
            }
            return Principal(bytes.copyOf())
        }

        /**
         * Parses the textual representation of a principal.
         *
         * The text is parsed liberally (dashes stripped), then the CRC32 checksum
         * is verified and — following the round-trip check in the Rust reference
         * implementation — the input must equal the canonical re-encoding exactly,
         * rejecting wrong dash grouping and uppercase input.
         *
         * @throws IllegalArgumentException on invalid base32, bad checksum,
         *   over-long payloads, or non-canonical formatting.
         */
        public fun fromText(text: String): Principal {
            val stripped = text.replace("-", "").lowercase()
            val decoded = base32Decode(stripped)
            require(decoded.size >= 4) { "Principal text is too short" }
            val dataBytes = decoded.copyOfRange(4, decoded.size)
            require(dataBytes.size <= MAX_LENGTH_IN_BYTES) { "Principal text is too long" }

            val crc = CRC32()
            crc.update(dataBytes)
            val checksum = crc.value
            val expectedCrc = byteArrayOf(
                (checksum ushr 24).toByte(),
                (checksum ushr 16).toByte(),
                (checksum ushr 8).toByte(),
                checksum.toByte(),
            )
            require(decoded.copyOfRange(0, 4).contentEquals(expectedCrc)) {
                "Principal text has an invalid checksum"
            }

            val result = Principal(dataBytes)
            require(text == result.toText()) {
                "Principal text is not in canonical form (expected \"${result.toText()}\")"
            }
            return result
        }

        private fun base32Encode(data: ByteArray): String {
            val sb = StringBuilder((data.size * 8 + 4) / 5)
            var buffer = 0
            var bitsInBuffer = 0
            for (b in data) {
                buffer = (buffer shl 8) or (b.toInt() and 0xff)
                bitsInBuffer += 8
                while (bitsInBuffer >= 5) {
                    bitsInBuffer -= 5
                    sb.append(BASE32_ALPHABET[(buffer ushr bitsInBuffer) and 0x1f])
                }
            }
            if (bitsInBuffer > 0) {
                sb.append(BASE32_ALPHABET[(buffer shl (5 - bitsInBuffer)) and 0x1f])
            }
            return sb.toString()
        }

        private fun base32Decode(text: String): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            var buffer = 0
            var bitsInBuffer = 0
            for (c in text) {
                val index = BASE32_ALPHABET.indexOf(c)
                require(index >= 0) { "Invalid base32 character '$c' in principal text" }
                buffer = (buffer shl 5) or index
                bitsInBuffer += 5
                if (bitsInBuffer >= 8) {
                    bitsInBuffer -= 8
                    out.write((buffer ushr bitsInBuffer) and 0xff)
                }
            }
            // Leftover bits are padding from the final base32 character and must be zero
            // for a canonical (RFC 4648 no-pad) encoding; the round-trip check in
            // fromText also catches non-canonical inputs.
            return out.toByteArray()
        }
    }
}
