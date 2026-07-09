package dev.ic.kotlin.agent

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/**
 * Represents a value in a request field map, used to compute the
 * representation-independent request ID as specified in the IC interface spec.
 */
public sealed class RequestFieldValue {
    /** A raw byte blob. */
    public class Blob(public val value: ByteArray) : RequestFieldValue() {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Blob && value.contentEquals(other.value))

        override fun hashCode(): Int = value.contentHashCode()
    }

    /** A UTF-8 text string. */
    public data class Text(public val value: String) : RequestFieldValue()

    /** An unsigned 64-bit integer (encoded as unsigned LEB128). */
    public data class Integer(public val value: Long) : RequestFieldValue()

    /** An ordered array of field values. */
    public data class Array(public val elements: List<RequestFieldValue>) : RequestFieldValue()
}

/**
 * The domain separator prepended to the request ID when signing:
 * `\x0Aic-request` (11 bytes: byte 0x0A followed by ASCII "ic-request").
 */
public val IC_REQUEST_DOMAIN_SEPARATOR: ByteArray = byteArrayOf(0x0A) + "ic-request".toByteArray(Charsets.UTF_8)

/**
 * Computes the representation-independent request ID (a 32-byte SHA-256 hash)
 * for the given field map, as specified in the Internet Computer interface spec.
 *
 * Hash of a map = SHA-256 of the sorted concatenation of (SHA-256(key) || hash(value))
 * for each field, where pairs are sorted by the SHA-256 of the key.
 *
 * @param fields the request content fields
 * @return 32 bytes representing the request ID
 */
public fun computeRequestId(fields: Map<String, RequestFieldValue>): ByteArray {
    // Compute (hash_of_key, hash_of_value) for each field
    val pairs = fields.map { (key, value) ->
        sha256(key.toByteArray(Charsets.UTF_8)) to hashValue(value)
    }

    // Sort by the key hash (bytewise lexicographic)
    val sorted = pairs.sortedWith { a, b -> compareByteArrays(a.first, b.first) }

    // Concatenate all sorted key_hash || value_hash and compute final SHA-256
    val digest = MessageDigest.getInstance("SHA-256")
    for ((keyHash, valueHash) in sorted) {
        digest.update(keyHash)
        digest.update(valueHash)
    }
    return digest.digest()
}

/**
 * Returns the signable bytes for a request ID: the domain separator
 * followed by the 32-byte request ID.
 */
public fun requestIdSignable(requestId: ByteArray): ByteArray {
    return IC_REQUEST_DOMAIN_SEPARATOR + requestId
}

/**
 * Hashes a [RequestFieldValue] according to the IC representation-independent hashing spec.
 */
internal fun hashValue(value: RequestFieldValue): ByteArray {
    return when (value) {
        is RequestFieldValue.Blob -> sha256(value.value)
        is RequestFieldValue.Text -> sha256(value.value.toByteArray(Charsets.UTF_8))
        is RequestFieldValue.Integer -> sha256(leb128Encode(value.value))
        is RequestFieldValue.Array -> {
            val digest = MessageDigest.getInstance("SHA-256")
            for (elem in value.elements) {
                digest.update(hashValue(elem))
            }
            digest.digest()
        }
    }
}

/**
 * Encodes a non-negative Long value as unsigned LEB128.
 */
internal fun leb128Encode(value: Long): ByteArray {
    require(value >= 0) { "LEB128 encoding requires a non-negative value, got $value" }
    val out = ByteArrayOutputStream(10)
    var v = value
    while (true) {
        val byte = (v and 0x7f).toInt()
        v = v ushr 7
        if (v == 0L) {
            out.write(byte)
            break
        }
        out.write(byte or 0x80)
    }
    return out.toByteArray()
}

internal fun sha256(data: ByteArray): ByteArray {
    return MessageDigest.getInstance("SHA-256").digest(data)
}

private fun compareByteArrays(a: ByteArray, b: ByteArray): Int {
    val minLen = minOf(a.size, b.size)
    for (i in 0 until minLen) {
        val cmp = (a[i].toInt() and 0xff).compareTo(b[i].toInt() and 0xff)
        if (cmp != 0) return cmp
    }
    return a.size.compareTo(b.size)
}
