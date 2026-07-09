/*
 * HKDF-SHA256 implementation (RFC 5869).
 */
package dev.ic.kotlin.crypto.vetkd

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * HKDF-SHA256 key derivation (RFC 5869).
 *
 * Derives a key of the requested [outputLen] bytes from [ikm] using an optional
 * [salt] and [info] domain separator.
 */
internal fun hkdfSha256(
    ikm: ByteArray,
    salt: ByteArray = ByteArray(0),
    info: ByteArray,
    outputLen: Int,
): ByteArray {
    // Extract step: PRK = HMAC-SHA256(salt, IKM)
    val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
    val prk = hmacSha256(effectiveSalt, ikm)

    // Expand step
    val n = (outputLen + 31) / 32
    require(n <= 255) { "HKDF output length too large" }
    val okm = ByteArray(outputLen)
    var tPrev = ByteArray(0)
    var offset = 0
    for (i in 1..n) {
        val input = tPrev + info + byteArrayOf(i.toByte())
        tPrev = hmacSha256(prk, input)
        val toCopy = minOf(32, outputLen - offset)
        System.arraycopy(tPrev, 0, okm, offset, toCopy)
        offset += toCopy
    }
    return okm
}

private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    return mac.doFinal(data)
}
