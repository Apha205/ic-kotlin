/*
 * VetKey (verifiably encrypted threshold key).
 */
package dev.ic.kotlin.crypto.vetkd

import dev.ic.kotlin.crypto.bls12381.G1Point

/**
 * A VetKey recovered from the VetKD protocol.
 *
 * Internally this is a BLS signature (a point in G1). It can be used to derive
 * symmetric encryption keys via HKDF-SHA256.
 */
public class VetKey internal constructor(
    internal val point: G1Point,
) {
    public companion object {
        /**
         * Deserializes a VetKey from its 48-byte compressed G1 encoding.
         *
         * @throws IllegalArgumentException if the bytes are not a valid G1 point.
         */
        public fun deserialize(bytes: ByteArray): VetKey {
            require(bytes.size == 48) { "VetKey must be exactly 48 bytes, got ${bytes.size}" }
            val pt = G1Point.fromCompressed(bytes)
                ?: throw IllegalArgumentException("Invalid VetKey: not a valid G1 point")
            return VetKey(pt)
        }
    }

    /**
     * Returns the 48-byte compressed BLS signature bytes.
     */
    public fun signatureBytes(): ByteArray = point.toCompressed()

    /**
     * Serializes this VetKey to 48 bytes (same as [signatureBytes]).
     */
    public fun serialize(): ByteArray = signatureBytes()

    /**
     * Derives a symmetric key of the requested length using HKDF-SHA256.
     *
     * @param domainSep a domain separator string unique to your usage context.
     * @param outputLen the desired output key length in bytes.
     * @return the derived key bytes.
     */
    public fun deriveSymmetricKey(domainSep: String, outputLen: Int): ByteArray =
        deriveSymmetricKeyFromBytes(signatureBytes(), domainSep, outputLen)
}

/**
 * Derives a symmetric key using HKDF-SHA256.
 *
 * @param input the input keying material (e.g. VetKey signature bytes).
 * @param domainSep a domain separation string.
 * @param outputLen the desired output length in bytes.
 * @return the derived key material.
 */
public fun deriveSymmetricKeyFromBytes(
    input: ByteArray,
    domainSep: String,
    outputLen: Int,
): ByteArray = hkdfSha256(
    ikm = input,
    salt = ByteArray(0),
    info = domainSep.toByteArray(Charsets.US_ASCII),
    outputLen = outputLen,
)

/**
 * Derives a symmetric key using HKDF-SHA256 with a byte-array info parameter.
 *
 * @param input the input keying material.
 * @param info the info bytes for HKDF expansion.
 * @param outputLen the desired output length in bytes.
 * @return the derived key material.
 */
internal fun deriveSymmetricKeyBytes(
    input: ByteArray,
    info: ByteArray,
    outputLen: Int,
): ByteArray = hkdfSha256(
    ikm = input,
    salt = ByteArray(0),
    info = info,
    outputLen = outputLen,
)
