/*
 * Derived public key for VetKD protocol.
 */
package dev.ic.kotlin.crypto.vetkd

import dev.ic.kotlin.crypto.bls12381.G2Point

/**
 * A derived public key returned by the IC management canister.
 *
 * This is a BLS12-381 G2 point used to verify VetKey signatures.
 */
public class DerivedPublicKey private constructor(
    internal val point: G2Point,
) {
    public companion object {
        /**
         * Deserializes a derived public key from its 96-byte compressed G2 encoding.
         *
         * @throws IllegalArgumentException if the bytes are not a valid compressed G2 point.
         */
        public fun deserialize(bytes: ByteArray): DerivedPublicKey {
            require(bytes.size == 96) { "DerivedPublicKey must be exactly 96 bytes, got ${bytes.size}" }
            val pt = G2Point.fromCompressed(bytes)
                ?: throw IllegalArgumentException("Invalid DerivedPublicKey: not a valid G2 point")
            return DerivedPublicKey(pt)
        }
    }

    /**
     * Returns the compressed 96-byte encoding of this derived public key.
     */
    public fun publicKeyBytes(): ByteArray = point.toCompressed()
}
