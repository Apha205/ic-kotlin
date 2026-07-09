/*
 * Transport secret key for VetKD protocol.
 */
package dev.ic.kotlin.crypto.vetkd

import dev.ic.kotlin.crypto.bls12381.G1Point
import dev.ic.kotlin.crypto.bls12381.Scalar

/**
 * A transport secret key used in the VetKD protocol.
 *
 * The transport key pair is generated ephemerally by the client. The public key
 * is sent to the IC as part of the VetKD request; the returned encrypted VetKey
 * can only be decrypted using this secret key.
 */
public class TransportSecretKey private constructor(
    internal val scalar: Scalar,
) {
    public companion object {
        /**
         * Deserializes a transport secret key from its 32-byte encoding.
         *
         * @throws IllegalArgumentException if [bytes] is not 32 bytes or does not
         *   encode a valid scalar (i.e. value >= r).
         */
        public fun deserialize(bytes: ByteArray): TransportSecretKey {
            require(bytes.size == 32) { "TransportSecretKey must be exactly 32 bytes, got ${bytes.size}" }
            val s = Scalar.fromBytes(bytes)
                ?: throw IllegalArgumentException("Invalid TransportSecretKey: not a valid scalar")
            return TransportSecretKey(s)
        }
    }

    /**
     * Returns the compressed G1 public key (48 bytes) corresponding to this secret key.
     */
    public fun publicKeyBytes(): ByteArray =
        G1Point.GENERATOR.scalarMul(scalar).toCompressed()

    /**
     * Serializes this transport secret key to 32 bytes.
     */
    public fun serialize(): ByteArray = scalar.toBytes()
}
