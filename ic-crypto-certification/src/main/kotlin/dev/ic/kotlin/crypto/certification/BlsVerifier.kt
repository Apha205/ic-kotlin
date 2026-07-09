package dev.ic.kotlin.crypto.certification

/**
 * Service Provider Interface for BLS12-381 signature verification.
 *
 * Implementations must verify a BLS signature over a message using the
 * given public key. The real implementation will be wired to the
 * `:ic-crypto-bls12381` module once it is available.
 */
public interface BlsVerifier {

    /**
     * Verifies a BLS12-381 signature.
     *
     * @param signature the BLS signature bytes
     * @param message the message that was signed
     * @param publicKey the 96-byte BLS public key (uncompressed G1 point)
     * @return true if the signature is valid, false otherwise
     */
    public fun verifySignature(signature: ByteArray, message: ByteArray, publicKey: ByteArray): Boolean
}
