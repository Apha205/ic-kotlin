/*
 * Encrypted VetKey decryption and verification.
 */
package dev.ic.kotlin.crypto.vetkd

import dev.ic.kotlin.crypto.bls12381.G1Point
import dev.ic.kotlin.crypto.bls12381.G2Point
import dev.ic.kotlin.crypto.bls12381.HashToCurve
import dev.ic.kotlin.crypto.bls12381.Pairing

/**
 * An encrypted VetKey as returned by the IC management canister.
 *
 * Contains three curve points (c1 in G1, c2 in G2, c3 in G1) that together
 * form a verifiable encryption of the VetKey under the transport public key.
 */
public class EncryptedVetKey private constructor(
    private val c1: G1Point,
    private val c2: G2Point,
    private val c3: G1Point,
) {
    public companion object {
        private const val G1_BYTES: Int = 48
        private const val G2_BYTES: Int = 96
        private const val TOTAL_BYTES: Int = G1_BYTES + G2_BYTES + G1_BYTES // 192

        /**
         * Deserializes an encrypted VetKey from its 192-byte encoding (c1 || c2 || c3).
         *
         * @throws IllegalArgumentException if the bytes are invalid.
         */
        public fun deserialize(bytes: ByteArray): EncryptedVetKey {
            require(bytes.size == TOTAL_BYTES) {
                "EncryptedVetKey must be $TOTAL_BYTES bytes, got ${bytes.size}"
            }
            val c1 = G1Point.fromCompressed(bytes.sliceArray(0 until G1_BYTES))
                ?: throw IllegalArgumentException("Invalid EncryptedVetKey: c1 is not a valid G1 point")
            val c2 = G2Point.fromCompressed(bytes.sliceArray(G1_BYTES until G1_BYTES + G2_BYTES))
                ?: throw IllegalArgumentException("Invalid EncryptedVetKey: c2 is not a valid G2 point")
            val c3 = G1Point.fromCompressed(bytes.sliceArray(G1_BYTES + G2_BYTES until TOTAL_BYTES))
                ?: throw IllegalArgumentException("Invalid EncryptedVetKey: c3 is not a valid G1 point")
            return EncryptedVetKey(c1, c2, c3)
        }
    }

    /**
     * Decrypts and verifies this encrypted VetKey.
     *
     * Performs the following steps:
     * 1. Verifies that c1 and c2 share the same discrete logarithm.
     * 2. Recovers the candidate VetKey: k = c3 - c1 * tsk.
     * 3. Verifies k is a valid BLS signature for the given input under the derived public key.
     *
     * @param tsk the transport secret key.
     * @param dpk the derived public key.
     * @param input the identity/message bytes that were used in the VetKD derivation.
     * @return the decrypted [VetKey].
     * @throws IllegalStateException if verification fails.
     */
    public fun decryptAndVerify(
        tsk: TransportSecretKey,
        dpk: DerivedPublicKey,
        input: ByteArray,
    ): VetKey {
        // Step 1: Check e(c1, -G2) * e(G1, c2) == 1
        // This verifies c1 and c2 have the same DL.
        val negG2 = -G2Point.GENERATOR
        val ml1 = Pairing.multiMillerLoop(
            listOf(
                Pair(c1, negG2),
                Pair(G1Point.GENERATOR, c2),
            ),
        )
        val check1 = Pairing.finalExponentiation(ml1)
        check(check1.isIdentity()) {
            "Invalid encrypted key: c1 inconsistent with c2"
        }

        // Step 2: Recover k = c3 - c1 * tsk
        val c1Tsk = c1.scalarMul(tsk.scalar)
        val k = c3 + (-c1Tsk)

        // Step 3: Verify k is valid BLS signature: e(k, -G2) * e(H, dpk) == 1
        val h = augmentedHashToG1(dpk, input)
        val ml2 = Pairing.multiMillerLoop(
            listOf(
                Pair(k, negG2),
                Pair(h, dpk.point),
            ),
        )
        val check2 = Pairing.finalExponentiation(ml2)
        check(check2.isIdentity()) {
            "Invalid encrypted key: verification failed"
        }

        return VetKey(k)
    }
}

/**
 * Computes the augmented hash to G1 for BLS signature verification.
 *
 * Uses the BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_AUG_ domain separator,
 * prepending the compressed public key to the input before hashing.
 */
internal fun augmentedHashToG1(dpk: DerivedPublicKey, input: ByteArray): G1Point {
    val dst = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_AUG_".toByteArray(Charsets.US_ASCII)
    val pkCompressed = dpk.publicKeyBytes()
    val hashInput = pkCompressed + input
    return HashToCurve.hashToG1(hashInput, dst)
}
