/*
 * IBE (Identity-Based Encryption) ciphertext for VetKD.
 */
package dev.ic.kotlin.crypto.vetkd

import dev.ic.kotlin.crypto.bls12381.G2Point
import dev.ic.kotlin.crypto.bls12381.HashToCurve
import dev.ic.kotlin.crypto.bls12381.Pairing
import dev.ic.kotlin.crypto.bls12381.Scalar

/**
 * An IBE ciphertext encrypted under a VetKD-derived identity.
 *
 * The format is: header (8 bytes) || c1 (96 bytes G2) || c2 (32 bytes masked seed) || c3 (variable).
 */
public class IbeCiphertext private constructor(
    private val header: ByteArray,
    private val c1: G2Point,
    private val c2: ByteArray,
    private val c3: ByteArray,
) {
    public companion object {
        private val IBE_HEADER: ByteArray = byteArrayOf(
            'I'.code.toByte(), 'C'.code.toByte(), ' '.code.toByte(),
            'I'.code.toByte(), 'B'.code.toByte(), 'E'.code.toByte(),
            0x00, 0x01,
        )
        private const val IBE_HEADER_BYTES: Int = 8
        private const val IBE_SEED_BYTES: Int = 32
        private const val G2_BYTES: Int = 96
        private const val IBE_OVERHEAD: Int = IBE_HEADER_BYTES + G2_BYTES + IBE_SEED_BYTES

        /**
         * Deserializes an IBE ciphertext from its byte encoding.
         *
         * @throws IllegalArgumentException if the encoding is invalid.
         */
        public fun deserialize(bytes: ByteArray): IbeCiphertext {
            require(bytes.size >= IBE_OVERHEAD) { "IbeCiphertext too short to be valid" }

            val header = bytes.sliceArray(0 until IBE_HEADER_BYTES)
            require(header.contentEquals(IBE_HEADER)) { "IbeCiphertext has unknown header" }

            val c1 = G2Point.fromCompressed(
                bytes.sliceArray(IBE_HEADER_BYTES until IBE_HEADER_BYTES + G2_BYTES),
            ) ?: throw IllegalArgumentException("Invalid IbeCiphertext: c1 is not a valid G2 point")

            val c2 = bytes.sliceArray(
                IBE_HEADER_BYTES + G2_BYTES until IBE_HEADER_BYTES + G2_BYTES + IBE_SEED_BYTES,
            )

            val c3 = bytes.sliceArray(IBE_HEADER_BYTES + G2_BYTES + IBE_SEED_BYTES until bytes.size)

            return IbeCiphertext(header, c1, c2, c3)
        }

        /**
         * Encrypts a message using the IBE scheme.
         *
         * @param dpk the derived public key for the target identity.
         * @param identity the identity to encrypt under.
         * @param msg the plaintext message.
         * @param seed 32 bytes of randomness for the encryption.
         * @return the IBE ciphertext.
         */
        public fun encrypt(
            dpk: DerivedPublicKey,
            identity: ByteArray,
            msg: ByteArray,
            seed: ByteArray,
        ): IbeCiphertext {
            require(seed.size == IBE_SEED_BYTES) { "IBE seed must be $IBE_SEED_BYTES bytes" }

            val header = IBE_HEADER.copyOf()

            // t = hash_to_mask(header, seed, msg)
            val t = hashToMask(header, seed, msg)

            // pt = augmented_hash_to_g1(dpk, identity)
            val pt = augmentedHashToG1(dpk, identity)

            // tsig = pairing(pt, dpk) * t
            //   = e(pt, dpk)^t
            val basePairing = Pairing.pairing(pt, dpk.point)
            val tsig = basePairing.pow(t)

            // c1 = G2.generator * t
            val c1 = G2Point.GENERATOR.scalarMul(t)

            // c2 = mask_seed(seed, tsig)
            val c2 = maskSeed(seed, tsig.toBytes())

            // c3 = mask_msg(msg, seed)
            val c3 = maskMsg(msg, seed)

            return IbeCiphertext(header, c1, c2, c3)
        }

        private fun hashToMask(header: ByteArray, seed: ByteArray, msg: ByteArray): Scalar {
            val dst = "ic-vetkd-bls12-381-ibe-hash-to-mask"
            val roInput = header + seed + msg
            return Scalar.hashToScalar(roInput, dst.toByteArray(Charsets.US_ASCII))
        }

        private fun maskSeed(seed: ByteArray, gtBytes: ByteArray): ByteArray {
            val dst = "ic-vetkd-bls12-381-ibe-mask-seed"
            val mask = hkdfSha256(
                ikm = gtBytes,
                info = dst.toByteArray(Charsets.US_ASCII),
                outputLen = IBE_SEED_BYTES,
            )
            val masked = ByteArray(IBE_SEED_BYTES)
            for (i in 0 until IBE_SEED_BYTES) {
                masked[i] = (mask[i].toInt() xor seed[i].toInt()).toByte()
            }
            return masked
        }

        private fun maskMsg(msg: ByteArray, seed: ByteArray): ByteArray {
            val msgLen = msg.size
            val dst = "ic-vetkd-bls12-381-ibe-mask-msg-${msgLen.toLong().toString().padStart(20, '0')}"
            val shakeSeed = hkdfSha256(
                ikm = seed,
                info = dst.toByteArray(Charsets.US_ASCII),
                outputLen = IBE_SEED_BYTES,
            )
            val mask = Shake256().update(shakeSeed).squeeze(msgLen)
            val masked = ByteArray(msgLen)
            for (i in 0 until msgLen) {
                masked[i] = (mask[i].toInt() xor msg[i].toInt()).toByte()
            }
            return masked
        }
    }

    /**
     * Serializes this IBE ciphertext.
     */
    public fun serialize(): ByteArray {
        val out = ByteArray(IBE_OVERHEAD + c3.size)
        System.arraycopy(header, 0, out, 0, IBE_HEADER_BYTES)
        val c1Bytes = c1.toCompressed()
        System.arraycopy(c1Bytes, 0, out, IBE_HEADER_BYTES, G2_BYTES)
        System.arraycopy(c2, 0, out, IBE_HEADER_BYTES + G2_BYTES, IBE_SEED_BYTES)
        System.arraycopy(c3, 0, out, IBE_HEADER_BYTES + G2_BYTES + IBE_SEED_BYTES, c3.size)
        return out
    }

    /**
     * Decrypts this IBE ciphertext using the provided VetKey.
     *
     * @param vetKey the VetKey derived for the identity this ciphertext was encrypted under.
     * @return the decrypted plaintext.
     * @throws IllegalStateException if decryption verification fails.
     */
    public fun decrypt(vetKey: VetKey): ByteArray {
        // tsig = pairing(vetKey, c1)
        val tsig = Pairing.pairing(vetKey.point, c1)

        // seed = mask_seed(c2, tsig)
        val seed = maskSeed(c2, tsig.toBytes())

        // msg = mask_msg(c3, seed)
        val msg = maskMsg(c3, seed)

        // t = hash_to_mask(header, seed, msg)
        val t = hashToMask(header, seed, msg)

        // verify c1 == G2.generator * t
        val expected = G2Point.GENERATOR.scalarMul(t)
        check(c1 == expected) { "IBE decryption failed" }

        return msg
    }
}
