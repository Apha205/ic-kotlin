package dev.ic.kotlin.crypto.certification

import dev.ic.kotlin.cbor.CborDecoder
import dev.ic.kotlin.cbor.CborValue

/**
 * Verifies IC state certificates against the NNS root key.
 *
 * Implements the full certificate verification protocol including:
 * - Tree root hash reconstruction
 * - BLS signature verification
 * - Delegation certificate parsing and recursive verification (max depth 1)
 * - Subnet public key extraction from DER encoding
 * - Canister range authorization checks
 *
 * @param rootKey the DER-encoded NNS root public key (133 bytes)
 * @param blsVerifier the BLS signature verifier implementation
 */
public class CertificateVerifier(
    private val rootKey: ByteArray,
    private val blsVerifier: BlsVerifier
) {

    /**
     * Verifies a certificate for the given canister.
     *
     * @param cert the certificate to verify
     * @param canisterId the principal bytes of the canister this certificate is for
     * @return [CertificateVerificationResult.Ok] if valid, or [CertificateVerificationResult.Failed]
     */
    public fun verify(cert: Certificate, canisterId: ByteArray): CertificateVerificationResult {
        return verifyInternal(cert, canisterId, depth = 0)
    }

    private fun verifyInternal(
        cert: Certificate,
        canisterId: ByteArray,
        depth: Int
    ): CertificateVerificationResult {
        if (depth > MAX_DELEGATION_DEPTH) {
            return CertificateVerificationResult.Failed("Certificate has too many delegations")
        }

        // Step 1: Reconstruct the root hash
        val rootHash = cert.tree.reconstruct()

        // Step 2: Build the message = domain_separator + root_hash
        val message = ByteArray(IC_STATE_ROOT_DOMAIN_SEPARATOR.size + rootHash.size)
        IC_STATE_ROOT_DOMAIN_SEPARATOR.copyInto(message)
        rootHash.copyInto(message, IC_STATE_ROOT_DOMAIN_SEPARATOR.size)

        // Step 3: Determine the public key to verify against
        val delegation = cert.delegation
        if (delegation == null) {
            // No delegation: verify directly against the root key
            val publicKey = extractRawKey(rootKey)
                ?: return CertificateVerificationResult.Failed(
                    "Root key has invalid DER format (expected ${DER_EXPECTED_LENGTH} bytes)"
                )

            if (!blsVerifier.verifySignature(cert.signature, message, publicKey)) {
                return CertificateVerificationResult.Failed("BLS signature verification failed")
            }
            return CertificateVerificationResult.Ok
        }

        // Step 4: Handle delegation
        if (depth >= MAX_DELEGATION_DEPTH) {
            return CertificateVerificationResult.Failed("Certificate has too many delegations")
        }

        // Parse the delegation certificate
        val delegationCert: Certificate
        try {
            delegationCert = Certificate.fromCbor(delegation.certificate)
        } catch (e: Exception) {
            return CertificateVerificationResult.Failed(
                "Failed to parse delegation certificate: ${e.message}"
            )
        }

        // Delegation certificate must not itself have a delegation (max depth 1)
        if (delegationCert.delegation != null) {
            return CertificateVerificationResult.Failed("Certificate has too many delegations")
        }

        // Verify the delegation certificate against the root key
        val delegationRootHash = delegationCert.tree.reconstruct()
        val delegationMessage = ByteArray(IC_STATE_ROOT_DOMAIN_SEPARATOR.size + delegationRootHash.size)
        IC_STATE_ROOT_DOMAIN_SEPARATOR.copyInto(delegationMessage)
        delegationRootHash.copyInto(delegationMessage, IC_STATE_ROOT_DOMAIN_SEPARATOR.size)

        val delegationPublicKey = extractRawKey(rootKey)
            ?: return CertificateVerificationResult.Failed(
                "Root key has invalid DER format"
            )

        if (!blsVerifier.verifySignature(delegationCert.signature, delegationMessage, delegationPublicKey)) {
            return CertificateVerificationResult.Failed(
                "Delegation certificate BLS signature verification failed"
            )
        }

        // Look up the subnet public key from the delegation certificate
        val subnetKeyPath = listOf(
            "subnet".toByteArray(Charsets.UTF_8),
            delegation.subnetId,
            "public_key".toByteArray(Charsets.UTF_8)
        )
        val subnetKeyResult = delegationCert.tree.lookup(subnetKeyPath)
        val subnetDerKey = when (subnetKeyResult) {
            is LookupResult.Found -> subnetKeyResult.value
            is LookupResult.Absent -> return CertificateVerificationResult.Failed(
                "Subnet public key not found in delegation certificate"
            )
            is LookupResult.Unknown -> return CertificateVerificationResult.Failed(
                "Subnet public key lookup returned Unknown in delegation certificate"
            )
        }

        // Extract raw key from subnet DER key
        val subnetRawKey = extractRawKey(subnetDerKey)
            ?: return CertificateVerificationResult.Failed(
                "Subnet key has invalid DER format (expected ${DER_EXPECTED_LENGTH} bytes, got ${subnetDerKey.size})"
            )

        // Verify the outer certificate signature against the subnet key
        if (!blsVerifier.verifySignature(cert.signature, message, subnetRawKey)) {
            return CertificateVerificationResult.Failed("BLS signature verification failed")
        }

        // Check canister ranges
        val rangeCheckResult = checkCanisterRanges(delegationCert, delegation.subnetId, canisterId)
        if (rangeCheckResult != null) {
            return rangeCheckResult
        }

        return CertificateVerificationResult.Ok
    }

    private fun checkCanisterRanges(
        delegationCert: Certificate,
        subnetId: ByteArray,
        canisterId: ByteArray
    ): CertificateVerificationResult? {
        // Try the traditional path: /subnet/<subnet_id>/canister_ranges
        val rangesPath = listOf(
            "subnet".toByteArray(Charsets.UTF_8),
            subnetId,
            "canister_ranges".toByteArray(Charsets.UTF_8)
        )
        val rangesResult = delegationCert.tree.lookup(rangesPath)

        val rangesBytes = when (rangesResult) {
            is LookupResult.Found -> rangesResult.value
            is LookupResult.Unknown -> {
                // Cannot determine canister ranges
                return CertificateVerificationResult.Failed(
                    "Canister ranges lookup returned Unknown"
                )
            }
            is LookupResult.Absent -> {
                // Canister ranges not found at the standard path
                return CertificateVerificationResult.Failed(
                    "Canister ranges not found in delegation certificate"
                )
            }
        }

        // Parse the CBOR-encoded ranges: list of pairs of principal byte arrays
        val ranges: List<Pair<ByteArray, ByteArray>>
        try {
            ranges = parseCanisterRanges(rangesBytes)
        } catch (e: Exception) {
            return CertificateVerificationResult.Failed(
                "Failed to parse canister ranges: ${e.message}"
            )
        }

        // Check that the canister ID falls within at least one range
        val isAuthorized = ranges.any { (low, high) ->
            compareByteArrays(canisterId, low) >= 0 && compareByteArrays(canisterId, high) <= 0
        }

        return if (isAuthorized) {
            null // passes the check
        } else {
            CertificateVerificationResult.Failed("Certificate not authorized for this canister")
        }
    }

    public companion object {
        /** Maximum number of delegation levels allowed. */
        public const val MAX_DELEGATION_DEPTH: Int = 1

        private const val DER_PREFIX_LENGTH: Int = 37
        private const val RAW_KEY_LENGTH: Int = 96
        private const val DER_EXPECTED_LENGTH: Int = DER_PREFIX_LENGTH + RAW_KEY_LENGTH

        /**
         * The IC state root domain separator: 0x0D followed by "ic-state-root" (14 bytes total).
         */
        internal val IC_STATE_ROOT_DOMAIN_SEPARATOR: ByteArray = byteArrayOf(
            0x0D, // length prefix
            0x69, 0x63, 0x2D, 0x73, 0x74, 0x61, 0x74, 0x65, // "ic-state"
            0x2D, 0x72, 0x6F, 0x6F, 0x74 // "-root"
        )

        /**
         * Extracts the raw 96-byte BLS public key from a DER-encoded key.
         *
         * @param derKey the DER-encoded key (expected 133 bytes)
         * @return the 96-byte raw key, or null if the format is invalid
         */
        public fun extractRawKey(derKey: ByteArray): ByteArray? {
            if (derKey.size != DER_EXPECTED_LENGTH) {
                return null
            }
            val prefix = derKey.copyOfRange(0, DER_PREFIX_LENGTH)
            if (!prefix.contentEquals(IcRootKey.DER_PREFIX)) {
                return null
            }
            return derKey.copyOfRange(DER_PREFIX_LENGTH, derKey.size)
        }

        /**
         * Parses CBOR-encoded canister ranges into pairs of principal byte arrays.
         *
         * The format is a CBOR array of arrays, where each inner array has exactly
         * two byte strings representing the low and high bounds of a principal range.
         */
        internal fun parseCanisterRanges(bytes: ByteArray): List<Pair<ByteArray, ByteArray>> {
            val decoded = CborDecoder.decode(bytes)
            val outerArray = when (decoded) {
                is CborValue.CborArray -> decoded.items
                is CborValue.CborTag -> {
                    val inner = decoded.value
                    when (inner) {
                        is CborValue.CborArray -> inner.items
                        else -> throw IllegalArgumentException("Expected array inside tag")
                    }
                }
                else -> throw IllegalArgumentException(
                    "Canister ranges must be a CBOR array, got ${decoded::class.simpleName}"
                )
            }

            return outerArray.map { item ->
                val pair = when (item) {
                    is CborValue.CborArray -> item.items
                    else -> throw IllegalArgumentException("Each range must be an array")
                }
                require(pair.size == 2) { "Each range must have exactly 2 elements" }
                val low = when (val v = pair[0]) {
                    is CborValue.CborByteString -> v.bytes
                    else -> throw IllegalArgumentException("Range bound must be a byte string")
                }
                val high = when (val v = pair[1]) {
                    is CborValue.CborByteString -> v.bytes
                    else -> throw IllegalArgumentException("Range bound must be a byte string")
                }
                Pair(low, high)
            }
        }

        /**
         * Compares two byte arrays lexicographically (unsigned).
         */
        internal fun compareByteArrays(a: ByteArray, b: ByteArray): Int {
            val minLen = minOf(a.size, b.size)
            for (i in 0 until minLen) {
                val cmp = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (cmp != 0) return cmp
            }
            return a.size - b.size
        }
    }
}
