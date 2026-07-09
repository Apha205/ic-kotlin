package dev.ic.kotlin.crypto.certification

import dev.ic.kotlin.cbor.CborDecoder
import dev.ic.kotlin.cbor.CborValue

/**
 * Represents a delegation in an IC certificate.
 *
 * A delegation indicates that the certificate was signed by a subnet
 * key rather than the root key directly.
 *
 * @property subnetId the principal bytes of the delegated subnet
 * @property certificate the raw CBOR bytes of the delegation certificate
 */
public class Delegation(public val subnetId: ByteArray, public val certificate: ByteArray) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is Delegation &&
            subnetId.contentEquals(other.subnetId) &&
            certificate.contentEquals(other.certificate))

    override fun hashCode(): Int =
        subnetId.contentHashCode() * 31 + certificate.contentHashCode()
}

/**
 * An IC state certificate containing a hash tree, a BLS signature, and
 * an optional delegation.
 *
 * @property tree the certified hash tree
 * @property signature the BLS signature over the tree's root hash
 * @property delegation optional delegation from a subnet
 */
public class Certificate(
    public val tree: HashTree,
    public val signature: ByteArray,
    public val delegation: Delegation?
) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is Certificate &&
            tree == other.tree &&
            signature.contentEquals(other.signature) &&
            delegation == other.delegation)

    override fun hashCode(): Int {
        var result = tree.hashCode()
        result = 31 * result + signature.contentHashCode()
        result = 31 * result + (delegation?.hashCode() ?: 0)
        return result
    }

    public companion object {
        /**
         * Parses a [Certificate] from raw CBOR bytes.
         *
         * The expected CBOR structure is a map with keys:
         * - "tree" (required): the hash tree in array encoding
         * - "signature" (required): a byte string
         * - "delegation" (optional): a map with "subnet_id" and "certificate" byte strings
         *
         * The self-describe CBOR tag (0xD9D9F7 / tag 55799) is stripped if present.
         *
         * @throws IllegalArgumentException if the CBOR structure is invalid
         */
        public fun fromCbor(bytes: ByteArray): Certificate {
            val decoded = CborDecoder.decode(bytes)
            val unwrapped = unwrapSelfDescribe(decoded)
            return parseCertificateValue(unwrapped)
        }

        private fun unwrapSelfDescribe(value: CborValue): CborValue {
            return when {
                value is CborValue.CborTag && value.tag == CborValue.SELF_DESCRIBE_TAG -> value.value
                else -> value
            }
        }

        private fun parseCertificateValue(value: CborValue): Certificate {
            val map = when (value) {
                is CborValue.CborMap -> value.entries
                else -> throw IllegalArgumentException("Certificate CBOR must be a map, got ${value::class.simpleName}")
            }

            val treeKey = CborValue.CborTextString("tree")
            val sigKey = CborValue.CborTextString("signature")
            val delegationKey = CborValue.CborTextString("delegation")

            val treeValue = map[treeKey]
                ?: throw IllegalArgumentException("Certificate missing 'tree' field")
            val signatureValue = map[sigKey]
                ?: throw IllegalArgumentException("Certificate missing 'signature' field")

            val tree = HashTree.fromCbor(treeValue)
            val signature = when (signatureValue) {
                is CborValue.CborByteString -> signatureValue.bytes
                else -> throw IllegalArgumentException("Certificate 'signature' must be a byte string")
            }

            val delegation = map[delegationKey]?.let { parseDelegation(it) }

            return Certificate(tree, signature, delegation)
        }

        private fun parseDelegation(value: CborValue): Delegation {
            val map = when (value) {
                is CborValue.CborMap -> value.entries
                else -> throw IllegalArgumentException("Delegation must be a map")
            }

            val subnetIdKey = CborValue.CborTextString("subnet_id")
            val certKey = CborValue.CborTextString("certificate")

            val subnetIdValue = map[subnetIdKey]
                ?: throw IllegalArgumentException("Delegation missing 'subnet_id'")
            val certValue = map[certKey]
                ?: throw IllegalArgumentException("Delegation missing 'certificate'")

            val subnetId = when (subnetIdValue) {
                is CborValue.CborByteString -> subnetIdValue.bytes
                else -> throw IllegalArgumentException("Delegation 'subnet_id' must be a byte string")
            }
            val certificate = when (certValue) {
                is CborValue.CborByteString -> certValue.bytes
                else -> throw IllegalArgumentException("Delegation 'certificate' must be a byte string")
            }

            return Delegation(subnetId, certificate)
        }
    }
}
