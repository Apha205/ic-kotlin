package dev.ic.kotlin.crypto.certification

import dev.ic.kotlin.cbor.CborValue
import java.security.MessageDigest

/**
 * Representation of an IC hash tree (MixedHashTree) as described in the
 * Internet Computer interface specification.
 *
 * Each node can compute its [reconstruct] hash using SHA-256 with
 * domain separators, and supports [lookup] to find values at a given path.
 */
public sealed class HashTree {

    /**
     * Computes the representation-independent hash (root hash) of this tree node.
     *
     * Uses SHA-256 with the following domain separators:
     * - Empty: SHA-256("ic-hashtree-empty")
     * - Fork: SHA-256("ic-hashtree-fork" || left.reconstruct() || right.reconstruct())
     * - Labeled: SHA-256("ic-hashtree-labeled" || label || subtree.reconstruct())
     * - Leaf: SHA-256("ic-hashtree-leaf" || data)
     * - Pruned: returns the stored 32-byte hash directly
     */
    public abstract fun reconstruct(): ByteArray

    /**
     * Looks up a value at the given [path] in this tree.
     *
     * @param path a list of label segments to traverse
     * @return [LookupResult.Found] if the path leads to a leaf,
     *   [LookupResult.Absent] if the tree certifies non-existence,
     *   or [LookupResult.Unknown] if a pruned node prevents determination.
     */
    public fun lookup(path: List<ByteArray>): LookupResult {
        return lookupInternal(path, 0)
    }

    /**
     * Internal recursive lookup implementation.
     */
    internal abstract fun lookupInternal(path: List<ByteArray>, index: Int): LookupResult

    /** An empty subtree. */
    public object Empty : HashTree() {
        override fun reconstruct(): ByteArray {
            return domainHash(DOMAIN_EMPTY)
        }

        override fun lookupInternal(path: List<ByteArray>, index: Int): LookupResult {
            return LookupResult.Absent
        }

        override fun toString(): String = "Empty"
    }

    /** A fork with two subtrees. */
    public data class Fork(public val left: HashTree, public val right: HashTree) : HashTree() {
        override fun reconstruct(): ByteArray {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(DOMAIN_FORK.toByteArray(Charsets.UTF_8))
            digest.update(left.reconstruct())
            digest.update(right.reconstruct())
            return digest.digest()
        }

        override fun lookupInternal(path: List<ByteArray>, index: Int): LookupResult {
            val leftResult = left.lookupInternal(path, index)
            val rightResult = right.lookupInternal(path, index)
            return combineLookupResults(leftResult, rightResult)
        }
    }

    /** A labeled node with a label and a subtree. */
    public class Labeled(public val label: ByteArray, public val subtree: HashTree) : HashTree() {
        override fun reconstruct(): ByteArray {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(DOMAIN_LABELED.toByteArray(Charsets.UTF_8))
            digest.update(label)
            digest.update(subtree.reconstruct())
            return digest.digest()
        }

        override fun lookupInternal(path: List<ByteArray>, index: Int): LookupResult {
            if (index >= path.size) {
                return LookupResult.Unknown
            }
            return if (path[index].contentEquals(label)) {
                subtree.lookupInternal(path, index + 1)
            } else {
                LookupResult.Absent
            }
        }

        override fun equals(other: Any?): Boolean =
            this === other || (other is Labeled && label.contentEquals(other.label) && subtree == other.subtree)

        override fun hashCode(): Int = label.contentHashCode() * 31 + subtree.hashCode()

        override fun toString(): String = "Labeled(${label.toHexString()}, $subtree)"
    }

    /** A leaf node containing data. */
    public class Leaf(public val data: ByteArray) : HashTree() {
        override fun reconstruct(): ByteArray {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(DOMAIN_LEAF.toByteArray(Charsets.UTF_8))
            digest.update(data)
            return digest.digest()
        }

        override fun lookupInternal(path: List<ByteArray>, index: Int): LookupResult {
            return if (index == path.size) {
                LookupResult.Found(data)
            } else {
                LookupResult.Absent
            }
        }

        override fun equals(other: Any?): Boolean =
            this === other || (other is Leaf && data.contentEquals(other.data))

        override fun hashCode(): Int = data.contentHashCode()

        override fun toString(): String = "Leaf(${data.toHexString()})"
    }

    /** A pruned node that only contains a precomputed 32-byte hash. */
    public class Pruned(public val hash: ByteArray) : HashTree() {
        override fun reconstruct(): ByteArray = hash

        override fun lookupInternal(path: List<ByteArray>, index: Int): LookupResult {
            return LookupResult.Unknown
        }

        override fun equals(other: Any?): Boolean =
            this === other || (other is Pruned && hash.contentEquals(other.hash))

        override fun hashCode(): Int = hash.contentHashCode()

        override fun toString(): String = "Pruned(${hash.toHexString()})"
    }

    public companion object {
        internal const val DOMAIN_EMPTY: String = "ic-hashtree-empty"
        internal const val DOMAIN_FORK: String = "ic-hashtree-fork"
        internal const val DOMAIN_LABELED: String = "ic-hashtree-labeled"
        internal const val DOMAIN_LEAF: String = "ic-hashtree-leaf"

        /**
         * Parses a [HashTree] from its CBOR representation.
         *
         * The CBOR encoding is an array where the first element is a tag:
         * - 0: Empty
         * - 1: Fork(left, right)
         * - 2: Labeled(label, subtree)
         * - 3: Leaf(data)
         * - 4: Pruned(hash)
         *
         * @throws IllegalArgumentException if the CBOR structure is invalid
         */
        public fun fromCbor(value: CborValue): HashTree {
            val items = when (value) {
                is CborValue.CborArray -> value.items
                else -> throw IllegalArgumentException("HashTree CBOR must be an array, got ${value::class.simpleName}")
            }
            require(items.isNotEmpty()) { "HashTree CBOR array must not be empty" }
            val tag = when (val tagValue = items[0]) {
                is CborValue.CborUnsigned -> tagValue.value.toInt()
                else -> throw IllegalArgumentException("HashTree tag must be an unsigned integer")
            }
            return when (tag) {
                0 -> Empty
                1 -> {
                    require(items.size == 3) { "Fork must have exactly 3 elements (tag + 2 subtrees)" }
                    Fork(fromCbor(items[1]), fromCbor(items[2]))
                }
                2 -> {
                    require(items.size == 3) { "Labeled must have exactly 3 elements (tag + label + subtree)" }
                    val label = when (val labelValue = items[1]) {
                        is CborValue.CborByteString -> labelValue.bytes
                        is CborValue.CborTextString -> labelValue.value.toByteArray(Charsets.UTF_8)
                        else -> throw IllegalArgumentException("Labeled node label must be a byte or text string")
                    }
                    Labeled(label, fromCbor(items[2]))
                }
                3 -> {
                    require(items.size == 2) { "Leaf must have exactly 2 elements (tag + data)" }
                    val data = when (val dataValue = items[1]) {
                        is CborValue.CborByteString -> dataValue.bytes
                        else -> throw IllegalArgumentException("Leaf data must be a byte string")
                    }
                    Leaf(data)
                }
                4 -> {
                    require(items.size == 2) { "Pruned must have exactly 2 elements (tag + hash)" }
                    val hash = when (val hashValue = items[1]) {
                        is CborValue.CborByteString -> hashValue.bytes
                        else -> throw IllegalArgumentException("Pruned hash must be a byte string")
                    }
                    Pruned(hash)
                }
                else -> throw IllegalArgumentException("Unknown HashTree tag: $tag")
            }
        }

        private fun domainHash(domain: String): ByteArray {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(domain.toByteArray(Charsets.UTF_8))
            return digest.digest()
        }

        private fun combineLookupResults(left: LookupResult, right: LookupResult): LookupResult {
            return when {
                left is LookupResult.Found -> left
                right is LookupResult.Found -> right
                left is LookupResult.Unknown || right is LookupResult.Unknown -> LookupResult.Unknown
                else -> LookupResult.Absent
            }
        }
    }
}

/**
 * Extension to convert a ByteArray to a lowercase hex string.
 */
private fun ByteArray.toHexString(): String =
    joinToString("") { "%02x".format(it) }
