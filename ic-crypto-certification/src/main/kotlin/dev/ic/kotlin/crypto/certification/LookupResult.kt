package dev.ic.kotlin.crypto.certification

/**
 * Result of looking up a path in a [HashTree].
 *
 * The IC state tree lookup returns one of three outcomes:
 * - [Found]: the path leads to a leaf with the given data.
 * - [Absent]: the tree proves that the path does not exist.
 * - [Unknown]: the path runs into a pruned node so existence cannot be determined.
 */
public sealed class LookupResult {

    /** The path exists and the leaf contains [value]. */
    public data class Found(public val value: ByteArray) : LookupResult() {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Found && value.contentEquals(other.value))

        override fun hashCode(): Int = value.contentHashCode()
    }

    /** The tree certifies that this path does not exist. */
    public object Absent : LookupResult() {
        override fun toString(): String = "Absent"
    }

    /** A pruned node was encountered; the path's existence cannot be determined. */
    public object Unknown : LookupResult() {
        override fun toString(): String = "Unknown"
    }
}
