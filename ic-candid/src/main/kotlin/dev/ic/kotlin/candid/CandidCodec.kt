package dev.ic.kotlin.candid

/**
 * A reflection-free, bidirectional mapping between a Kotlin type [T] and a
 * dynamically-typed [CandidValue].
 *
 * Ready-made instances for primitive types and combinators live in
 * [CandidCodecs].
 */
public interface CandidCodec<T> {
    /** Converts a Kotlin value to its [CandidValue] representation. */
    public fun encode(value: T): CandidValue

    /**
     * Converts a [CandidValue] back to a Kotlin value.
     *
     * @throws CandidDecodeException if [value] has the wrong shape for [T].
     */
    public fun decode(value: CandidValue): T
}
