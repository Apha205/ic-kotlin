package dev.ic.kotlin.candid

/**
 * Internal structural representation of a Candid wire type, used by
 * [CandidEncoder] to build the type table and by [CandidDecoder] as the
 * parsed form of type table entries.
 *
 * Ported from the type opcodes in
 * referencecode/candid-master/rust/candid/src/types/internal.rs and the type
 * table grammar in referencecode/candid-master/spec/Candid.md:
 * null=-1, bool=-2, nat=-3, int=-4, nat8=-5, nat16=-6, nat32=-7, nat64=-8,
 * int8=-9, int16=-10, int32=-11, int64=-12, float32=-13, float64=-14,
 * text=-15, reserved=-16, empty=-17, opt=-18, vec=-19, record=-20,
 * variant=-21, func=-22, service=-23, principal=-24.
 */
internal sealed class WireType {

    /** A primitive type identified by its (negative) opcode, including principal (-24). */
    data class Prim(val opcode: Long) : WireType()

    /** `opt <inner>` (opcode -18). */
    data class Opt(val inner: WireType) : WireType()

    /** `vec <inner>` (opcode -19). */
    data class Vec(val inner: WireType) : WireType()

    /** `record { ... }` (opcode -20); fields sorted ascending by id. */
    data class Record(val fields: List<Pair<UInt, WireType>>) : WireType()

    /** `variant { ... }` (opcode -21); alternatives sorted ascending by id. */
    data class Variant(val fields: List<Pair<UInt, WireType>>) : WireType()

    /**
     * `func (<args>) -> (<rets>) <anns>` (opcode -22). Dynamic values carry no
     * signature, so the encoder always emits `func () -> ()`; the decoder
     * records the parsed signature here.
     */
    data class Func(
        val args: List<WireType>,
        val rets: List<WireType>,
        val annotations: List<Int>,
    ) : WireType()

    /** `service { ... }` (opcode -23); the encoder always emits `service {}`. */
    data class Service(val methods: List<Pair<String, WireType>>) : WireType()

    /**
     * A reference to a type table entry by index, used only on the decode side
     * (encode-side interning replaces composites with indices at write time).
     */
    data class TableRef(val index: Int) : WireType()

    companion object {
        const val OP_NULL = -1L
        const val OP_BOOL = -2L
        const val OP_NAT = -3L
        const val OP_INT = -4L
        const val OP_NAT8 = -5L
        const val OP_NAT16 = -6L
        const val OP_NAT32 = -7L
        const val OP_NAT64 = -8L
        const val OP_INT8 = -9L
        const val OP_INT16 = -10L
        const val OP_INT32 = -11L
        const val OP_INT64 = -12L
        const val OP_FLOAT32 = -13L
        const val OP_FLOAT64 = -14L
        const val OP_TEXT = -15L
        const val OP_RESERVED = -16L
        const val OP_EMPTY = -17L
        const val OP_OPT = -18L
        const val OP_VEC = -19L
        const val OP_RECORD = -20L
        const val OP_VARIANT = -21L
        const val OP_FUNC = -22L
        const val OP_SERVICE = -23L
        const val OP_PRINCIPAL = -24L
    }
}
