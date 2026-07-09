package dev.ic.kotlin.candid

import java.io.ByteArrayOutputStream

/**
 * Encodes dynamically-typed [CandidValue] argument sequences to the Candid
 * binary format: the `DIDL` magic, a deduplicated type table, the argument
 * types, and the argument values.
 *
 * Ported from referencecode/candid-master/rust/candid/src/ser.rs and the wire
 * format in referencecode/candid-master/spec/Candid.md.
 *
 * Deterministic output: record fields are sorted ascending by field id (as the
 * spec requires), composite types are interned in first-use order, and
 * `vec nat8` values are normalized to [CandidValue.CandidBlob] before encoding.
 */
public object CandidEncoder {

    /** Encodes [args] as a Candid message. */
    public fun encode(args: List<CandidValue>): ByteArray {
        val normalized = args.map { normalize(it) }
        val table = TypeTableBuilder()
        val argTypeRefs = normalized.map { table.intern(typeOf(it)) }

        val out = ByteArrayOutputStream()
        out.write(MAGIC)
        // Type table.
        Leb128.writeUnsigned(out, table.entries.size.toLong())
        for (entry in table.entries) out.write(entry)
        // Argument types.
        Leb128.writeUnsigned(out, normalized.size.toLong())
        for (ref in argTypeRefs) Leb128.writeSigned(out, ref)
        // Argument values.
        for (value in normalized) writeValue(out, value)
        return out.toByteArray()
    }

    /**
     * Recursively normalizes [value]: any [CandidValue.CandidVec] whose items are
     * all [CandidValue.CandidNat8] (including the case where it is empty and thus
     * ambiguous — empty vecs stay vecs) becomes a [CandidValue.CandidBlob].
     */
    public fun normalize(value: CandidValue): CandidValue = when (value) {
        is CandidValue.CandidVec -> {
            if (value.items.isNotEmpty() && value.items.all { it is CandidValue.CandidNat8 }) {
                CandidValue.CandidBlob(
                    ByteArray(value.items.size) {
                        (value.items[it] as CandidValue.CandidNat8).value.toByte()
                    },
                )
            } else {
                CandidValue.CandidVec(value.items.map { normalize(it) })
            }
        }
        is CandidValue.CandidOpt -> CandidValue.CandidOpt(value.value?.let { normalize(it) })
        is CandidValue.CandidRecord -> CandidValue.CandidRecord(value.fields.mapValues { normalize(it.value) })
        is CandidValue.CandidVariant -> CandidValue.CandidVariant(value.tag, normalize(value.value))
        else -> value
    }

    /** Infers the wire type of a value, following `IDLValue::value_ty` in the Rust reference. */
    private fun typeOf(value: CandidValue): WireType = when (value) {
        is CandidValue.CandidNull -> WireType.Prim(WireType.OP_NULL)
        is CandidValue.CandidBool -> WireType.Prim(WireType.OP_BOOL)
        is CandidValue.CandidNat -> WireType.Prim(WireType.OP_NAT)
        is CandidValue.CandidInt -> WireType.Prim(WireType.OP_INT)
        is CandidValue.CandidNat8 -> WireType.Prim(WireType.OP_NAT8)
        is CandidValue.CandidNat16 -> WireType.Prim(WireType.OP_NAT16)
        is CandidValue.CandidNat32 -> WireType.Prim(WireType.OP_NAT32)
        is CandidValue.CandidNat64 -> WireType.Prim(WireType.OP_NAT64)
        is CandidValue.CandidInt8 -> WireType.Prim(WireType.OP_INT8)
        is CandidValue.CandidInt16 -> WireType.Prim(WireType.OP_INT16)
        is CandidValue.CandidInt32 -> WireType.Prim(WireType.OP_INT32)
        is CandidValue.CandidInt64 -> WireType.Prim(WireType.OP_INT64)
        is CandidValue.CandidFloat32 -> WireType.Prim(WireType.OP_FLOAT32)
        is CandidValue.CandidFloat64 -> WireType.Prim(WireType.OP_FLOAT64)
        is CandidValue.CandidText -> WireType.Prim(WireType.OP_TEXT)
        is CandidValue.CandidReserved -> WireType.Prim(WireType.OP_RESERVED)
        is CandidValue.CandidEmpty -> WireType.Prim(WireType.OP_EMPTY)
        is CandidValue.CandidOpt ->
            WireType.Opt(value.value?.let { typeOf(it) } ?: WireType.Prim(WireType.OP_EMPTY))
        is CandidValue.CandidBlob -> WireType.Vec(WireType.Prim(WireType.OP_NAT8))
        is CandidValue.CandidVec ->
            WireType.Vec(
                if (value.items.isEmpty()) WireType.Prim(WireType.OP_EMPTY) else typeOf(value.items[0]),
            )
        is CandidValue.CandidRecord ->
            WireType.Record(value.fields.map { (id, v) -> id to typeOf(v) })
        is CandidValue.CandidVariant ->
            WireType.Variant(listOf(value.tag to typeOf(value.value)))
        is CandidValue.CandidPrincipal -> WireType.Prim(WireType.OP_PRINCIPAL)
        is CandidValue.CandidFunc -> WireType.Func(emptyList(), emptyList(), emptyList())
        is CandidValue.CandidService -> WireType.Service(emptyList())
    }

    /**
     * Builds the deduplicated type table. [intern] returns the sleb128-encodable
     * type reference: a negative primitive opcode or a non-negative table index.
     */
    private class TypeTableBuilder {
        val entries = ArrayList<ByteArray>()
        private val indexByKey = HashMap<String, Int>()

        fun intern(type: WireType): Long = when (type) {
            is WireType.Prim -> type.opcode
            is WireType.Opt -> addEntry {
                Leb128.writeSigned(it, WireType.OP_OPT)
                Leb128.writeSigned(it, intern(type.inner))
            }
            is WireType.Vec -> addEntry {
                Leb128.writeSigned(it, WireType.OP_VEC)
                Leb128.writeSigned(it, intern(type.inner))
            }
            is WireType.Record -> addFieldedEntry(WireType.OP_RECORD, type.fields)
            is WireType.Variant -> addFieldedEntry(WireType.OP_VARIANT, type.fields)
            is WireType.Func -> addEntry {
                // Dynamic values carry no signature; encode as `func () -> ()`.
                Leb128.writeSigned(it, WireType.OP_FUNC)
                Leb128.writeUnsigned(it, 0L) // args
                Leb128.writeUnsigned(it, 0L) // rets
                Leb128.writeUnsigned(it, 0L) // annotations
            }
            is WireType.Service -> addEntry {
                // Dynamic values carry no method list; encode as `service {}`.
                Leb128.writeSigned(it, WireType.OP_SERVICE)
                Leb128.writeUnsigned(it, 0L) // methods
            }
            is WireType.TableRef -> type.index.toLong()
        }

        private fun addFieldedEntry(opcode: Long, fields: List<Pair<UInt, WireType>>): Long {
            val sorted = fields.sortedBy { it.first }
            val refs = sorted.map { it.first to intern(it.second) }
            return addEntry { out ->
                Leb128.writeSigned(out, opcode)
                Leb128.writeUnsigned(out, refs.size.toLong())
                for ((id, ref) in refs) {
                    Leb128.writeUnsigned(out, id.toLong())
                    Leb128.writeSigned(out, ref)
                }
            }
        }

        private inline fun addEntry(write: (ByteArrayOutputStream) -> Unit): Long {
            val buffer = ByteArrayOutputStream()
            write(buffer)
            val bytes = buffer.toByteArray()
            val key = bytes.joinToString(",") { it.toString() }
            val existing = indexByKey[key]
            if (existing != null) return existing.toLong()
            entries.add(bytes)
            val index = entries.size - 1
            indexByKey[key] = index
            return index.toLong()
        }
    }

    private fun writeValue(out: ByteArrayOutputStream, value: CandidValue) {
        when (value) {
            is CandidValue.CandidNull, is CandidValue.CandidReserved -> Unit
            is CandidValue.CandidEmpty ->
                throw IllegalArgumentException("A value of type `empty` cannot be encoded")
            is CandidValue.CandidBool -> out.write(if (value.value) 1 else 0)
            is CandidValue.CandidNat -> Leb128.writeUnsigned(out, value.value)
            is CandidValue.CandidInt -> Leb128.writeSigned(out, value.value)
            is CandidValue.CandidNat8 -> out.write(value.value.toInt())
            is CandidValue.CandidNat16 -> writeLittleEndian(out, value.value.toLong(), 2)
            is CandidValue.CandidNat32 -> writeLittleEndian(out, value.value.toLong(), 4)
            is CandidValue.CandidNat64 -> writeLittleEndian(out, value.value.toLong(), 8)
            is CandidValue.CandidInt8 -> out.write(value.value.toInt() and 0xff)
            is CandidValue.CandidInt16 -> writeLittleEndian(out, value.value.toLong(), 2)
            is CandidValue.CandidInt32 -> writeLittleEndian(out, value.value.toLong(), 4)
            is CandidValue.CandidInt64 -> writeLittleEndian(out, value.value, 8)
            is CandidValue.CandidFloat32 ->
                writeLittleEndian(out, java.lang.Float.floatToIntBits(value.value).toLong(), 4)
            is CandidValue.CandidFloat64 ->
                writeLittleEndian(out, java.lang.Double.doubleToLongBits(value.value), 8)
            is CandidValue.CandidText -> {
                val utf8 = value.value.toByteArray(Charsets.UTF_8)
                Leb128.writeUnsigned(out, utf8.size.toLong())
                out.write(utf8)
            }
            is CandidValue.CandidOpt -> {
                if (value.value == null) {
                    out.write(0)
                } else {
                    out.write(1)
                    writeValue(out, value.value)
                }
            }
            is CandidValue.CandidBlob -> {
                Leb128.writeUnsigned(out, value.bytes.size.toLong())
                out.write(value.bytes)
            }
            is CandidValue.CandidVec -> {
                Leb128.writeUnsigned(out, value.items.size.toLong())
                for (item in value.items) writeValue(out, item)
            }
            is CandidValue.CandidRecord -> {
                for ((_, fieldValue) in value.fields) writeValue(out, fieldValue)
            }
            is CandidValue.CandidVariant -> {
                // The inferred variant type has exactly one alternative: index 0.
                Leb128.writeUnsigned(out, 0L)
                writeValue(out, value.value)
            }
            is CandidValue.CandidPrincipal -> writePrincipal(out, value.principal)
            is CandidValue.CandidService -> writePrincipal(out, value.principal)
            is CandidValue.CandidFunc -> {
                out.write(1) // non-opaque func reference
                writePrincipal(out, value.principal)
                val utf8 = value.method.toByteArray(Charsets.UTF_8)
                Leb128.writeUnsigned(out, utf8.size.toLong())
                out.write(utf8)
            }
        }
    }

    private fun writePrincipal(out: ByteArrayOutputStream, principal: Principal) {
        out.write(1) // non-opaque reference
        val bytes = principal.bytes
        Leb128.writeUnsigned(out, bytes.size.toLong())
        out.write(bytes)
    }

    private fun writeLittleEndian(out: ByteArrayOutputStream, value: Long, byteCount: Int) {
        for (i in 0 until byteCount) {
            out.write(((value ushr (8 * i)) and 0xff).toInt())
        }
    }

    private val MAGIC: ByteArray = byteArrayOf(0x44, 0x49, 0x44, 0x4c) // "DIDL"
}
