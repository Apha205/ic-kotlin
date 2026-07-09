package dev.ic.kotlin.candid

/**
 * Decodes Candid binary messages into dynamically-typed [CandidValue]s.
 *
 * Ported from referencecode/candid-master/rust/candid/src/de.rs and
 * referencecode/candid-master/rust/candid/src/binary_parser.rs, following the
 * wire grammar in referencecode/candid-master/spec/Candid.md.
 *
 * Robustness guards: the type table is capped at [MAX_TYPE_TABLE_SIZE]
 * entries, and both type resolution and value decoding are capped at
 * [MAX_RECURSION_DEPTH]. `vec nat8` values decode as [CandidValue.CandidBlob]
 * (the library-wide normalization). Unknown or "future" type opcodes throw
 * [UnsupportedCandidTypeException].
 */
public object CandidDecoder {

    /** Maximum number of entries accepted in the type table. */
    public const val MAX_TYPE_TABLE_SIZE: Int = 10_000

    /** Maximum recursion depth for type resolution and value decoding. */
    public const val MAX_RECURSION_DEPTH: Int = 128

    /**
     * Decodes a Candid message into its argument values.
     *
     * @throws CandidDecodeException on malformed input.
     * @throws UnsupportedCandidTypeException on unknown type opcodes.
     */
    public fun decode(bytes: ByteArray): List<CandidValue> {
        val cursor = ByteCursor(bytes)
        val magic = cursor.readBytes(4)
        if (!(magic[0] == 0x44.toByte() && magic[1] == 0x49.toByte() &&
                magic[2] == 0x44.toByte() && magic[3] == 0x4c.toByte())
        ) {
            throw CandidDecodeException("Invalid Candid magic; expected \"DIDL\"")
        }

        val table = readTypeTable(cursor)

        val argCount = readLength(cursor, "argument count")
        val argTypes = ArrayList<WireType>(argCount)
        repeat(argCount) {
            argTypes.add(typeRef(Leb128.readSignedLong(cursor), table))
        }

        val values = ArrayList<CandidValue>(argCount)
        for (argType in argTypes) {
            values.add(readValue(cursor, argType, table, 0))
        }
        return values
    }

    private fun readTypeTable(cursor: ByteCursor): List<WireType> {
        val size = readLength(cursor, "type table size")
        if (size > MAX_TYPE_TABLE_SIZE) {
            throw CandidDecodeException("Type table size $size exceeds limit $MAX_TYPE_TABLE_SIZE")
        }
        val table = ArrayList<WireType>(size)
        repeat(size) {
            val opcode = Leb128.readSignedLong(cursor)
            val entry: WireType = when (opcode) {
                WireType.OP_OPT -> WireType.Opt(rawTypeRef(cursor))
                WireType.OP_VEC -> WireType.Vec(rawTypeRef(cursor))
                WireType.OP_RECORD -> WireType.Record(readFields(cursor))
                WireType.OP_VARIANT -> WireType.Variant(readFields(cursor))
                WireType.OP_FUNC -> {
                    val args = readTypeRefList(cursor, "func argument count")
                    val rets = readTypeRefList(cursor, "func result count")
                    val annCount = readLength(cursor, "func annotation count")
                    val anns = ArrayList<Int>(annCount)
                    repeat(annCount) { anns.add(cursor.readByte()) }
                    WireType.Func(args, rets, anns)
                }
                WireType.OP_SERVICE -> {
                    val methodCount = readLength(cursor, "service method count")
                    val methods = ArrayList<Pair<String, WireType>>(methodCount)
                    repeat(methodCount) {
                        val nameLen = readLength(cursor, "method name length")
                        val name = String(cursor.readBytes(nameLen), Charsets.UTF_8)
                        methods.add(name to rawTypeRef(cursor))
                    }
                    WireType.Service(methods)
                }
                else -> throw UnsupportedCandidTypeException(
                    "Type table entries must be composite types; got opcode $opcode",
                )
            }
            table.add(entry)
        }
        // Validate all table-internal references now that the table size is known.
        for (entry in table) validateRefs(entry, table.size)
        return table
    }

    private fun readFields(cursor: ByteCursor): List<Pair<UInt, WireType>> {
        val count = readLength(cursor, "field count")
        val fields = ArrayList<Pair<UInt, WireType>>(count)
        var previousId = -1L
        repeat(count) {
            val id = Leb128.readUnsignedLong(cursor)
            if (id > 0xffffffffL) throw CandidDecodeException("Field id $id exceeds 32 bits")
            if (id <= previousId) {
                throw CandidDecodeException("Record/variant field ids must be strictly ascending")
            }
            previousId = id
            fields.add(id.toUInt() to rawTypeRef(cursor))
        }
        return fields
    }

    private fun readTypeRefList(cursor: ByteCursor, what: String): List<WireType> {
        val count = readLength(cursor, what)
        val list = ArrayList<WireType>(count)
        repeat(count) { list.add(rawTypeRef(cursor)) }
        return list
    }

    /** Reads a type reference inside the type table (table not yet complete). */
    private fun rawTypeRef(cursor: ByteCursor): WireType {
        val code = Leb128.readSignedLong(cursor)
        return if (code >= 0) {
            if (code > Int.MAX_VALUE) throw CandidDecodeException("Type index $code is too large")
            WireType.TableRef(code.toInt())
        } else {
            primType(code)
        }
    }

    private fun validateRefs(type: WireType, tableSize: Int) {
        when (type) {
            is WireType.TableRef ->
                if (type.index >= tableSize) {
                    throw CandidDecodeException("Type index ${type.index} out of bounds (table size $tableSize)")
                }
            is WireType.Opt -> validateRefs(type.inner, tableSize)
            is WireType.Vec -> validateRefs(type.inner, tableSize)
            is WireType.Record -> type.fields.forEach { validateRefs(it.second, tableSize) }
            is WireType.Variant -> type.fields.forEach { validateRefs(it.second, tableSize) }
            is WireType.Func -> {
                type.args.forEach { validateRefs(it, tableSize) }
                type.rets.forEach { validateRefs(it, tableSize) }
            }
            is WireType.Service -> type.methods.forEach { validateRefs(it.second, tableSize) }
            is WireType.Prim -> Unit
        }
    }

    /** Resolves a top-level sleb128 type reference against the completed table. */
    private fun typeRef(code: Long, table: List<WireType>): WireType {
        return if (code >= 0) {
            if (code >= table.size) {
                throw CandidDecodeException("Type index $code out of bounds (table size ${table.size})")
            }
            WireType.TableRef(code.toInt())
        } else {
            primType(code)
        }
    }

    private fun primType(opcode: Long): WireType {
        if (opcode in WireType.OP_PRINCIPAL..WireType.OP_NULL && opcode !in NON_PRIM_OPCODES) {
            return WireType.Prim(opcode)
        }
        throw UnsupportedCandidTypeException("Unknown or non-primitive type opcode $opcode")
    }

    private val NON_PRIM_OPCODES = setOf(
        WireType.OP_OPT, WireType.OP_VEC, WireType.OP_RECORD,
        WireType.OP_VARIANT, WireType.OP_FUNC, WireType.OP_SERVICE,
    )

    /** Follows [WireType.TableRef] indirections, guarding against reference cycles. */
    private fun resolve(type: WireType, table: List<WireType>): WireType {
        var current = type
        var hops = 0
        while (current is WireType.TableRef) {
            if (++hops > table.size) {
                throw CandidDecodeException("Type table contains a reference cycle")
            }
            current = table[current.index]
        }
        return current
    }

    private fun readValue(cursor: ByteCursor, type: WireType, table: List<WireType>, depth: Int): CandidValue {
        if (depth > MAX_RECURSION_DEPTH) {
            throw CandidDecodeException("Candid value nesting exceeds $MAX_RECURSION_DEPTH")
        }
        return when (val resolved = resolve(type, table)) {
            is WireType.Prim -> readPrimValue(cursor, resolved.opcode)
            is WireType.Opt -> {
                when (val flag = cursor.readByte()) {
                    0 -> CandidValue.CandidOpt(null)
                    1 -> CandidValue.CandidOpt(readValue(cursor, resolved.inner, table, depth + 1))
                    else -> throw CandidDecodeException("Invalid opt flag $flag")
                }
            }
            is WireType.Vec -> {
                val count = readLength(cursor, "vector length")
                val elementType = resolve(resolved.inner, table)
                if (elementType is WireType.Prim && elementType.opcode == WireType.OP_NAT8) {
                    CandidValue.CandidBlob(cursor.readBytes(count))
                } else {
                    // Cap the preallocation; a hostile length cannot force a huge allocation
                    // up front (each iteration still consumes input or produces a value).
                    val items = ArrayList<CandidValue>(minOf(count, cursor.remaining + 1))
                    repeat(count) { items.add(readValue(cursor, elementType, table, depth + 1)) }
                    CandidValue.CandidVec(items)
                }
            }
            is WireType.Record -> {
                val fields = LinkedHashMap<UInt, CandidValue>(resolved.fields.size)
                for ((id, fieldType) in resolved.fields) {
                    fields[id] = readValue(cursor, fieldType, table, depth + 1)
                }
                CandidValue.CandidRecord(fields)
            }
            is WireType.Variant -> {
                val index = readLength(cursor, "variant index")
                if (index >= resolved.fields.size) {
                    throw CandidDecodeException(
                        "Variant index $index out of bounds (${resolved.fields.size} alternatives)",
                    )
                }
                val (id, altType) = resolved.fields[index]
                CandidValue.CandidVariant(id, readValue(cursor, altType, table, depth + 1))
            }
            is WireType.Func -> {
                // M(pub(s,n) : func) = i8(1) M(s : service {}) M(n : text): the outer
                // flag marks a non-opaque func, and the embedded service value carries
                // its own flag byte.
                when (val flag = cursor.readByte()) {
                    0 -> throw UnsupportedCandidTypeException("Opaque func references are not supported")
                    1 -> {
                        val principal = readReferencedPrincipal(cursor, "service")
                        val nameLen = readLength(cursor, "func method name length")
                        val method = String(cursor.readBytes(nameLen), Charsets.UTF_8)
                        CandidValue.CandidFunc(principal, method)
                    }
                    else -> throw CandidDecodeException("Invalid func reference flag $flag")
                }
            }
            is WireType.Service ->
                CandidValue.CandidService(readReferencedPrincipal(cursor, "service"))
            is WireType.TableRef -> throw CandidDecodeException("Unresolved type table reference")
        }
    }

    private fun readPrimValue(cursor: ByteCursor, opcode: Long): CandidValue = when (opcode) {
        WireType.OP_NULL -> CandidValue.CandidNull
        WireType.OP_BOOL -> when (val b = cursor.readByte()) {
            0 -> CandidValue.CandidBool(false)
            1 -> CandidValue.CandidBool(true)
            else -> throw CandidDecodeException("Invalid bool value $b")
        }
        WireType.OP_NAT -> CandidValue.CandidNat(Leb128.readUnsignedBig(cursor))
        WireType.OP_INT -> CandidValue.CandidInt(Leb128.readSignedBig(cursor))
        WireType.OP_NAT8 -> CandidValue.CandidNat8(cursor.readByte().toUByte())
        WireType.OP_NAT16 -> CandidValue.CandidNat16(readLittleEndian(cursor, 2).toUShort())
        WireType.OP_NAT32 -> CandidValue.CandidNat32(readLittleEndian(cursor, 4).toUInt())
        WireType.OP_NAT64 -> CandidValue.CandidNat64(readLittleEndian(cursor, 8).toULong())
        WireType.OP_INT8 -> CandidValue.CandidInt8(cursor.readByte().toByte())
        WireType.OP_INT16 -> CandidValue.CandidInt16(readLittleEndian(cursor, 2).toShort())
        WireType.OP_INT32 -> CandidValue.CandidInt32(readLittleEndian(cursor, 4).toInt())
        WireType.OP_INT64 -> CandidValue.CandidInt64(readLittleEndian(cursor, 8))
        WireType.OP_FLOAT32 ->
            CandidValue.CandidFloat32(java.lang.Float.intBitsToFloat(readLittleEndian(cursor, 4).toInt()))
        WireType.OP_FLOAT64 ->
            CandidValue.CandidFloat64(java.lang.Double.longBitsToDouble(readLittleEndian(cursor, 8)))
        WireType.OP_TEXT -> {
            val len = readLength(cursor, "text length")
            CandidValue.CandidText(String(cursor.readBytes(len), Charsets.UTF_8))
        }
        WireType.OP_RESERVED -> CandidValue.CandidReserved
        WireType.OP_EMPTY -> throw CandidDecodeException("Cannot decode a value of type `empty`")
        WireType.OP_PRINCIPAL ->
            CandidValue.CandidPrincipal(readReferencedPrincipal(cursor, "principal"))
        else -> throw UnsupportedCandidTypeException("Unknown primitive type opcode $opcode")
    }

    /** Reads `i8(1) leb128(N) i8^N` — a non-opaque principal/service reference. */
    private fun readReferencedPrincipal(cursor: ByteCursor, what: String): Principal {
        when (val flag = cursor.readByte()) {
            0 -> throw UnsupportedCandidTypeException("Opaque $what references are not supported")
            1 -> Unit
            else -> throw CandidDecodeException("Invalid $what reference flag $flag")
        }
        val len = readLength(cursor, "$what length")
        val bytes = cursor.readBytes(len)
        if (bytes.size > Principal.MAX_LENGTH_IN_BYTES) {
            throw CandidDecodeException("Principal is longer than ${Principal.MAX_LENGTH_IN_BYTES} bytes")
        }
        return Principal.fromBytes(bytes)
    }

    private fun readLittleEndian(cursor: ByteCursor, byteCount: Int): Long {
        var value = 0L
        for (i in 0 until byteCount) {
            value = value or (cursor.readByte().toLong() shl (8 * i))
        }
        return value
    }

    private fun readLength(cursor: ByteCursor, what: String): Int {
        val length = Leb128.readUnsignedLong(cursor)
        if (length > Int.MAX_VALUE) throw CandidDecodeException("Candid $what $length is too large")
        return length.toInt()
    }
}
