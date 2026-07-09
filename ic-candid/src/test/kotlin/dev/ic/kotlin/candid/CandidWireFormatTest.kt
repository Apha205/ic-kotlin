package dev.ic.kotlin.candid

import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Golden wire-format vectors hand-derived from
 * referencecode/candid-master/spec/Candid.md.
 */
class CandidWireFormatTest {

    private fun hex(s: String): ByteArray =
        ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun assertGolden(expectedHex: String, args: List<CandidValue>) {
        assertEquals(expectedHex, toHex(CandidEncoder.encode(args)))
        val decoded = CandidDecoder.decode(hex(expectedHex))
        assertEquals(args.map { CandidEncoder.normalize(it) }, decoded)
    }

    @Test
    fun emptyArgs() {
        // "DIDL" + empty type table + zero args.
        assertGolden("4449444c0000", emptyList())
    }

    @Test
    fun natOne() {
        // nat opcode -3 = 0x7d; leb128(1) = 0x01.
        assertGolden("4449444c00017d01", listOf(CandidValue.CandidNat(BigInteger.ONE)))
    }

    @Test
    fun intMinusOne() {
        // int opcode -4 = 0x7c; sleb128(-1) = 0x7f.
        assertGolden("4449444c00017c7f", listOf(CandidValue.CandidInt(BigInteger.valueOf(-1))))
    }

    @Test
    fun textHi() {
        // text opcode -15 = 0x71; leb128(2) "hi".
        assertGolden("4449444c000171026869", listOf(CandidValue.CandidText("hi")))
    }

    @Test
    fun optNat() {
        // A dynamic `none` carries no inner type, so it encodes as opt(0x6e) empty(0x6f)
        // — matching the Rust reference where IDLValue::None has type Opt(Empty).
        assertGolden("4449444c016e6f010000", listOf(CandidValue.CandidOpt(null)))
        // `opt nat = some 5`: type table [opt(0x6e) nat(0x7d)]; value: i8(1) leb128(5).
        assertGolden(
            "4449444c016e7d01000105",
            listOf(CandidValue.CandidOpt(CandidValue.CandidNat(BigInteger.valueOf(5)))),
        )
    }

    @Test
    fun blobIsVecNat8() {
        // Type table: [vec(0x6d) nat8(0x7b)]; value: leb128(4) "DIDL".
        assertGolden(
            "4449444c016d7b0100044449444c",
            listOf(CandidValue.CandidBlob("DIDL".toByteArray(Charsets.US_ASCII))),
        )
        // A vec of nat8 values normalizes to the same bytes.
        assertGolden(
            "4449444c016d7b0100044449444c",
            listOf(
                CandidValue.CandidVec(
                    "DIDL".toByteArray(Charsets.US_ASCII).map {
                        CandidValue.CandidNat8(it.toUByte())
                    },
                ),
            ),
        )
    }

    @Test
    fun recordAB() {
        // record {a = 1 : nat; b = 2 : nat}; hash("a") = 97, hash("b") = 98.
        // Type table: [record(0x6c) 2 fields: 97 -> nat, 98 -> nat]; values 01 02.
        assertGolden(
            "4449444c016c02617d627d01000102",
            listOf(
                CandidValue.CandidRecord(
                    mapOf(
                        fieldId("a") to CandidValue.CandidNat(BigInteger.ONE),
                        fieldId("b") to CandidValue.CandidNat(BigInteger.valueOf(2)),
                    ),
                ),
            ),
        )
    }

    @Test
    fun recordFieldsSortedById() {
        // Field insertion order must not affect the encoding.
        val encodedOrdered = CandidEncoder.encode(
            listOf(
                CandidValue.CandidRecord(
                    linkedMapOf(
                        fieldId("b") to CandidValue.CandidNat(BigInteger.valueOf(2)),
                        fieldId("a") to CandidValue.CandidNat(BigInteger.ONE),
                    ),
                ),
            ),
        )
        assertEquals("4449444c016c02617d627d01000102", toHex(encodedOrdered))
    }

    @Test
    fun variantOk() {
        // variant {ok = 42 : nat}; hash("ok") = 24860, leb128(24860) = 9c c2 01.
        // Type table: [variant(0x6b) 1 alt: 24860 -> nat]; value: index 0, leb128(42) = 2a.
        assertGolden(
            "4449444c016b019cc2017d0100002a",
            listOf(CandidValue.CandidVariant(fieldId("ok"), CandidValue.CandidNat(BigInteger.valueOf(42)))),
        )
    }

    @Test
    fun principalValue() {
        // principal opcode -24 = 0x68; value: i8(1) leb128(len) bytes.
        val principal = Principal.anonymous()
        assertGolden(
            "4449444c000168010104",
            listOf(CandidValue.CandidPrincipal(principal)),
        )
    }

    @Test
    fun boolAndFixedWidthValues() {
        assertGolden("4449444c00017e01", listOf(CandidValue.CandidBool(true)))
        // nat16 opcode -6 = 0x7a; little-endian 0x0102 = 02 01.
        assertGolden("4449444c00017a0201", listOf(CandidValue.CandidNat16(0x0102u)))
        // int64 opcode -12 = 0x74; -2 little-endian.
        assertGolden("4449444c000174feffffffffffffff", listOf(CandidValue.CandidInt64(-2)))
    }

    @Test
    fun multipleArgs() {
        // (nat 1, text "hi"): types 7d 71.
        assertGolden(
            "4449444c00027d71010268 69".replace(" ", ""),
            listOf(CandidValue.CandidNat(BigInteger.ONE), CandidValue.CandidText("hi")),
        )
    }

    @Test
    fun serviceReference() {
        // Type table: [service(0x69) 0 methods]; value: i8(1) + principal bytes.
        assertGolden(
            "4449444c0169000100010104",
            listOf(CandidValue.CandidService(Principal.anonymous())),
        )
    }

    @Test
    fun funcReference() {
        // Type table: [func(0x6a) 0 args, 0 rets, 0 anns];
        // value: i8(1) (non-opaque func) + service value (i8(1) + principal) + method name.
        assertGolden(
            "4449444c016a000000010001010104" + "03" + toHex("foo".toByteArray()),
            listOf(CandidValue.CandidFunc(Principal.anonymous(), "foo")),
        )
    }

    @Test
    fun rejectsBadMagic() {
        assertFailsWith<CandidDecodeException> { CandidDecoder.decode(hex("4449444d0000")) }
        assertFailsWith<CandidDecodeException> { CandidDecoder.decode(ByteArray(0)) }
    }

    @Test
    fun rejectsUnknownTypeOpcode() {
        // Opcode -25 (future type) as an argument type.
        assertFailsWith<UnsupportedCandidTypeException> { CandidDecoder.decode(hex("4449444c000167")) }
    }

    @Test
    fun rejectsOutOfBoundsTypeIndex() {
        // Arg type references table index 5 with an empty table.
        assertFailsWith<CandidDecodeException> { CandidDecoder.decode(hex("4449444c000105")) }
    }

    @Test
    fun rejectsTruncatedValue() {
        // Declares nat arg but no value bytes.
        assertFailsWith<CandidDecodeException> { CandidDecoder.decode(hex("4449444c00017d")) }
    }

    @Test
    fun decodesRecursiveTypeTable() {
        // type List = opt record { 0 : nat; 1 : List }
        // Type table (2 entries):
        //   entry 0: opt(0x6e) ref 1                     -> 6e 01
        //   entry 1: record(0x6c) 2 fields:
        //            id 0 -> nat(0x7d), id 1 -> ref 0    -> 6c 02 00 7d 01 00
        // Args: 1 arg of type index 0                    -> 01 00
        // Value: some { 1, none }                        -> 01 01 00
        val decoded = CandidDecoder.decode(hex("4449444c" + "02" + "6e01" + "6c02007d0100" + "0100" + "010100"))
        assertEquals(
            listOf<CandidValue>(
                CandidValue.CandidOpt(
                    CandidValue.CandidRecord(
                        mapOf<UInt, CandidValue>(
                            0u to CandidValue.CandidNat(BigInteger.ONE),
                            1u to CandidValue.CandidOpt(null),
                        ),
                    ),
                ),
            ),
            decoded,
        )
    }

    @Test
    fun rejectsOutOfBoundsInternalTypeReference() {
        // Table: entry 0 = opt -> ref 3, but the table only has one entry.
        assertFailsWith<CandidDecodeException> { CandidDecoder.decode(hex("4449444c016e03010000")) }
    }
}
