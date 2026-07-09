package dev.ic.kotlin.candid

import java.math.BigInteger
import java.util.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * Deterministic pseudo-random round-trip test: for generated [CandidValue]
 * trees, `decode(encode(v))` must equal the normalized value and re-encoding
 * the decoded values must be byte-identical.
 */
class CandidRoundTripPropertyTest {

    @Test
    fun roundTripsRandomValueTrees() {
        val random = Random(0x1C_CA_4D_1DL)
        repeat(200) { iteration ->
            val argCount = random.nextInt(3) + 1
            val args = List(argCount) { generate(random, depth = 0) }

            val encoded = CandidEncoder.encode(args)
            val decoded = CandidDecoder.decode(encoded)
            assertEquals(
                args.map { CandidEncoder.normalize(it) },
                decoded,
                "decode(encode(v)) mismatch at iteration $iteration",
            )

            val reEncoded = CandidEncoder.encode(decoded)
            assertContentEquals(
                encoded,
                reEncoded,
                "encode(decode(encode(v))) not byte-identical at iteration $iteration",
            )
        }
    }

    private fun generate(random: Random, depth: Int): CandidValue {
        // At the depth limit only generate leaves.
        val choice = if (depth >= 4) random.nextInt(16) else random.nextInt(21)
        return when (choice) {
            0 -> CandidValue.CandidNull
            1 -> CandidValue.CandidBool(random.nextBoolean())
            2 -> CandidValue.CandidNat(BigInteger(random.nextInt(100) + 1, random))
            3 -> CandidValue.CandidInt(BigInteger(random.nextInt(100) + 1, random).let {
                if (random.nextBoolean()) it.negate() else it
            })
            4 -> CandidValue.CandidNat8(random.nextInt(256).toUByte())
            5 -> CandidValue.CandidNat16(random.nextInt(65536).toUShort())
            6 -> CandidValue.CandidNat32(random.nextLong().toUInt())
            7 -> CandidValue.CandidNat64(random.nextLong().toULong())
            8 -> CandidValue.CandidInt8(random.nextInt().toByte())
            9 -> CandidValue.CandidInt16(random.nextInt().toShort())
            10 -> CandidValue.CandidInt32(random.nextInt())
            11 -> CandidValue.CandidInt64(random.nextLong())
            12 -> CandidValue.CandidFloat32(random.nextFloat())
            13 -> CandidValue.CandidFloat64(random.nextDouble())
            14 -> CandidValue.CandidText(randomText(random))
            15 -> CandidValue.CandidBlob(randomBytes(random))
            16 -> CandidValue.CandidOpt(if (random.nextBoolean()) null else generate(random, depth + 1))
            17 -> {
                // Vectors must be homogeneous for dynamic type inference: generate a
                // prototype element and repeat its shape.
                val size = random.nextInt(4)
                if (size == 0) {
                    CandidValue.CandidVec(emptyList())
                } else {
                    val seed = random.nextLong()
                    CandidValue.CandidVec(
                        List(size) { generate(Random(seed), depth + 1) },
                    )
                }
            }
            18 -> {
                val fieldCount = random.nextInt(4)
                val fields = LinkedHashMap<UInt, CandidValue>()
                repeat(fieldCount) {
                    fields[random.nextLong().toUInt()] = generate(random, depth + 1)
                }
                CandidValue.CandidRecord(fields)
            }
            19 -> CandidValue.CandidVariant(random.nextLong().toUInt(), generate(random, depth + 1))
            else -> CandidValue.CandidPrincipal(
                Principal.fromBytes(randomBytes(random, maxLength = Principal.MAX_LENGTH_IN_BYTES)),
            )
        }
    }

    private fun randomText(random: Random): String {
        val length = random.nextInt(8)
        val sb = StringBuilder(length)
        repeat(length) { sb.append(('a' + random.nextInt(26))) }
        return sb.toString()
    }

    private fun randomBytes(random: Random, maxLength: Int = 16): ByteArray {
        val bytes = ByteArray(random.nextInt(maxLength + 1))
        random.nextBytes(bytes)
        return bytes
    }
}
