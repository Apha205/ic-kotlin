package dev.ic.kotlin.crypto.bls12381

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.math.BigInteger
import java.util.Random

class Bls12381Test {

    // Seeded deterministic random (never SecureRandom).
    private val rng = Random(42L)

    private fun randomFp(): Fp {
        val bytes = ByteArray(48)
        rng.nextBytes(bytes)
        return Fp.of(BigInteger(1, bytes))
    }

    private fun randomFp2(): Fp2 = Fp2(randomFp(), randomFp())

    private fun randomScalar(): Scalar {
        val bytes = ByteArray(32)
        rng.nextBytes(bytes)
        return Scalar.of(BigInteger(1, bytes))
    }

    // ==================================================================
    // 1. Field property tests
    // ==================================================================

    @Test
    fun `Fp commutativity associativity distributivity`() {
        repeat(5) {
            val a = randomFp()
            val b = randomFp()
            val c = randomFp()
            // Commutativity
            assertEquals(a + b, b + a)
            assertEquals(a * b, b * a)
            // Associativity
            assertEquals((a + b) + c, a + (b + c))
            assertEquals((a * b) * c, a * (b * c))
            // Distributivity
            assertEquals(a * (b + c), a * b + a * c)
        }
    }

    @Test
    fun `Fp inverse`() {
        repeat(5) {
            val a = randomFp()
            if (!a.isZero()) {
                val inv = a.invert()!!
                assertEquals(Fp.ONE, a * inv)
            }
        }
        assertNull(Fp.ZERO.invert())
    }

    @Test
    fun `Fp sqrt`() {
        repeat(5) {
            val a = randomFp()
            val aSq = a.square()
            val s = aSq.sqrt()
            assertNotNull(s)
            assertTrue(s == a || s == -a)
        }
    }

    @Test
    fun `Fp2 commutativity associativity distributivity`() {
        repeat(3) {
            val a = randomFp2()
            val b = randomFp2()
            val c = randomFp2()
            assertEquals(a + b, b + a)
            assertEquals(a * b, b * a)
            assertEquals((a + b) + c, a + (b + c))
            assertEquals((a * b) * c, a * (b * c))
            assertEquals(a * (b + c), a * b + a * c)
        }
    }

    @Test
    fun `Fp2 inverse and sqrt`() {
        repeat(3) {
            val a = randomFp2()
            if (!a.isZero()) {
                val inv = a.invert()!!
                assertEquals(Fp2.ONE, a * inv)
            }
            val aSq = a.square()
            val s = aSq.sqrt()
            assertNotNull(s)
            assertEquals(aSq, s!!.square())
        }
    }

    @Test
    fun `Fp2 frobenius equals pow p`() {
        repeat(2) {
            val a = randomFp2()
            assertEquals(a.frobenius(), a.pow(Fp.P))
        }
    }

    @Test
    fun `Fp6 frobenius equals pow p`() {
        // This test is expensive so just 1 iteration
        val a = Fp6(randomFp2(), randomFp2(), randomFp2())
        val frob = a.frobenius()
        // Compute a^p by square and multiply in Fp6
        var result = Fp6.ONE
        for (i in Fp.P.bitLength() - 1 downTo 0) {
            result = result * result
            if (Fp.P.testBit(i)) result = result * a
        }
        assertEquals(frob, result)
    }

    @Test
    fun `Fp12 frobenius equals pow p`() {
        val c0 = Fp6(randomFp2(), randomFp2(), randomFp2())
        val c1 = Fp6(randomFp2(), randomFp2(), randomFp2())
        val a = Fp12(c0, c1)
        val frob = a.frobenius()
        var result = Fp12.ONE
        for (i in Fp.P.bitLength() - 1 downTo 0) {
            result = result.square()
            if (Fp.P.testBit(i)) result = result * a
        }
        assertEquals(frob, result)
    }

    // ==================================================================
    // 2. Generator sanity
    // ==================================================================

    @Test
    fun `G1 generator compressed`() {
        val compressed = G1Point.GENERATOR.toCompressed()
        val expected = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        assertEquals(expected, compressed.toHex())
    }

    @Test
    fun `G2 generator compressed`() {
        val compressed = G2Point.GENERATOR.toCompressed()
        val expected = "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e" +
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        assertEquals(expected, compressed.toHex())
    }

    @Test
    fun `G1 identity encodes to 0xc0 followed by zeros`() {
        val compressed = G1Point.IDENTITY.toCompressed()
        assertEquals(48, compressed.size)
        assertEquals(0xC0.toByte(), compressed[0])
        for (i in 1 until 48) assertEquals(0.toByte(), compressed[i])
    }

    @Test
    fun `G1 compress decompress roundtrip`() {
        var p = G1Point.GENERATOR
        repeat(3) {
            p = p + G1Point.GENERATOR
            val c = p.toCompressed()
            val dec = G1Point.fromCompressed(c)
            assertNotNull(dec)
            assertEquals(p, dec)
        }
    }

    @Test
    fun `G2 compress decompress roundtrip`() {
        var p = G2Point.GENERATOR
        repeat(2) {
            p = p + G2Point.GENERATOR
            val c = p.toCompressed()
            val dec = G2Point.fromCompressed(c)
            assertNotNull(dec)
            assertEquals(p, dec)
        }
    }

    // ==================================================================
    // 3. expand_message_xmd (RFC 9380 K.1)
    // ==================================================================

    @Test
    fun `expand_message_xmd vectors`() {
        val dst = "QUUX-V01-CS02-with-expander-SHA256-128".toByteArray(Charsets.US_ASCII)

        // msg="" len=0x20
        assertEquals(
            "68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235",
            HashToCurve.expandMessageXmd(byteArrayOf(), dst, 0x20).toHex(),
        )

        // msg="abc" len=0x20
        assertEquals(
            "d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615",
            HashToCurve.expandMessageXmd("abc".toByteArray(), dst, 0x20).toHex(),
        )

        // msg="abcdef0123456789" len=0x20
        assertEquals(
            "eff31487c770a893cfb36f912fbfcbff40d5661771ca4b2cb4eafe524333f5c1",
            HashToCurve.expandMessageXmd("abcdef0123456789".toByteArray(), dst, 0x20).toHex(),
        )

        // msg="" len=0x80
        assertEquals(
            "af84c27ccfd45d41914fdff5df25293e221afc53d8ad2ac06d5e3e29485dadbee0d121587713a3e0dd4d5e69e93eb7cd4f5df4cd103e188cf60cb02edc3edf18eda8576c412b18ffb658e3dd6ec849469b979d444cf7b26911a08e63cf31f9dcc541708d3491184472c2c29bb749d4286b004ceb5ee6b9a7fa5b646c993f0ced",
            HashToCurve.expandMessageXmd(byteArrayOf(), dst, 0x80).toHex(),
        )
    }

    // ==================================================================
    // 4. hash_to_curve vectors (RFC 9380 J.9.1)
    // ==================================================================

    @Test
    fun `hash_to_curve vector msg empty`() {
        val dst = "QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_".toByteArray()
        val p = HashToCurve.hashToG1(byteArrayOf(), dst)
        val (ax, ay) = g1ToAffineHex(p)
        assertEquals(
            "052926add2207b76ca4fa57a8734416c8dc95e24501772c814278700eed6d1e4e8cf62d9c09db0fac349612b759e79a1",
            ax,
        )
        assertEquals(
            "08ba738453bfed09cb546dbb0783dbb3a5f1f566ed67bb6be0e8c67e2e81a4cc68ee29813bb7994998f3eae0c9c6a265",
            ay,
        )
    }

    @Test
    fun `hash_to_curve vector msg abc`() {
        val dst = "QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_".toByteArray()
        val p = HashToCurve.hashToG1("abc".toByteArray(), dst)
        val (ax, ay) = g1ToAffineHex(p)
        assertEquals(
            "03567bc5ef9c690c2ab2ecdf6a96ef1c139cc0b2f284dca0a9a7943388a49a3aee664ba5379a7655d3c68900be2f6903",
            ax,
        )
        assertEquals(
            "0b9c15f3fe6e5cf4211f346271d7b01c8f3b28be689c8429c85b67af215533311f0b8dfaaa154fa6b88176c229f2885d",
            ay,
        )
    }

    @Test
    fun `hash_to_curve vector msg abcdef0123456789`() {
        val dst = "QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_".toByteArray()
        val p = HashToCurve.hashToG1("abcdef0123456789".toByteArray(), dst)
        val (ax, ay) = g1ToAffineHex(p)
        assertEquals(
            "11e0b079dea29a68f0383ee94fed1b940995272407e3bb916bbf268c263ddd57a6a27200a784cbc248e84f357ce82d98",
            ax,
        )
        assertEquals(
            "03a87ae2caf14e8ee52e51fa2ed8eefe80f02457004ba4d486d6aa1f517c0889501dc7413753f9599b099ebcbbd2d709",
            ay,
        )
    }

    @Test
    fun `hash_to_curve vector msg q128`() {
        val dst = "QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_".toByteArray()
        val msg = "q128_${"q".repeat(128)}".toByteArray()
        val p = HashToCurve.hashToG1(msg, dst)
        val (ax, ay) = g1ToAffineHex(p)
        assertEquals(
            "15f68eaa693b95ccb85215dc65fa81038d69629f70aeee0d0f677cf22285e7bf58d7cb86eefe8f2e9bc3f8cb84fac488",
            ax,
        )
        assertEquals(
            "1807a1d50c29f430b8cafc4f8638dfeeadf51211e1602a5f184443076715f91bb90a48ba1e370edce6ae1062f5e6dd38",
            ay,
        )
    }

    @Test
    fun `hash_to_curve vector msg a512`() {
        val dst = "QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_".toByteArray()
        val msg = "a512_${"a".repeat(512)}".toByteArray()
        val p = HashToCurve.hashToG1(msg, dst)
        val (ax, ay) = g1ToAffineHex(p)
        assertEquals(
            "082aabae8b7dedb0e78aeb619ad3bfd9277a2f77ba7fad20ef6aabdc6c31d19ba5a6d12283553294c1825c4b3ca2dcfe",
            ax,
        )
        assertEquals(
            "05b84ae5a942248eea39e1d91030458c40153f3b654ab7872d779ad1e942856a20c438e8d99bc8abfbf74729ce1f7ac8",
            ay,
        )
    }

    // ==================================================================
    // 5. hashToScalar vectors
    // ==================================================================

    @Test
    fun `hashToScalar vectors`() {
        val dst = "QUUX-V01-CS02-with-BLS12381SCALAR_XMD:SHA-256_SSWU_RO_".toByteArray()

        val s1 = Scalar.hashToScalar(byteArrayOf(), dst)
        assertEquals(
            "3b3fdf74b194c0a0f683d67a312a4e72d663d74b8478dc7b56be41e0ce11caa1",
            s1.toBytes().toHex(),
        )

        val s2 = Scalar.hashToScalar(byteArrayOf(0x61, 0x62, 0x63), dst)
        assertEquals(
            "47e7a8839695a3df27f202cf71e295a8554b47cef75c1e316b1865317720e188",
            s2.toBytes().toHex(),
        )
    }

    // ==================================================================
    // 6. Bilinearity
    // ==================================================================

    @Test
    fun `pairing bilinearity`() {
        val g1 = G1Point.GENERATOR
        val g2 = G2Point.GENERATOR

        repeat(2) {
            val a = randomScalar()
            val b = randomScalar()

            // e(aG1, bG2)
            val lhs = Pairing.pairing(g1.scalarMul(a), g2.scalarMul(b))
            // e(G1, G2)^(ab)
            val eG1G2 = Pairing.pairing(g1, g2)
            val ab = a * b
            val rhs = eG1G2.pow(ab)
            assertEquals(lhs, rhs, "e(aG1,bG2) != e(G1,G2)^(ab)")

            // e(aG1, G2) == e(G1, aG2)
            val lhs2 = Pairing.pairing(g1.scalarMul(a), g2)
            val rhs2 = Pairing.pairing(g1, g2.scalarMul(a))
            assertEquals(lhs2, rhs2, "e(aG1,G2) != e(G1,aG2)")
        }
    }

    @Test
    fun `pairing identity`() {
        val gt = Pairing.pairing(G1Point.IDENTITY, G2Point.GENERATOR)
        assertTrue(gt.isIdentity())
    }

    // ==================================================================
    // 7. Augmented BLS end-to-end
    // ==================================================================

    @Test
    fun `BLS augmented signature verification real IC data`() {
        val pkHex = "972c4c6cc184b56121a1d27ef1ca3a2334d1a51be93573bd18e168f78f8fe15ce44fb029ffe8e9c3ee6bea2660f4f35e" +
            "0774a35a80d6236c050fd8f831475b5e145116d3e83d26c533545f64b08464e4bcc755f990a381efa89804212d4eef5f"
        val sigHex = "987db5406ce297e729c8564a106dc896943b00216a095fe9c5d32a16a330c02eb80e6f468ede83cde5462b5145b58f65"

        val pkBytes = pkHex.hexToBytes()
        val sigBytes = sigHex.hexToBytes()

        val pk = G2Point.fromCompressed(pkBytes)!!
        val sig = G1Point.fromCompressed(sigBytes)!!
        val msg = "message".toByteArray(Charsets.UTF_8)

        assertTrue(Pairing.verifyBlsSignatureAugmented(pk, msg, sig))
        assertFalse(Pairing.verifyBlsSignatureAugmented(pk, "this is some other message".toByteArray(), sig))
    }

    // ==================================================================
    // 8. Augmented hash-to-G1 vector
    // ==================================================================

    @Test
    fun `augmented hash to G1 vector`() {
        val pkHex = "80e38f040fae321c75cf8faf8c6e9500c92b7cac022ca3eb48fb01c8e91d8c2bc806c2665ed28a0a8c87a4bff717dd3c" +
            "0c4eb57ad635bc582f89c171b8478f2fe1b806c3faeed7133b13141aaf4a65aa0c5d7902dc80102e91e6f73fe56fa34f"
        val msgHex = "25138dfc69267bd861d8ad9f05b9"
        val expectedHex = "8e946e53188c951301b895c228c48cdeebf008d0fbc5b0aa8bff07a30926fb166485137dc372983433032673f74c24e6"

        val pkBytes = pkHex.hexToBytes()
        val msgBytes = msgHex.hexToBytes()
        val dst = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_AUG_".toByteArray(Charsets.US_ASCII)

        val hashInput = pkBytes + msgBytes
        val result = HashToCurve.hashToG1(hashInput, dst)
        assertEquals(expectedHex, result.toCompressed().toHex())
    }

    // ==================================================================
    // 9. Scalar mul correctness
    // ==================================================================

    @Test
    fun `scalar mul vs naive double and add`() {
        val p = G1Point.GENERATOR
        val s = randomScalar()

        // Montgomery ladder
        val r1 = p.scalarMul(s)

        // Naive double-and-add
        var r2 = G1Point.IDENTITY
        for (i in s.value.bitLength() - 1 downTo 0) {
            r2 = r2.double()
            if (s.value.testBit(i)) r2 = r2 + p
        }

        assertEquals(r1, r2)
    }

    @Test
    fun `subgroup check accepts generator multiples`() {
        val p = G1Point.GENERATOR.scalarMul(randomScalar())
        assertTrue(p.isOnCurve())
        assertTrue(p.isInSubgroup())
    }

    // ==================================================================
    // Helpers
    // ==================================================================

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it) }

    private fun String.hexToBytes(): ByteArray {
        val s = this
        return ByteArray(s.length / 2) { i ->
            ((Character.digit(s[i * 2], 16) shl 4) + Character.digit(s[i * 2 + 1], 16)).toByte()
        }
    }

    private fun g1ToAffineHex(p: G1Point): Pair<String, String> {
        val zInv = p.z.invert()!!
        val ax = (p.x * zInv).toBytes().toHex()
        val ay = (p.y * zInv).toBytes().toHex()
        return Pair(ax, ay)
    }
}
