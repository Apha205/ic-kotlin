package dev.ic.kotlin.crypto.vetkd

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class VetKdTest {

    private fun hexToBytes(hex: String): ByteArray {
        val len = hex.length / 2
        val bytes = ByteArray(len)
        for (i in 0 until len) {
            bytes[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return bytes
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun `protocol flow with precomputed data`() {
        val tsk = TransportSecretKey.deserialize(
            hexToBytes("167b736e44a1c134bd46ca834220c75c186768612568ac264a01554c46633e76"),
        )

        val tpk = tsk.publicKeyBytes()
        assertEquals(
            "911969d56f42875d37a92d7eaa5d43293eff9f9a20ba4c60523e70a695eaeadeb721659b52a49d74e67841ad19033a12",
            bytesToHex(tpk),
        )

        val identity = hexToBytes("6d657373616765")

        val dpk = DerivedPublicKey.deserialize(
            hexToBytes(
                "972c4c6cc184b56121a1d27ef1ca3a2334d1a51be93573bd18e168f78f8fe15ce44fb029ffe8e9c3ee6bea2660f4f35e0774a35a80d6236c050fd8f831475b5e145116d3e83d26c533545f64b08464e4bcc755f990a381efa89804212d4eef5f",
            ),
        )

        val ek = EncryptedVetKey.deserialize(
            hexToBytes(
                "b1a13757eaae15a3c8884fc1a3453f8a29b88984418e65f1bd21042ce1d6809b2f8a49f7326c1327f2a3921e8ff1d6c3adde2a801f1f88de98ccb40c62e366a279e7aec5875a0ce2f2a9f3e109d9cb193f0197eadb2c5f5568ee4d6a87e115910662e01e604087246be8b081fc6b8a06b4b0100ed1935d8c8d18d9f70d61718c5dba23a641487e72b3b25884eeede8feb3c71599bfbcebe60d29408795c85b4bdf19588c034d898e7fc513be8dbd04cac702a1672f5625f5833d063b05df7503",
            ),
        )

        val vetkd = ek.decryptAndVerify(tsk, dpk, identity)

        assertEquals(
            "987db5406ce297e729c8564a106dc896943b00216a095fe9c5d32a16a330c02eb80e6f468ede83cde5462b5145b58f65",
            bytesToHex(vetkd.signatureBytes()),
        )

        val symKey = vetkd.deriveSymmetricKey(
            "QUUX-V01-CS02-with-expander-SHA256-128",
            32,
        )
        assertEquals(
            "ed2984e1a5eca6d49294e96db7f31b9f47fb3ae5f48383926f16811ffb9fd991",
            bytesToHex(symKey),
        )
    }

    @Test
    fun `IBE encryption and decryption`() {
        // First recover the VetKey from the protocol flow
        val tsk = TransportSecretKey.deserialize(
            hexToBytes("167b736e44a1c134bd46ca834220c75c186768612568ac264a01554c46633e76"),
        )
        val identity = hexToBytes("6d657373616765")
        val dpk = DerivedPublicKey.deserialize(
            hexToBytes(
                "972c4c6cc184b56121a1d27ef1ca3a2334d1a51be93573bd18e168f78f8fe15ce44fb029ffe8e9c3ee6bea2660f4f35e0774a35a80d6236c050fd8f831475b5e145116d3e83d26c533545f64b08464e4bcc755f990a381efa89804212d4eef5f",
            ),
        )
        val ek = EncryptedVetKey.deserialize(
            hexToBytes(
                "b1a13757eaae15a3c8884fc1a3453f8a29b88984418e65f1bd21042ce1d6809b2f8a49f7326c1327f2a3921e8ff1d6c3adde2a801f1f88de98ccb40c62e366a279e7aec5875a0ce2f2a9f3e109d9cb193f0197eadb2c5f5568ee4d6a87e115910662e01e604087246be8b081fc6b8a06b4b0100ed1935d8c8d18d9f70d61718c5dba23a641487e72b3b25884eeede8feb3c71599bfbcebe60d29408795c85b4bdf19588c034d898e7fc513be8dbd04cac702a1672f5625f5833d063b05df7503",
            ),
        )
        val vetKey = ek.decryptAndVerify(tsk, dpk, identity)

        // IBE encryption test
        val message = hexToBytes("f00f11")
        val seed = ByteArray(32) // 32 zero bytes

        val ibe = IbeCiphertext.encrypt(dpk, identity, message, seed)

        assertEquals(
            "4943204942450001a9937528bda5826cf5c7da77a5f5e46719a9748f4ea0aa491c8fba92081e5d55457ab36ec4f6335954c6d87987d0b28301bd8da166493bb537c842d20396da5a68cc9e9672fadedf1e311e0057fc906dfd37d1077ca027954c45336405e66e5e4b346b0f24bfd358a09de701654c1e0791741e4826396588440eee021df9b2399f7f98",
            bytesToHex(ibe.serialize()),
        )

        // IBE decryption test
        val ibeRec = IbeCiphertext.deserialize(ibe.serialize())
        val recovered = ibeRec.decrypt(vetKey)
        assertContentEquals(message, recovered)
    }

    @Test
    fun `HKDF symmetric key derivation`() {
        val vetKey = VetKey.deserialize(
            hexToBytes(
                "ad19676dd92f116db11f326ff0822f295d87cc00cf65d9f132b5a618bb7381e5b0c3cb814f15e4a0f015359dcfa8a1da",
            ),
        )

        val key = vetKey.deriveSymmetricKey("ic-test-domain-sep", 32)
        assertEquals(
            "3b7bd854033cdc119865ba3019dc1e35010fdaf90f8ff5c9cfe9d1d557dddb29",
            bytesToHex(key),
        )
    }

    @Test
    fun `HKDF test vectors from wycheproof`() {
        // Test vectors matching the TypeScript test suite
        val testVectors = listOf(
            Triple(
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "",
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            ),
            Triple(
                "24aeff2645e3e0f5494a9a102778c43a",
                "",
                "d4cca5e416c3d9eb58bd562e922691daff76aa4d",
            ),
            Triple(
                "a23632e18ec76b59b1c87008da3f8a7e",
                "",
                "976d1590926ac35e28d7f1a29fe98a1f787703a71cee3cb2c10acb9cc1b56c0f21b55d5de37755a79b12",
            ),
            Triple(
                "06eb26f8ccf28580c8f28d5b4dc47a49",
                "d5f081e81e8cf9ded199f3ae43c80a2dfe3d9cf2",
                "ae538577a14df1ab170ec01a9ceceabcebdd584f",
            ),
        )

        for ((inputHex, infoHex, expectedHex) in testVectors) {
            val input = hexToBytes(inputHex)
            val info = hexToBytes(infoHex)
            val outputLen = expectedHex.length / 2
            val result = hkdfSha256(
                ikm = input,
                salt = ByteArray(0),
                info = info,
                outputLen = outputLen,
            )
            assertEquals(expectedHex, bytesToHex(result))
        }
    }
}
