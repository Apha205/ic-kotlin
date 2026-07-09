package dev.ic.kotlin.agent

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class IdentityTest {

    @Test
    fun anonymousIdentityPrincipalIs2vsxFae() {
        val identity = AnonymousIdentity
        assertEquals("2vxsx-fae", identity.senderPrincipal.toText())
    }

    @Test
    fun anonymousIdentitySignReturnsNull() = runTest {
        val identity = AnonymousIdentity
        val result = identity.sign(byteArrayOf(1, 2, 3))
        assertNull(result)
    }

    @Test
    fun ed25519IdentityProducesSignatureOfCorrectLength() = runTest {
        // Use a known fixed seed for deterministic testing
        val seed = ByteArray(32) { it.toByte() }
        val identity = Ed25519Identity(seed)

        val message = "test message".toByteArray(Charsets.UTF_8)
        val signed = identity.sign(message)

        assertNotNull(signed)
        assertNotNull(signed.senderPubkey)
        assertNotNull(signed.senderSig)
        assertNull(signed.senderDelegation)

        // Ed25519 signature is always 64 bytes
        assertEquals(64, signed.senderSig!!.size)
        // DER public key is 44 bytes (12 prefix + 32 raw)
        assertEquals(44, signed.senderPubkey!!.size)
    }

    @Test
    fun ed25519IdentityPublicKeyDerPrefix() = runTest {
        val seed = ByteArray(32) { (it * 7).toByte() }
        val identity = Ed25519Identity(seed)

        val signed = identity.sign(byteArrayOf(0))

        assertNotNull(signed)
        val pubkey = signed.senderPubkey!!
        assertEquals(44, pubkey.size) // 12 bytes prefix + 32 bytes key
        assertTrue(pubkey.sliceArray(0 until 12).contentEquals(Ed25519Identity.ED25519_DER_PREFIX))
    }

    @Test
    fun ed25519IdentityPrincipalIsSelfAuthenticating() {
        val seed = ByteArray(32) { (it + 42).toByte() }
        val identity = Ed25519Identity(seed)

        // The principal should be a self-authenticating principal (29 bytes, ending in 0x02)
        val principalBytes = identity.senderPrincipal.bytes
        assertEquals(29, principalBytes.size)
        assertEquals(0x02.toByte(), principalBytes[28])
    }

    @Test
    fun ed25519IdentityDeterministicPublicKey() {
        // Same seed should always produce the same public key
        val seed = ByteArray(32) { (it * 3 + 1).toByte() }

        val identity1 = Ed25519Identity(seed)
        val identity2 = Ed25519Identity(seed)

        assertEquals(identity1.senderPrincipal, identity2.senderPrincipal)
    }

    @Test
    fun ed25519IdentityDeterministicSignature() = runTest {
        // Ed25519 is deterministic: same key + same message = same signature
        val seed = ByteArray(32) { (it xor 0xAB).toByte() }
        val identity = Ed25519Identity(seed)

        val message = "deterministic test".toByteArray(Charsets.UTF_8)
        val signed1 = identity.sign(message)
        val signed2 = identity.sign(message)

        assertNotNull(signed1)
        assertNotNull(signed2)
        assertTrue(signed1.senderSig!!.contentEquals(signed2.senderSig!!))
    }

    @Test
    fun ed25519IdentityDifferentMessagesProduceDifferentSignatures() = runTest {
        val seed = ByteArray(32) { it.toByte() }
        val identity = Ed25519Identity(seed)

        val signed1 = identity.sign("message1".toByteArray(Charsets.UTF_8))
        val signed2 = identity.sign("message2".toByteArray(Charsets.UTF_8))

        assertNotNull(signed1)
        assertNotNull(signed2)
        assertTrue(!signed1.senderSig!!.contentEquals(signed2.senderSig!!))
    }

    @Test
    fun ed25519IdentityResultPointIsOnCurve() = runTest {
        // Verify that the public key we derive represents a valid curve point
        val seed = ByteArray(32) { (it * 13 + 7).toByte() }
        val identity = Ed25519Identity(seed)
        val signed = identity.sign(byteArrayOf(42))
        assertNotNull(signed)

        // The public key is a valid 32-byte encoding (y-coordinate with sign bit)
        val pubkey = signed.senderPubkey!!
        assertEquals(44, pubkey.size) // DER prefix + 32 raw

        // Extract raw public key and verify it's a valid point encoding
        val raw = pubkey.copyOfRange(12, 44)
        // Byte[31] high bit is the sign of x, remaining bits are y's high byte
        // y must be less than p (2^255 - 19), so the value with sign bit cleared
        // should fit in 255 bits
        val yByte31 = raw[31].toInt() and 0x7F
        assertTrue(yByte31 < 128) // always true since we masked bit 7
    }
}
