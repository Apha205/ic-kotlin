package dev.ic.kotlin.agent

import dev.ic.kotlin.candid.Principal
import dev.ic.kotlin.cbor.CborDecoder
import dev.ic.kotlin.cbor.CborValue
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class EnvelopeTest {

    @Test
    fun callEnvelopeProducesCorrectRequestId() = runTest {
        // Use the spec example parameters
        val canisterId = Principal.fromBytes(
            byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xD2.toByte())
        )
        val sender = Principal.anonymous()
        val methodName = "hello"
        val arg = byteArrayOf(0x44, 0x49, 0x44, 0x4c, 0x00, 0xFD.toByte(), 0x2a)
        val ingressExpiry = 1_685_570_400_000_000_000L

        val envelope = buildCallEnvelope(
            sender = sender,
            canisterId = canisterId,
            methodName = methodName,
            arg = arg,
            ingressExpiry = ingressExpiry,
            nonce = null,
            identity = AnonymousIdentity
        )

        // Parse the envelope back to verify structure
        val decoded = CborDecoder.decode(envelope)
        assertTrue(decoded is CborValue.CborMap)

        val contentValue = decoded.entries[CborValue.CborTextString("content")]
        assertNotNull(contentValue)
        assertTrue(contentValue is CborValue.CborMap)

        // Verify the request ID computed from these fields matches the spec
        val requestId = computeContentRequestId(
            requestType = "call",
            sender = sender,
            canisterId = canisterId,
            methodName = methodName,
            arg = arg,
            ingressExpiry = ingressExpiry,
            nonce = null,
            paths = null
        )

        assertEquals(
            "1d1091364d6bb8a6c16b203ee75467d59ead468f523eb058880ae8ec80e2b101",
            requestId.toHexString()
        )
    }

    @Test
    fun callEnvelopeContentFieldsAreCorrect() = runTest {
        val canisterId = Principal.fromBytes(byteArrayOf(0x01, 0x02))
        val sender = Principal.anonymous()

        val envelope = buildCallEnvelope(
            sender = sender,
            canisterId = canisterId,
            methodName = "test_method",
            arg = byteArrayOf(1, 2, 3),
            ingressExpiry = 12345L,
            nonce = byteArrayOf(0xAA.toByte(), 0xBB.toByte()),
            identity = AnonymousIdentity
        )

        val decoded = CborDecoder.decode(envelope)
        assertTrue(decoded is CborValue.CborMap)

        val content = decoded.entries[CborValue.CborTextString("content")]
        assertNotNull(content)
        assertTrue(content is CborValue.CborMap)
        val contentMap = content.entries

        // Check request_type
        val requestType = contentMap[CborValue.CborTextString("request_type")]
        assertEquals(CborValue.CborTextString("call"), requestType)

        // Check method_name
        val methodNameValue = contentMap[CborValue.CborTextString("method_name")]
        assertEquals(CborValue.CborTextString("test_method"), methodNameValue)

        // Check nonce is present
        val nonceValue = contentMap[CborValue.CborTextString("nonce")]
        assertNotNull(nonceValue)
        assertTrue(nonceValue is CborValue.CborByteString)
        assertTrue(nonceValue.bytes.contentEquals(byteArrayOf(0xAA.toByte(), 0xBB.toByte())))
    }

    @Test
    fun queryEnvelopeHasQueryRequestType() = runTest {
        val canisterId = Principal.fromBytes(byteArrayOf(0x01))
        val sender = Principal.anonymous()

        val envelope = buildQueryEnvelope(
            sender = sender,
            canisterId = canisterId,
            methodName = "read",
            arg = ByteArray(0),
            ingressExpiry = 99999L,
            nonce = null,
            identity = AnonymousIdentity
        )

        val decoded = CborDecoder.decode(envelope)
        assertTrue(decoded is CborValue.CborMap)

        val content = decoded.entries[CborValue.CborTextString("content")]
        assertNotNull(content)
        assertTrue(content is CborValue.CborMap)

        val requestType = content.entries[CborValue.CborTextString("request_type")]
        assertEquals(CborValue.CborTextString("query"), requestType)
    }

    @Test
    fun readStateEnvelopeHasPaths() = runTest {
        val canisterId = Principal.fromBytes(byteArrayOf(0x01))
        val sender = Principal.anonymous()
        val paths = listOf(
            listOf("request_status".toByteArray(), ByteArray(32) { it.toByte() })
        )

        val envelope = buildReadStateEnvelope(
            sender = sender,
            canisterId = canisterId,
            ingressExpiry = 99999L,
            paths = paths,
            identity = AnonymousIdentity
        )

        val decoded = CborDecoder.decode(envelope)
        assertTrue(decoded is CborValue.CborMap)

        val content = decoded.entries[CborValue.CborTextString("content")]
        assertNotNull(content)
        assertTrue(content is CborValue.CborMap)

        val requestType = content.entries[CborValue.CborTextString("request_type")]
        assertEquals(CborValue.CborTextString("read_state"), requestType)

        val pathsValue = content.entries[CborValue.CborTextString("paths")]
        assertNotNull(pathsValue)
        assertTrue(pathsValue is CborValue.CborArray)
    }

    @Test
    fun anonymousEnvelopeHasNoSignatureFields() = runTest {
        val canisterId = Principal.fromBytes(byteArrayOf(0x01))
        val sender = Principal.anonymous()

        val envelope = buildCallEnvelope(
            sender = sender,
            canisterId = canisterId,
            methodName = "test",
            arg = ByteArray(0),
            ingressExpiry = 1000L,
            nonce = null,
            identity = AnonymousIdentity
        )

        val decoded = CborDecoder.decode(envelope)
        assertTrue(decoded is CborValue.CborMap)

        // Anonymous should not have sender_pubkey or sender_sig
        val pubkey = decoded.entries[CborValue.CborTextString("sender_pubkey")]
        val sig = decoded.entries[CborValue.CborTextString("sender_sig")]
        assertEquals(null, pubkey)
        assertEquals(null, sig)
    }

    private fun ByteArray.toHexString(): String =
        joinToString("") { "%02x".format(it) }
}
