package dev.ic.kotlin.agent

import dev.ic.kotlin.candid.Principal
import dev.ic.kotlin.cbor.CborDecoder
import dev.ic.kotlin.cbor.CborEncoder
import dev.ic.kotlin.cbor.CborValue
import dev.ic.kotlin.crypto.certification.HashTree
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class IcAgentTest {

    @Test
    fun callWithSyncResponseReturnsReplied() = runTest {
        val expectedReply = byteArrayOf(0x44, 0x49, 0x44, 0x4c, 0x00, 0x00)

        // We need to compute the actual request_id that the agent will generate
        val canisterId = Principal.fromBytes(byteArrayOf(0x01))
        val methodName = "test"
        val arg = ByteArray(0)
        val ingressExpiry = 1000000000L

        val requestId = computeContentRequestId(
            requestType = "call",
            sender = Principal.anonymous(),
            canisterId = canisterId,
            methodName = methodName,
            arg = arg,
            ingressExpiry = ingressExpiry,
            nonce = null,
            paths = null
        )

        // Build a certificate tree with the correct request_id
        val certBytes = buildMockCertificate(requestId, "replied", expectedReply)
        val responseBody = buildReadStateResponseCbor(certBytes)

        val transport = FakeTransport(
            callResponse = TransportCallResponse.Replied(responseBody)
        )

        val agent = IcAgent(transport = transport)

        val reply = agent.call(canisterId, methodName, arg, ingressExpiry = ingressExpiry)

        assertIs<Reply.Replied>(reply)
        assertTrue(reply.arg.contentEquals(expectedReply))
    }

    @Test
    fun callWithAcceptedPollsReadState() = runTest {
        val expectedReply = byteArrayOf(0xCA.toByte(), 0xFE.toByte())
        val canisterId = Principal.fromBytes(byteArrayOf(0x01))
        val methodName = "test"
        val arg = ByteArray(0)
        val ingressExpiry = 1000000000L

        val requestId = computeContentRequestId(
            requestType = "call",
            sender = Principal.anonymous(),
            canisterId = canisterId,
            methodName = methodName,
            arg = arg,
            ingressExpiry = ingressExpiry,
            nonce = null,
            paths = null
        )

        // The transport will accept the call, then return a certificate on read_state
        val transport = object : HttpTransport {
            var callCount = 0
            var readStateCount = 0

            override suspend fun call(canisterId: Principal, envelope: ByteArray): TransportCallResponse {
                callCount++
                return TransportCallResponse.Accepted
            }

            override suspend fun query(canisterId: Principal, envelope: ByteArray): ByteArray {
                throw NotImplementedError()
            }

            override suspend fun readState(canisterId: Principal, envelope: ByteArray): ByteArray {
                readStateCount++
                // First call returns "processing", second returns "replied"
                return if (readStateCount == 1) {
                    buildReadStateResponseCbor(
                        buildMockCertificate(requestId, "processing", null)
                    )
                } else {
                    buildReadStateResponseCbor(
                        buildMockCertificate(requestId, "replied", expectedReply)
                    )
                }
            }

            override suspend fun status(): ByteArray {
                throw NotImplementedError()
            }
        }

        val agent = IcAgent(
            transport = transport,
            pollIntervalMs = 10, // Fast polling for tests
            maxPollIntervalMs = 50
        )

        val reply = agent.call(canisterId, methodName, arg, ingressExpiry = ingressExpiry)

        assertIs<Reply.Replied>(reply)
        assertTrue(reply.arg.contentEquals(expectedReply))
        assertEquals(1, transport.callCount)
        assertEquals(2, transport.readStateCount)
    }

    @Test
    fun callReturnsRejectedWhenRequestIsRejected() = runTest {
        val canisterId = Principal.fromBytes(byteArrayOf(0x01))
        val methodName = "test"
        val arg = ByteArray(0)
        val ingressExpiry = 1000000000L

        val requestId = computeContentRequestId(
            requestType = "call",
            sender = Principal.anonymous(),
            canisterId = canisterId,
            methodName = methodName,
            arg = arg,
            ingressExpiry = ingressExpiry,
            nonce = null,
            paths = null
        )

        val certBytes = buildMockRejectedCertificate(requestId, 4L, "Canister rejected the message", "IC0503")
        val responseBody = buildReadStateResponseCbor(certBytes)

        val transport = FakeTransport(
            callResponse = TransportCallResponse.Replied(responseBody)
        )

        val agent = IcAgent(transport = transport)

        val reply = agent.call(canisterId, methodName, arg, ingressExpiry = ingressExpiry)

        assertIs<Reply.Rejected>(reply)
        assertEquals(4L, reply.code)
        assertEquals("Canister rejected the message", reply.message)
        assertEquals("IC0503", reply.errorCode)
    }

    @Test
    fun queryReturnsReplyBytes() = runTest {
        val expectedReply = byteArrayOf(0x01, 0x02, 0x03)

        // Build a query response CBOR: {"status": "replied", "reply": {"arg": <bytes>}}
        val queryResponse = CborEncoder.encode(
            CborValue.CborMap(
                mapOf(
                    CborValue.CborTextString("status") to CborValue.CborTextString("replied"),
                    CborValue.CborTextString("reply") to CborValue.CborMap(
                        mapOf(
                            CborValue.CborTextString("arg") to CborValue.CborByteString(expectedReply)
                        )
                    )
                )
            )
        )

        val transport = FakeTransport(queryResponse = queryResponse)
        val agent = IcAgent(transport = transport)

        val canisterId = Principal.fromBytes(byteArrayOf(0x01))
        val result = agent.query(canisterId, "read", byteArrayOf())

        assertTrue(result.contentEquals(expectedReply))
    }

    @Test
    fun fetchRootKeyParsesStatusResponse() = runTest {
        val fakeRootKey = ByteArray(96) { (it + 1).toByte() }

        val statusResponse = CborEncoder.encode(
            CborValue.CborTag(
                CborValue.SELF_DESCRIBE_TAG,
                CborValue.CborMap(
                    mapOf(
                        CborValue.CborTextString("root_key") to CborValue.CborByteString(fakeRootKey),
                        CborValue.CborTextString("impl_version") to CborValue.CborTextString("0.1.0")
                    )
                )
            )
        )

        val transport = FakeTransport(statusResponse = statusResponse)
        val agent = IcAgent(transport = transport)

        val rootKey = agent.fetchRootKey()
        assertTrue(rootKey.contentEquals(fakeRootKey))
    }

    // Helper to build a mock certificate CBOR for testing
    private fun buildMockCertificate(requestId: ByteArray, status: String, replyArg: ByteArray?): ByteArray {
        val tree = if (status == "replied" && replyArg != null) {
            HashTree.Labeled(
                "request_status".toByteArray(Charsets.UTF_8),
                HashTree.Labeled(
                    requestId,
                    HashTree.Fork(
                        HashTree.Labeled("status".toByteArray(Charsets.UTF_8), HashTree.Leaf(status.toByteArray(Charsets.UTF_8))),
                        HashTree.Labeled("reply".toByteArray(Charsets.UTF_8), HashTree.Leaf(replyArg))
                    )
                )
            )
        } else {
            HashTree.Labeled(
                "request_status".toByteArray(Charsets.UTF_8),
                HashTree.Labeled(
                    requestId,
                    HashTree.Labeled("status".toByteArray(Charsets.UTF_8), HashTree.Leaf(status.toByteArray(Charsets.UTF_8)))
                )
            )
        }

        val treeCbor = encodeHashTreeToCbor(tree)
        val certMap = CborValue.CborMap(
            mapOf(
                CborValue.CborTextString("tree") to treeCbor,
                CborValue.CborTextString("signature") to CborValue.CborByteString(ByteArray(48))
            )
        )
        return CborEncoder.encode(certMap)
    }

    private fun buildMockRejectedCertificate(requestId: ByteArray, code: Long, message: String, errorCode: String): ByteArray {
        val rejectCodeBytes = leb128Encode(code)
        val tree = HashTree.Labeled(
            "request_status".toByteArray(Charsets.UTF_8),
            HashTree.Labeled(
                requestId,
                HashTree.Fork(
                    HashTree.Fork(
                        HashTree.Labeled("status".toByteArray(Charsets.UTF_8), HashTree.Leaf("rejected".toByteArray(Charsets.UTF_8))),
                        HashTree.Labeled("reject_code".toByteArray(Charsets.UTF_8), HashTree.Leaf(rejectCodeBytes))
                    ),
                    HashTree.Fork(
                        HashTree.Labeled("reject_message".toByteArray(Charsets.UTF_8), HashTree.Leaf(message.toByteArray(Charsets.UTF_8))),
                        HashTree.Labeled("error_code".toByteArray(Charsets.UTF_8), HashTree.Leaf(errorCode.toByteArray(Charsets.UTF_8)))
                    )
                )
            )
        )

        val treeCbor = encodeHashTreeToCbor(tree)
        val certMap = CborValue.CborMap(
            mapOf(
                CborValue.CborTextString("tree") to treeCbor,
                CborValue.CborTextString("signature") to CborValue.CborByteString(ByteArray(48))
            )
        )
        return CborEncoder.encode(certMap)
    }

    private fun buildReadStateResponseCbor(certificateBytes: ByteArray): ByteArray {
        return CborEncoder.encode(
            CborValue.CborMap(
                mapOf(
                    CborValue.CborTextString("certificate") to CborValue.CborByteString(certificateBytes)
                )
            )
        )
    }

    private fun encodeHashTreeToCbor(tree: HashTree): CborValue {
        return when (tree) {
            is HashTree.Empty -> CborValue.CborArray(listOf(CborValue.CborUnsigned(0)))
            is HashTree.Fork -> CborValue.CborArray(
                listOf(
                    CborValue.CborUnsigned(1),
                    encodeHashTreeToCbor(tree.left),
                    encodeHashTreeToCbor(tree.right)
                )
            )
            is HashTree.Labeled -> CborValue.CborArray(
                listOf(
                    CborValue.CborUnsigned(2),
                    CborValue.CborByteString(tree.label),
                    encodeHashTreeToCbor(tree.subtree)
                )
            )
            is HashTree.Leaf -> CborValue.CborArray(
                listOf(
                    CborValue.CborUnsigned(3),
                    CborValue.CborByteString(tree.data)
                )
            )
            is HashTree.Pruned -> CborValue.CborArray(
                listOf(
                    CborValue.CborUnsigned(4),
                    CborValue.CborByteString(tree.hash)
                )
            )
        }
    }
}

/**
 * A simple fake transport for testing that returns pre-configured responses.
 */
private class FakeTransport(
    private val callResponse: TransportCallResponse = TransportCallResponse.Accepted,
    private val queryResponse: ByteArray = ByteArray(0),
    private val readStateResponse: ByteArray = ByteArray(0),
    private val statusResponse: ByteArray = ByteArray(0)
) : HttpTransport {
    override suspend fun call(canisterId: Principal, envelope: ByteArray): TransportCallResponse = callResponse
    override suspend fun query(canisterId: Principal, envelope: ByteArray): ByteArray = queryResponse
    override suspend fun readState(canisterId: Principal, envelope: ByteArray): ByteArray = readStateResponse
    override suspend fun status(): ByteArray = statusResponse
}
