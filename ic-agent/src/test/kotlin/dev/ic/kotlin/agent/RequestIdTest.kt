package dev.ic.kotlin.agent

import kotlin.test.Test
import kotlin.test.assertEquals

class RequestIdTest {

    /**
     * Test vector from the IC spec (current version with sender and ingress_expiry):
     * request_type="call", canister_id=0x0000000000000004D2, method_name="hello",
     * arg=0x4449444c00fd2a, sender=0x04 (anonymous), ingress_expiry=1685570400000000000
     * Expected: 1d1091364d6bb8a6c16b203ee75467d59ead468f523eb058880ae8ec80e2b101
     */
    @Test
    fun publicSpecExampleCurrent() {
        val fields = mapOf(
            "request_type" to RequestFieldValue.Text("call"),
            "canister_id" to RequestFieldValue.Blob(
                byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xD2.toByte())
            ),
            "method_name" to RequestFieldValue.Text("hello"),
            "arg" to RequestFieldValue.Blob(
                byteArrayOf(0x44, 0x49, 0x44, 0x4c, 0x00, 0xFD.toByte(), 0x2a)
            ),
            "sender" to RequestFieldValue.Blob(byteArrayOf(0x04)),
            "ingress_expiry" to RequestFieldValue.Integer(1_685_570_400_000_000_000L)
        )

        val requestId = computeRequestId(fields)
        assertEquals(
            "1d1091364d6bb8a6c16b203ee75467d59ead468f523eb058880ae8ec80e2b101",
            requestId.toHexString()
        )
    }

    /**
     * Test vector from the IC spec (old version without sender/ingress_expiry):
     * request_type="call", canister_id=0x0000000000000004D2, method_name="hello",
     * arg=0x4449444c00fd2a
     * Expected: 8781291c347db32a9d8c10eb62b710fce5a93be676474c42babc74c51858f94b
     */
    @Test
    fun publicSpecExampleOld() {
        val fields = mapOf(
            "request_type" to RequestFieldValue.Text("call"),
            "canister_id" to RequestFieldValue.Blob(
                byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xD2.toByte())
            ),
            "method_name" to RequestFieldValue.Text("hello"),
            "arg" to RequestFieldValue.Blob(
                byteArrayOf(0x44, 0x49, 0x44, 0x4c, 0x00, 0xFD.toByte(), 0x2a)
            )
        )

        val requestId = computeRequestId(fields)
        assertEquals(
            "8781291c347db32a9d8c10eb62b710fce5a93be676474c42babc74c51858f94b",
            requestId.toHexString()
        )
    }

    /**
     * Test vector with nested arrays:
     * sender=0x0000000000000004D2, paths=[[],[""],["hello","world"]]
     * Expected: 97d6f297aea699aec85d3377c7643ea66db810aba5c4372fbc2082c999f452dc
     */
    @Test
    fun nestedArraysVector() {
        val fields = mapOf(
            "sender" to RequestFieldValue.Blob(
                byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xD2.toByte())
            ),
            "paths" to RequestFieldValue.Array(
                listOf(
                    // Empty array
                    RequestFieldValue.Array(emptyList()),
                    // Array with empty blob
                    RequestFieldValue.Array(listOf(RequestFieldValue.Blob(ByteArray(0)))),
                    // Array with "hello" and "world" as blobs
                    RequestFieldValue.Array(
                        listOf(
                            RequestFieldValue.Blob("hello".toByteArray(Charsets.UTF_8)),
                            RequestFieldValue.Blob("world".toByteArray(Charsets.UTF_8))
                        )
                    )
                )
            )
        )

        val requestId = computeRequestId(fields)
        assertEquals(
            "97d6f297aea699aec85d3377c7643ea66db810aba5c4372fbc2082c999f452dc",
            requestId.toHexString()
        )
    }

    /**
     * Verify the LEB128 encoding for the ingress_expiry value used in the spec example.
     */
    @Test
    fun leb128EncodingOfIngressExpiry() {
        // 1685570400000000000 in unsigned LEB128
        val encoded = leb128Encode(1_685_570_400_000_000_000L)
        // Just verify it round-trips: decode should match
        var result = 0L
        var shift = 0
        for (byte in encoded) {
            val b = byte.toInt() and 0xff
            result = result or ((b.toLong() and 0x7f) shl shift)
            if (b and 0x80 == 0) break
            shift += 7
        }
        assertEquals(1_685_570_400_000_000_000L, result)
    }

    @Test
    fun domainSeparatorIsCorrect() {
        assertEquals(11, IC_REQUEST_DOMAIN_SEPARATOR.size)
        assertEquals(0x0A.toByte(), IC_REQUEST_DOMAIN_SEPARATOR[0])
        assertEquals(
            "ic-request",
            String(IC_REQUEST_DOMAIN_SEPARATOR, 1, 10, Charsets.UTF_8)
        )
    }

    private fun ByteArray.toHexString(): String =
        joinToString("") { "%02x".format(it) }
}
