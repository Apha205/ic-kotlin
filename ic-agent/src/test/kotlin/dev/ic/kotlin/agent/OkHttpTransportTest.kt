package dev.ic.kotlin.agent

import dev.ic.kotlin.candid.Principal
import kotlinx.coroutines.test.runTest
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class OkHttpTransportTest {

    private fun mockResponse(code: Int, body: ByteArray? = null): MockResponse {
        val builder = MockResponse.Builder().code(code)
        if (body != null) {
            builder.body(okio.Buffer().write(body))
        }
        return builder.build()
    }

    private fun mockResponseWithHeader(code: Int, headerName: String, headerValue: String): MockResponse {
        return MockResponse.Builder()
            .code(code)
            .addHeader(headerName, headerValue)
            .build()
    }

    @Test
    fun callEndpointUsesCorrectPath() = runTest {
        val server = MockWebServer()
        server.enqueue(mockResponse(202))
        server.start()

        try {
            val client = OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(5, TimeUnit.SECONDS)
                .build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            val canisterId = Principal.fromBytes(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xD2.toByte()))
            transport.call(canisterId, byteArrayOf(1, 2, 3))

            val request = server.takeRequest()
            assertTrue(request.target!!.contains("/api/v3/canister/"))
            assertTrue(request.target!!.endsWith("/call"))
            assertEquals("application/cbor", request.headers["Content-Type"])
        } finally {
            server.close()
        }
    }

    @Test
    fun queryEndpointUsesCorrectPath() = runTest {
        val server = MockWebServer()
        server.enqueue(mockResponse(200, byteArrayOf(0xa0.toByte())))
        server.start()

        try {
            val client = OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(5, TimeUnit.SECONDS)
                .build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            val canisterId = Principal.fromBytes(byteArrayOf(0x01))
            transport.query(canisterId, byteArrayOf(1, 2, 3))

            val request = server.takeRequest()
            assertTrue(request.target!!.contains("/api/v3/canister/"))
            assertTrue(request.target!!.endsWith("/query"))
        } finally {
            server.close()
        }
    }

    @Test
    fun readStateEndpointUsesCorrectPath() = runTest {
        val server = MockWebServer()
        server.enqueue(mockResponse(200, byteArrayOf(0xa0.toByte())))
        server.start()

        try {
            val client = OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(5, TimeUnit.SECONDS)
                .build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            val canisterId = Principal.fromBytes(byteArrayOf(0x01))
            transport.readState(canisterId, byteArrayOf(1, 2, 3))

            val request = server.takeRequest()
            assertTrue(request.target!!.contains("/api/v3/canister/"))
            assertTrue(request.target!!.endsWith("/read_state"))
        } finally {
            server.close()
        }
    }

    @Test
    fun statusEndpointUsesGet() = runTest {
        val server = MockWebServer()
        server.enqueue(mockResponse(200, byteArrayOf(0xa0.toByte())))
        server.start()

        try {
            val client = OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(5, TimeUnit.SECONDS)
                .build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            transport.status()

            val request = server.takeRequest()
            assertEquals("/api/v2/status", request.target)
            assertEquals("GET", request.method)
        } finally {
            server.close()
        }
    }

    @Test
    fun callReturnsAcceptedOn202() = runTest {
        val server = MockWebServer()
        server.enqueue(mockResponse(202))
        server.start()

        try {
            val client = OkHttpClient.Builder().build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            val canisterId = Principal.fromBytes(byteArrayOf(0x01))
            val result = transport.call(canisterId, byteArrayOf(1))

            assertIs<TransportCallResponse.Accepted>(result)
        } finally {
            server.close()
        }
    }

    @Test
    fun callReturnsRepliedOn200() = runTest {
        val server = MockWebServer()
        val responseBody = byteArrayOf(0xCA.toByte(), 0xFE.toByte())
        server.enqueue(mockResponse(200, responseBody))
        server.start()

        try {
            val client = OkHttpClient.Builder().build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            val canisterId = Principal.fromBytes(byteArrayOf(0x01))
            val result = transport.call(canisterId, byteArrayOf(1))

            assertIs<TransportCallResponse.Replied>(result)
            assertTrue(result.arg.contentEquals(responseBody))
        } finally {
            server.close()
        }
    }

    @Test
    fun retriesOn429ThenSucceeds() = runTest {
        val server = MockWebServer()
        server.enqueue(mockResponse(429))
        server.enqueue(mockResponse(202))
        server.start()

        try {
            val client = OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(5, TimeUnit.SECONDS)
                .build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            val canisterId = Principal.fromBytes(byteArrayOf(0x01))
            val result = transport.call(canisterId, byteArrayOf(1))

            assertIs<TransportCallResponse.Accepted>(result)
            assertEquals(2, server.requestCount)
        } finally {
            server.close()
        }
    }

    @Test
    fun retriesOn500ThenSucceeds() = runTest {
        val server = MockWebServer()
        server.enqueue(mockResponse(500))
        server.enqueue(mockResponse(500))
        server.enqueue(mockResponse(202))
        server.start()

        try {
            val client = OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(5, TimeUnit.SECONDS)
                .build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            val canisterId = Principal.fromBytes(byteArrayOf(0x01))
            val result = transport.call(canisterId, byteArrayOf(1))

            assertIs<TransportCallResponse.Accepted>(result)
            assertEquals(3, server.requestCount)
        } finally {
            server.close()
        }
    }

    @Test
    fun contentTypeIsCbor() = runTest {
        val server = MockWebServer()
        server.enqueue(mockResponse(202))
        server.start()

        try {
            val client = OkHttpClient.Builder().build()
            val transport = OkHttpTransport(server.url("/").toString(), client)

            val canisterId = Principal.fromBytes(byteArrayOf(0x01))
            transport.call(canisterId, byteArrayOf(1, 2, 3))

            val request = server.takeRequest()
            val contentType = request.headers["Content-Type"]
            assertIs<String>(contentType)
            assertTrue(contentType.contains("application/cbor"))
        } finally {
            server.close()
        }
    }
}
