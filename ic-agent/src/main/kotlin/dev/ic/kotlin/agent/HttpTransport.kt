package dev.ic.kotlin.agent

import dev.ic.kotlin.candid.Principal
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Interface for HTTP transport to the IC replica.
 */
public interface HttpTransport {
    /**
     * Submits a call envelope to the IC.
     *
     * @param canisterId the effective canister ID for routing
     * @param envelope the CBOR-encoded envelope bytes
     * @return the transport response (Accepted or Replied)
     */
    public suspend fun call(canisterId: Principal, envelope: ByteArray): TransportCallResponse

    /**
     * Submits a query envelope to the IC.
     *
     * @param canisterId the effective canister ID for routing
     * @param envelope the CBOR-encoded envelope bytes
     * @return the raw CBOR response bytes
     */
    public suspend fun query(canisterId: Principal, envelope: ByteArray): ByteArray

    /**
     * Submits a read_state envelope to the IC.
     *
     * @param canisterId the effective canister ID for routing
     * @param envelope the CBOR-encoded envelope bytes
     * @return the raw CBOR response bytes
     */
    public suspend fun readState(canisterId: Principal, envelope: ByteArray): ByteArray

    /**
     * Fetches the replica status.
     *
     * @return the raw CBOR status response bytes
     */
    public suspend fun status(): ByteArray
}

/**
 * Response from the call endpoint.
 */
public sealed class TransportCallResponse {
    /** The call was accepted but not yet completed; poll read_state for result. */
    public object Accepted : TransportCallResponse() {
        override fun toString(): String = "Accepted"
    }

    /** The call completed synchronously with a response (v3 call endpoint). */
    public class Replied(public val arg: ByteArray) : TransportCallResponse() {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Replied && arg.contentEquals(other.arg))

        override fun hashCode(): Int = arg.contentHashCode()
    }
}

/**
 * OkHttp-based implementation of [HttpTransport].
 *
 * Posts to the IC HTTP interface endpoints:
 * - `/api/v3/canister/<canister_id>/call`
 * - `/api/v3/canister/<canister_id>/query`
 * - `/api/v3/canister/<canister_id>/read_state`
 * - GET `/api/v2/status`
 *
 * Retries on 429 (Too Many Requests) and 5xx server errors with exponential
 * backoff (max 4 retries, initial 500ms delay, honors Retry-After header).
 *
 * @param baseUrl the base URL of the IC replica (e.g. "https://ic0.app")
 * @param client the OkHttpClient instance to use
 */
public class OkHttpTransport(
    private val baseUrl: String,
    private val client: OkHttpClient
) : HttpTransport {

    private val cborMediaType = "application/cbor".toMediaType()

    override suspend fun call(canisterId: Principal, envelope: ByteArray): TransportCallResponse {
        val url = "${baseUrl.trimEnd('/')}/api/v3/canister/${canisterId.toText()}/call"
        val response = executeWithRetry(url, envelope)
        return when (response.code) {
            200 -> {
                val body = response.body?.bytes() ?: ByteArray(0)
                TransportCallResponse.Replied(body)
            }
            202 -> TransportCallResponse.Accepted
            else -> throw TransportException(
                "Call endpoint returned unexpected status ${response.code}: ${response.body?.string()}"
            )
        }
    }

    override suspend fun query(canisterId: Principal, envelope: ByteArray): ByteArray {
        val url = "${baseUrl.trimEnd('/')}/api/v3/canister/${canisterId.toText()}/query"
        val response = executeWithRetry(url, envelope)
        if (response.code != 200) {
            throw TransportException(
                "Query endpoint returned status ${response.code}: ${response.body?.string()}"
            )
        }
        return response.body?.bytes() ?: ByteArray(0)
    }

    override suspend fun readState(canisterId: Principal, envelope: ByteArray): ByteArray {
        val url = "${baseUrl.trimEnd('/')}/api/v3/canister/${canisterId.toText()}/read_state"
        val response = executeWithRetry(url, envelope)
        if (response.code != 200) {
            throw TransportException(
                "ReadState endpoint returned status ${response.code}: ${response.body?.string()}"
            )
        }
        return response.body?.bytes() ?: ByteArray(0)
    }

    override suspend fun status(): ByteArray {
        val url = "${baseUrl.trimEnd('/')}/api/v2/status"
        val request = Request.Builder()
            .url(url)
            .get()
            .build()
        val response = executeCallWithRetry(client.newCall(request))
        if (response.code != 200) {
            throw TransportException(
                "Status endpoint returned status ${response.code}: ${response.body?.string()}"
            )
        }
        return response.body?.bytes() ?: ByteArray(0)
    }

    private suspend fun executeWithRetry(url: String, body: ByteArray): Response {
        val request = Request.Builder()
            .url(url)
            .post(body.toRequestBody(cborMediaType))
            .build()
        return executeCallWithRetry(client.newCall(request))
    }

    private suspend fun executeCallWithRetry(initialCall: Call): Response {
        var delayMs = INITIAL_RETRY_DELAY_MS
        var lastException: Exception? = null

        for (attempt in 0..MAX_RETRIES) {
            val call = if (attempt == 0) initialCall else initialCall.clone()
            try {
                val response = call.await()
                if (response.code == 429 || response.code >= 500) {
                    if (attempt < MAX_RETRIES) {
                        val retryAfter = response.header("Retry-After")?.toLongOrNull()
                        val actualDelay = if (retryAfter != null && retryAfter > 0) {
                            retryAfter * 1000
                        } else {
                            delayMs
                        }
                        response.close()
                        kotlinx.coroutines.delay(actualDelay)
                        delayMs = (delayMs * 2).coerceAtMost(MAX_RETRY_DELAY_MS)
                        continue
                    }
                }
                return response
            } catch (e: IOException) {
                lastException = e
                if (attempt < MAX_RETRIES) {
                    kotlinx.coroutines.delay(delayMs)
                    delayMs = (delayMs * 2).coerceAtMost(MAX_RETRY_DELAY_MS)
                }
            }
        }
        throw TransportException("Request failed after ${MAX_RETRIES + 1} attempts", lastException)
    }

    private companion object {
        const val MAX_RETRIES = 4
        const val INITIAL_RETRY_DELAY_MS = 500L
        const val MAX_RETRY_DELAY_MS = 8000L
    }
}

/**
 * Awaits the OkHttp Call in a coroutine-cancellation-aware manner.
 */
private suspend fun Call.await(): Response {
    return suspendCancellableCoroutine { continuation ->
        continuation.invokeOnCancellation {
            this.cancel()
        }
        this.enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                if (!continuation.isCancelled) {
                    continuation.resumeWithException(e)
                }
            }

            override fun onResponse(call: Call, response: Response) {
                continuation.resume(response)
            }
        })
    }
}
