package dev.ic.kotlin.agent

import dev.ic.kotlin.candid.Principal
import dev.ic.kotlin.cbor.CborDecoder
import dev.ic.kotlin.cbor.CborValue
import dev.ic.kotlin.crypto.certification.Certificate
import dev.ic.kotlin.crypto.certification.LookupResult
import kotlinx.coroutines.delay

/**
 * Result of a call or query to the IC.
 */
public sealed class Reply {
    /** The canister replied with the given argument bytes (typically Candid-encoded). */
    public class Replied(public val arg: ByteArray) : Reply() {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Replied && arg.contentEquals(other.arg))

        override fun hashCode(): Int = arg.contentHashCode()
    }

    /** The request was rejected by the IC. */
    public data class Rejected(
        public val code: Long,
        public val message: String,
        public val errorCode: String?
    ) : Reply()
}

/**
 * The main IC agent that provides high-level operations for interacting
 * with the Internet Computer.
 *
 * @param transport the HTTP transport implementation
 * @param identity the identity used to sign requests (default: anonymous)
 * @param pollTimeoutMs overall timeout for polling read_state after a call (default: 5 minutes)
 * @param pollIntervalMs initial interval between read_state polls (default: 1 second)
 * @param maxPollIntervalMs maximum interval between polls (default: 30 seconds)
 */
public class IcAgent(
    private val transport: HttpTransport,
    private val identity: Identity = AnonymousIdentity,
    private val pollTimeoutMs: Long = DEFAULT_POLL_TIMEOUT_MS,
    private val pollIntervalMs: Long = DEFAULT_POLL_INTERVAL_MS,
    private val maxPollIntervalMs: Long = DEFAULT_MAX_POLL_INTERVAL_MS
) {

    /**
     * Makes an update call to a canister and waits for the response.
     *
     * Submits the call via the transport. If the transport returns [TransportCallResponse.Accepted],
     * polls read_state until the request status becomes replied, rejected, or done.
     * If the transport returns [TransportCallResponse.Replied] (v3 sync response),
     * parses the certificate and returns the reply directly.
     *
     * @param canisterId the target canister
     * @param methodName the method to invoke
     * @param arg the Candid-encoded argument bytes
     * @param ingressExpiry custom ingress expiry in nanoseconds (default: 5 minutes from now)
     * @param nonce optional nonce for uniqueness
     * @return the reply from the canister
     * @throws PollTimeoutException if polling times out
     * @throws RejectedException if the request was rejected
     */
    public suspend fun call(
        canisterId: Principal,
        methodName: String,
        arg: ByteArray,
        ingressExpiry: Long = defaultIngressExpiry(),
        nonce: ByteArray? = null
    ): Reply {
        val sender = identity.senderPrincipal

        val envelope = buildCallEnvelope(
            sender = sender,
            canisterId = canisterId,
            methodName = methodName,
            arg = arg,
            ingressExpiry = ingressExpiry,
            nonce = nonce,
            identity = identity
        )

        val requestId = computeContentRequestId(
            requestType = "call",
            sender = sender,
            canisterId = canisterId,
            methodName = methodName,
            arg = arg,
            ingressExpiry = ingressExpiry,
            nonce = nonce,
            paths = null
        )

        val callResponse = transport.call(canisterId, envelope)

        return when (callResponse) {
            is TransportCallResponse.Replied -> {
                // v3 sync response: parse the certificate
                parseCallResponseCertificate(callResponse.arg, requestId)
            }
            is TransportCallResponse.Accepted -> {
                // Poll read_state
                pollRequestStatus(canisterId, requestId, ingressExpiry)
            }
        }
    }

    /**
     * Makes a query call to a canister (non-replicated, fast).
     *
     * @param canisterId the target canister
     * @param methodName the method to invoke
     * @param arg the Candid-encoded argument bytes
     * @param ingressExpiry custom ingress expiry in nanoseconds (default: 5 minutes from now)
     * @return the raw reply bytes from the canister
     * @throws RejectedException if the query was rejected
     */
    public suspend fun query(
        canisterId: Principal,
        methodName: String,
        arg: ByteArray,
        ingressExpiry: Long = defaultIngressExpiry()
    ): ByteArray {
        val sender = identity.senderPrincipal

        val envelope = buildQueryEnvelope(
            sender = sender,
            canisterId = canisterId,
            methodName = methodName,
            arg = arg,
            ingressExpiry = ingressExpiry,
            nonce = null,
            identity = identity
        )

        val responseBytes = transport.query(canisterId, envelope)
        return parseQueryResponse(responseBytes)
    }

    /**
     * Fetches the root key from the replica status endpoint.
     *
     * WARNING: This should ONLY be used with a local development replica.
     * On mainnet, the root key is fixed and well-known; fetching it from
     * the network would be insecure as it allows MITM attacks.
     *
     * @return the root key bytes
     */
    public suspend fun fetchRootKey(): ByteArray {
        val statusBytes = transport.status()
        val decoded = CborDecoder.decode(statusBytes)
        val unwrapped = unwrapSelfDescribeTag(decoded)

        val map = when (unwrapped) {
            is CborValue.CborMap -> unwrapped.entries
            else -> throw AgentException("Status response is not a CBOR map")
        }

        val rootKeyValue = map[CborValue.CborTextString("root_key")]
            ?: throw AgentException("Status response does not contain 'root_key'")

        return when (rootKeyValue) {
            is CborValue.CborByteString -> rootKeyValue.bytes
            else -> throw AgentException("'root_key' is not a byte string")
        }
    }

    private suspend fun pollRequestStatus(
        canisterId: Principal,
        requestId: ByteArray,
        ingressExpiry: Long
    ): Reply {
        val startTime = System.currentTimeMillis()
        var currentInterval = pollIntervalMs

        while (true) {
            val elapsed = System.currentTimeMillis() - startTime
            if (elapsed > pollTimeoutMs) {
                throw PollTimeoutException(
                    "Polling for request status timed out after ${pollTimeoutMs}ms"
                )
            }

            delay(currentInterval)

            val paths = listOf(
                listOf("request_status".toByteArray(Charsets.UTF_8), requestId)
            )

            val readStateEnvelope = buildReadStateEnvelope(
                sender = identity.senderPrincipal,
                canisterId = canisterId,
                ingressExpiry = ingressExpiry,
                paths = paths,
                identity = identity
            )

            val responseBytes = transport.readState(canisterId, readStateEnvelope)
            val status = parseReadStateResponse(responseBytes, requestId)

            when (status) {
                is RequestStatus.Replied -> return Reply.Replied(status.arg)
                is RequestStatus.Rejected -> return Reply.Rejected(
                    code = status.code,
                    message = status.message,
                    errorCode = status.errorCode
                )
                is RequestStatus.Done -> throw AgentException(
                    "Request completed but response was already pruned (status: done)"
                )
                is RequestStatus.Pending -> {
                    // Continue polling with exponential backoff
                    currentInterval = (currentInterval * 2).coerceAtMost(maxPollIntervalMs)
                }
            }
        }
    }

    private fun parseCallResponseCertificate(responseBytes: ByteArray, requestId: ByteArray): Reply {
        // The v3 call response is a CBOR map with "certificate" field
        val decoded = CborDecoder.decode(responseBytes)
        val unwrapped = unwrapSelfDescribeTag(decoded)

        val map = when (unwrapped) {
            is CborValue.CborMap -> unwrapped.entries
            else -> throw AgentException("Call response is not a CBOR map")
        }

        val certBytes = when (val certValue = map[CborValue.CborTextString("certificate")]) {
            is CborValue.CborByteString -> certValue.bytes
            null -> throw AgentException("Call response missing 'certificate' field")
            else -> throw AgentException("Call response 'certificate' is not a byte string")
        }

        return extractReplyFromCertificate(certBytes, requestId)
    }

    private fun parseReadStateResponse(responseBytes: ByteArray, requestId: ByteArray): RequestStatus {
        val decoded = CborDecoder.decode(responseBytes)
        val unwrapped = unwrapSelfDescribeTag(decoded)

        val map = when (unwrapped) {
            is CborValue.CborMap -> unwrapped.entries
            else -> throw AgentException("ReadState response is not a CBOR map")
        }

        val certBytes = when (val certValue = map[CborValue.CborTextString("certificate")]) {
            is CborValue.CborByteString -> certValue.bytes
            null -> throw AgentException("ReadState response missing 'certificate' field")
            else -> throw AgentException("ReadState response 'certificate' is not a byte string")
        }

        return extractStatusFromCertificate(certBytes, requestId)
    }

    private fun extractReplyFromCertificate(certBytes: ByteArray, requestId: ByteArray): Reply {
        val certificate = Certificate.fromCbor(certBytes)
        val tree = certificate.tree

        // Look up request_status/<request_id>/status
        val statusPath = listOf(
            "request_status".toByteArray(Charsets.UTF_8),
            requestId,
            "status".toByteArray(Charsets.UTF_8)
        )

        return when (val statusResult = tree.lookup(statusPath)) {
            is LookupResult.Found -> {
                val statusStr = String(statusResult.value, Charsets.UTF_8)
                when (statusStr) {
                    "replied" -> {
                        val replyPath = listOf(
                            "request_status".toByteArray(Charsets.UTF_8),
                            requestId,
                            "reply".toByteArray(Charsets.UTF_8)
                        )
                        when (val replyResult = tree.lookup(replyPath)) {
                            is LookupResult.Found -> Reply.Replied(replyResult.value)
                            else -> throw AgentException("Certificate has replied status but missing reply data")
                        }
                    }
                    "rejected" -> {
                        val codePath = listOf(
                            "request_status".toByteArray(Charsets.UTF_8),
                            requestId,
                            "reject_code".toByteArray(Charsets.UTF_8)
                        )
                        val msgPath = listOf(
                            "request_status".toByteArray(Charsets.UTF_8),
                            requestId,
                            "reject_message".toByteArray(Charsets.UTF_8)
                        )
                        val errPath = listOf(
                            "request_status".toByteArray(Charsets.UTF_8),
                            requestId,
                            "error_code".toByteArray(Charsets.UTF_8)
                        )

                        val code = when (val codeResult = tree.lookup(codePath)) {
                            is LookupResult.Found -> decodeLeb128(codeResult.value)
                            else -> 0L
                        }
                        val message = when (val msgResult = tree.lookup(msgPath)) {
                            is LookupResult.Found -> String(msgResult.value, Charsets.UTF_8)
                            else -> "Unknown rejection"
                        }
                        val errorCode = when (val errResult = tree.lookup(errPath)) {
                            is LookupResult.Found -> String(errResult.value, Charsets.UTF_8)
                            else -> null
                        }
                        Reply.Rejected(code, message, errorCode)
                    }
                    else -> throw AgentException("Unexpected request status in certificate: $statusStr")
                }
            }
            else -> throw AgentException("Could not find request status in certificate")
        }
    }

    private fun extractStatusFromCertificate(certBytes: ByteArray, requestId: ByteArray): RequestStatus {
        val certificate = Certificate.fromCbor(certBytes)
        val tree = certificate.tree

        val statusPath = listOf(
            "request_status".toByteArray(Charsets.UTF_8),
            requestId,
            "status".toByteArray(Charsets.UTF_8)
        )

        return when (val statusResult = tree.lookup(statusPath)) {
            is LookupResult.Found -> {
                val statusStr = String(statusResult.value, Charsets.UTF_8)
                when (statusStr) {
                    "replied" -> {
                        val replyPath = listOf(
                            "request_status".toByteArray(Charsets.UTF_8),
                            requestId,
                            "reply".toByteArray(Charsets.UTF_8)
                        )
                        when (val replyResult = tree.lookup(replyPath)) {
                            is LookupResult.Found -> RequestStatus.Replied(replyResult.value)
                            else -> throw AgentException("Status is 'replied' but reply data not found")
                        }
                    }
                    "rejected" -> {
                        val codePath = listOf(
                            "request_status".toByteArray(Charsets.UTF_8),
                            requestId,
                            "reject_code".toByteArray(Charsets.UTF_8)
                        )
                        val msgPath = listOf(
                            "request_status".toByteArray(Charsets.UTF_8),
                            requestId,
                            "reject_message".toByteArray(Charsets.UTF_8)
                        )
                        val errPath = listOf(
                            "request_status".toByteArray(Charsets.UTF_8),
                            requestId,
                            "error_code".toByteArray(Charsets.UTF_8)
                        )

                        val code = when (val codeResult = tree.lookup(codePath)) {
                            is LookupResult.Found -> decodeLeb128(codeResult.value)
                            else -> 0L
                        }
                        val message = when (val msgResult = tree.lookup(msgPath)) {
                            is LookupResult.Found -> String(msgResult.value, Charsets.UTF_8)
                            else -> "Unknown rejection"
                        }
                        val errorCode = when (val errResult = tree.lookup(errPath)) {
                            is LookupResult.Found -> String(errResult.value, Charsets.UTF_8)
                            else -> null
                        }
                        RequestStatus.Rejected(code, message, errorCode)
                    }
                    "done" -> RequestStatus.Done
                    "received", "processing" -> RequestStatus.Pending
                    else -> RequestStatus.Pending
                }
            }
            is LookupResult.Absent -> RequestStatus.Pending
            is LookupResult.Unknown -> RequestStatus.Pending
        }
    }

    private fun parseQueryResponse(responseBytes: ByteArray): ByteArray {
        val decoded = CborDecoder.decode(responseBytes)
        val unwrapped = unwrapSelfDescribeTag(decoded)

        val map = when (unwrapped) {
            is CborValue.CborMap -> unwrapped.entries
            else -> throw AgentException("Query response is not a CBOR map")
        }

        val statusValue = map[CborValue.CborTextString("status")]
        val statusStr = when (statusValue) {
            is CborValue.CborTextString -> statusValue.value
            else -> throw AgentException("Query response missing or invalid 'status' field")
        }

        return when (statusStr) {
            "replied" -> {
                val replyMap = when (val replyValue = map[CborValue.CborTextString("reply")]) {
                    is CborValue.CborMap -> replyValue.entries
                    else -> throw AgentException("Query 'reply' field is not a map")
                }
                when (val argValue = replyMap[CborValue.CborTextString("arg")]) {
                    is CborValue.CborByteString -> argValue.bytes
                    else -> throw AgentException("Query reply missing 'arg' field")
                }
            }
            "rejected" -> {
                val rejectCode = when (val code = map[CborValue.CborTextString("reject_code")]) {
                    is CborValue.CborUnsigned -> code.value
                    else -> 0L
                }
                val rejectMessage = when (val msg = map[CborValue.CborTextString("reject_message")]) {
                    is CborValue.CborTextString -> msg.value
                    else -> "Unknown rejection"
                }
                val errorCode = when (val err = map[CborValue.CborTextString("error_code")]) {
                    is CborValue.CborTextString -> err.value
                    else -> null
                }
                throw RejectedException(rejectCode, rejectMessage, errorCode)
            }
            else -> throw AgentException("Unexpected query response status: $statusStr")
        }
    }

    private companion object {
        const val DEFAULT_POLL_TIMEOUT_MS = 300_000L // 5 minutes
        const val DEFAULT_POLL_INTERVAL_MS = 1_000L // 1 second
        const val DEFAULT_MAX_POLL_INTERVAL_MS = 30_000L // 30 seconds
    }
}

internal sealed class RequestStatus {
    class Replied(val arg: ByteArray) : RequestStatus()
    class Rejected(val code: Long, val message: String, val errorCode: String?) : RequestStatus()
    object Done : RequestStatus()
    object Pending : RequestStatus()
}

private fun unwrapSelfDescribeTag(value: CborValue): CborValue {
    return when {
        value is CborValue.CborTag && value.tag == CborValue.SELF_DESCRIBE_TAG -> value.value
        else -> value
    }
}

private fun defaultIngressExpiry(): Long {
    // 5 minutes from now, in nanoseconds
    return (System.currentTimeMillis() + 300_000L) * 1_000_000L
}

private fun decodeLeb128(bytes: ByteArray): Long {
    var result = 0L
    var shift = 0
    for (byte in bytes) {
        val b = byte.toInt() and 0xff
        result = result or ((b.toLong() and 0x7f) shl shift)
        if (b and 0x80 == 0) break
        shift += 7
    }
    return result
}
