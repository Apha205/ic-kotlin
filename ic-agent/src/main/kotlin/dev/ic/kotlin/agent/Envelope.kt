package dev.ic.kotlin.agent

import dev.ic.kotlin.candid.Principal
import dev.ic.kotlin.cbor.CborEncoder
import dev.ic.kotlin.cbor.CborValue

/**
 * Builds a CBOR-encoded call envelope for the IC HTTP interface.
 *
 * The envelope structure is:
 * ```
 * {
 *   "content": {
 *     "request_type": "call",
 *     "canister_id": <principal bytes>,
 *     "method_name": <string>,
 *     "arg": <bytes>,
 *     "sender": <principal bytes>,
 *     "ingress_expiry": <u64>,
 *     "nonce": <bytes> (optional)
 *   },
 *   "sender_pubkey": <bytes> (if signed),
 *   "sender_sig": <bytes> (if signed)
 * }
 * ```
 *
 * @return the canonical CBOR-encoded envelope bytes
 */
public suspend fun buildCallEnvelope(
    sender: Principal,
    canisterId: Principal,
    methodName: String,
    arg: ByteArray,
    ingressExpiry: Long,
    nonce: ByteArray?,
    identity: Identity
): ByteArray {
    val contentFields = buildContentMap(
        requestType = "call",
        sender = sender,
        canisterId = canisterId,
        methodName = methodName,
        arg = arg,
        ingressExpiry = ingressExpiry,
        nonce = nonce,
        paths = null
    )

    return buildEnvelopeCbor(contentFields, identity)
}

/**
 * Builds a CBOR-encoded query envelope for the IC HTTP interface.
 */
public suspend fun buildQueryEnvelope(
    sender: Principal,
    canisterId: Principal,
    methodName: String,
    arg: ByteArray,
    ingressExpiry: Long,
    nonce: ByteArray?,
    identity: Identity
): ByteArray {
    val contentFields = buildContentMap(
        requestType = "query",
        sender = sender,
        canisterId = canisterId,
        methodName = methodName,
        arg = arg,
        ingressExpiry = ingressExpiry,
        nonce = nonce,
        paths = null
    )

    return buildEnvelopeCbor(contentFields, identity)
}

/**
 * Builds a CBOR-encoded read_state envelope for the IC HTTP interface.
 *
 * @param paths the state tree paths to query, each path is a list of label byte arrays
 */
public suspend fun buildReadStateEnvelope(
    sender: Principal,
    canisterId: Principal,
    ingressExpiry: Long,
    paths: List<List<ByteArray>>,
    identity: Identity
): ByteArray {
    val contentFields = buildContentMap(
        requestType = "read_state",
        sender = sender,
        canisterId = null,
        methodName = null,
        arg = null,
        ingressExpiry = ingressExpiry,
        nonce = null,
        paths = paths
    )

    return buildEnvelopeCbor(contentFields, identity)
}

/**
 * Computes the request ID from a content field map (the same map used to build the envelope).
 */
public fun computeContentRequestId(
    requestType: String,
    sender: Principal,
    canisterId: Principal?,
    methodName: String?,
    arg: ByteArray?,
    ingressExpiry: Long,
    nonce: ByteArray?,
    paths: List<List<ByteArray>>?
): ByteArray {
    val fields = mutableMapOf<String, RequestFieldValue>()
    fields["request_type"] = RequestFieldValue.Text(requestType)
    fields["sender"] = RequestFieldValue.Blob(sender.bytes)
    fields["ingress_expiry"] = RequestFieldValue.Integer(ingressExpiry)

    if (canisterId != null) {
        fields["canister_id"] = RequestFieldValue.Blob(canisterId.bytes)
    }
    if (methodName != null) {
        fields["method_name"] = RequestFieldValue.Text(methodName)
    }
    if (arg != null) {
        fields["arg"] = RequestFieldValue.Blob(arg)
    }
    if (nonce != null) {
        fields["nonce"] = RequestFieldValue.Blob(nonce)
    }
    if (paths != null) {
        fields["paths"] = RequestFieldValue.Array(
            paths.map { path ->
                RequestFieldValue.Array(path.map { label -> RequestFieldValue.Blob(label) })
            }
        )
    }

    return computeRequestId(fields)
}

private fun buildContentMap(
    requestType: String,
    sender: Principal,
    canisterId: Principal?,
    methodName: String?,
    arg: ByteArray?,
    ingressExpiry: Long,
    nonce: ByteArray?,
    paths: List<List<ByteArray>>?
): Map<CborValue, CborValue> {
    val entries = linkedMapOf<CborValue, CborValue>()

    entries[CborValue.CborTextString("request_type")] = CborValue.CborTextString(requestType)
    entries[CborValue.CborTextString("sender")] = CborValue.CborByteString(sender.bytes)
    entries[CborValue.CborTextString("ingress_expiry")] = CborValue.CborUnsigned(ingressExpiry)

    if (canisterId != null) {
        entries[CborValue.CborTextString("canister_id")] = CborValue.CborByteString(canisterId.bytes)
    }
    if (methodName != null) {
        entries[CborValue.CborTextString("method_name")] = CborValue.CborTextString(methodName)
    }
    if (arg != null) {
        entries[CborValue.CborTextString("arg")] = CborValue.CborByteString(arg)
    }
    if (nonce != null) {
        entries[CborValue.CborTextString("nonce")] = CborValue.CborByteString(nonce)
    }
    if (paths != null) {
        entries[CborValue.CborTextString("paths")] = CborValue.CborArray(
            paths.map { path ->
                CborValue.CborArray(path.map { label -> CborValue.CborByteString(label) })
            }
        )
    }

    return entries
}

private suspend fun buildEnvelopeCbor(
    contentFields: Map<CborValue, CborValue>,
    identity: Identity
): ByteArray {
    val contentMap = CborValue.CborMap(contentFields)

    // Compute request ID from the content fields for signing
    val requestIdFields = mutableMapOf<String, RequestFieldValue>()
    for ((k, v) in contentFields) {
        val key = (k as CborValue.CborTextString).value
        requestIdFields[key] = cborValueToRequestFieldValue(v)
    }
    val requestId = computeRequestId(requestIdFields)
    val signable = requestIdSignable(requestId)

    val signed = identity.sign(signable)

    val envelopeEntries = linkedMapOf<CborValue, CborValue>()
    envelopeEntries[CborValue.CborTextString("content")] = contentMap

    if (signed != null) {
        if (signed.senderPubkey != null) {
            envelopeEntries[CborValue.CborTextString("sender_pubkey")] =
                CborValue.CborByteString(signed.senderPubkey)
        }
        if (signed.senderSig != null) {
            envelopeEntries[CborValue.CborTextString("sender_sig")] =
                CborValue.CborByteString(signed.senderSig)
        }
        if (signed.senderDelegation != null && signed.senderDelegation.isNotEmpty()) {
            envelopeEntries[CborValue.CborTextString("sender_delegation")] =
                CborValue.CborArray(signed.senderDelegation.map { delegation ->
                    CborValue.CborMap(
                        mapOf(
                            CborValue.CborTextString("delegation") to CborValue.CborByteString(delegation.delegation),
                            CborValue.CborTextString("signature") to CborValue.CborByteString(delegation.signature)
                        )
                    )
                })
        }
    }

    val envelope = CborValue.CborMap(envelopeEntries)
    return CborEncoder.encode(envelope)
}

private fun cborValueToRequestFieldValue(value: CborValue): RequestFieldValue {
    return when (value) {
        is CborValue.CborByteString -> RequestFieldValue.Blob(value.bytes)
        is CborValue.CborTextString -> RequestFieldValue.Text(value.value)
        is CborValue.CborUnsigned -> RequestFieldValue.Integer(value.value)
        is CborValue.CborArray -> RequestFieldValue.Array(
            value.items.map { cborValueToRequestFieldValue(it) }
        )
        else -> throw AgentException("Unsupported CBOR value type in envelope content: ${value::class.simpleName}")
    }
}
