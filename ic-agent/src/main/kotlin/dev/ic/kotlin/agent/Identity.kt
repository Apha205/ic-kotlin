package dev.ic.kotlin.agent

import dev.ic.kotlin.candid.Principal
import java.security.MessageDigest

/**
 * Represents an identity that can sign IC request envelopes.
 */
public interface Identity {
    /** The principal associated with this identity. */
    public val senderPrincipal: Principal

    /**
     * Signs the given message (domain_separator || request_id).
     * Returns null for anonymous identities (no signature needed).
     */
    public suspend fun sign(message: ByteArray): SignedEnvelope?
}

/**
 * The result of signing a request, containing the public key, signature,
 * and optional delegation chain.
 */
public data class SignedEnvelope(
    public val senderPubkey: ByteArray?,
    public val senderSig: ByteArray?,
    public val senderDelegation: List<SignedDelegation>?
) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is SignedEnvelope &&
            senderPubkey.contentEqualsNullable(other.senderPubkey) &&
            senderSig.contentEqualsNullable(other.senderSig) &&
            senderDelegation == other.senderDelegation)

    override fun hashCode(): Int {
        var result = senderPubkey?.contentHashCode() ?: 0
        result = 31 * result + (senderSig?.contentHashCode() ?: 0)
        result = 31 * result + (senderDelegation?.hashCode() ?: 0)
        return result
    }
}

/**
 * A signed delegation in the delegation chain.
 */
public data class SignedDelegation(
    public val delegation: ByteArray,
    public val signature: ByteArray
) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is SignedDelegation &&
            delegation.contentEquals(other.delegation) &&
            signature.contentEquals(other.signature))

    override fun hashCode(): Int =
        delegation.contentHashCode() * 31 + signature.contentHashCode()
}

/**
 * An anonymous identity with no signing capability.
 * The sender principal is the anonymous principal "2vxsx-fae".
 */
public object AnonymousIdentity : Identity {
    override val senderPrincipal: Principal = Principal.anonymous()

    override suspend fun sign(message: ByteArray): SignedEnvelope? = null
}

/**
 * An Ed25519 identity backed by a 32-byte private key seed.
 *
 * Implements Ed25519 signing per RFC 8032 Section 5.1 using pure-Java
 * BigInteger arithmetic for the elliptic curve operations. This ensures
 * compatibility with JVM 1.8 bytecode targets.
 *
 * @param privateKeySeed the 32-byte Ed25519 private key seed
 */
public class Ed25519Identity(privateKeySeed: ByteArray) : Identity {

    private val expandedKey: ByteArray // SHA-512(seed), 64 bytes
    private val publicKeyRaw: ByteArray // 32 bytes
    private val publicKeyDer: ByteArray // DER-encoded (44 bytes)

    init {
        require(privateKeySeed.size == 32) {
            "Ed25519 private key seed must be exactly 32 bytes, got ${privateKeySeed.size}"
        }
        expandedKey = MessageDigest.getInstance("SHA-512").digest(privateKeySeed)
        publicKeyRaw = Ed25519.derivePublicKey(expandedKey)
        publicKeyDer = ED25519_DER_PREFIX + publicKeyRaw
    }

    override val senderPrincipal: Principal = Principal.selfAuthenticating(publicKeyDer)

    override suspend fun sign(message: ByteArray): SignedEnvelope {
        val signature = Ed25519.sign(expandedKey, publicKeyRaw, message)
        return SignedEnvelope(
            senderPubkey = publicKeyDer,
            senderSig = signature,
            senderDelegation = null
        )
    }

    public companion object {
        /**
         * DER prefix for an Ed25519 public key:
         * SEQUENCE { SEQUENCE { OID 1.3.101.112 } BIT STRING { 0x00 [32 bytes] } }
         * = 302a 3005 0603 2b6570 0321 00
         */
        public val ED25519_DER_PREFIX: ByteArray = byteArrayOf(
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
            0x70, 0x03, 0x21, 0x00
        )
    }
}

private fun ByteArray?.contentEqualsNullable(other: ByteArray?): Boolean {
    if (this == null && other == null) return true
    if (this == null || other == null) return false
    return this.contentEquals(other)
}
