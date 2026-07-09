package dev.ic.kotlin.crypto.certification

/**
 * Result of verifying an IC state certificate.
 */
public sealed class CertificateVerificationResult {

    /** The certificate was successfully verified. */
    public object Ok : CertificateVerificationResult() {
        override fun toString(): String = "CertificateVerificationResult.Ok"
    }

    /** The certificate verification failed for the given [reason]. */
    public data class Failed(public val reason: String) : CertificateVerificationResult()
}
