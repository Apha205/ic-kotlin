/**
 * Secure random number generation factory for IC crypto operations.
 *
 * Ported from the ic-kotlin android-adapters design: provides a platform-appropriate
 * SecureRandom instance that prefers the Android OpenSSL provider when available.
 */
package dev.ic.kotlin.android

import java.security.SecureRandom

/**
 * Factory for obtaining a cryptographically secure random number generator.
 *
 * On Android, this returns a [SecureRandom] backed by the AndroidOpenSSL provider.
 * On JVM test environments where that provider is not available, it falls back to
 * the default platform [SecureRandom].
 */
public object SecureRandomFactory {

    /**
     * Returns a cryptographically secure random number generator appropriate
     * for the current platform.
     */
    public fun create(): SecureRandom {
        return try {
            SecureRandom.getInstance("SHA1PRNG", "AndroidOpenSSL")
        } catch (_: Exception) {
            SecureRandom()
        }
    }
}
