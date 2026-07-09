package dev.ic.kotlin.android

import org.junit.jupiter.api.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class SecureRandomFactoryTest {

    @Test
    fun `create returns a non-null SecureRandom`() {
        val rng = SecureRandomFactory.create()
        assertNotNull(rng)
    }

    @Test
    fun `created SecureRandom generates bytes`() {
        val rng = SecureRandomFactory.create()
        val bytes = ByteArray(32)
        rng.nextBytes(bytes)
        assertTrue(bytes.any { it != 0.toByte() })
    }
}
