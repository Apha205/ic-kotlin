package dev.ic.kotlin.android

import kotlinx.coroutines.Dispatchers
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals

class DispatchersTest {

    @Test
    fun `default IO dispatcher is Dispatchers IO`() {
        assertEquals(Dispatchers.IO, IcDispatchers.io)
    }

    @Test
    fun `default crypto dispatcher is Dispatchers Default`() {
        assertEquals(Dispatchers.Default, IcDispatchers.crypto)
    }

    @Test
    fun `resetToDefaults restores default dispatchers`() {
        val original = IcDispatchers.io
        IcDispatchers.io = Dispatchers.Unconfined
        IcDispatchers.resetToDefaults()
        assertEquals(original, IcDispatchers.io)
    }
}
