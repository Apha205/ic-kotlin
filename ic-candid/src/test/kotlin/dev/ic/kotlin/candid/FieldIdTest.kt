package dev.ic.kotlin.candid

import kotlin.test.Test
import kotlin.test.assertEquals

class FieldIdTest {

    @Test
    fun knownHashes() {
        // Hand-computed with h = h * 223 + byte (mod 2^32):
        // "a": 'a' = 97 -> 97
        assertEquals(97u, fieldId("a"))
        // "b": 'b' = 98 -> 98
        assertEquals(98u, fieldId("b"))
        // "ok": 'o' = 111, 'k' = 107 -> 111 * 223 + 107 = 24753 + 107 = 24860
        assertEquals(24860u, fieldId("ok"))
        // "id": 'i' = 105, 'd' = 100 -> 105 * 223 + 100 = 23415 + 100 = 23515
        assertEquals(23515u, fieldId("id"))
        // Empty name hashes to 0.
        assertEquals(0u, fieldId(""))
    }

    @Test
    fun matchesReferenceAlgorithmOnLongerNames() {
        // Independently computed with the Rust idl_hash algorithm.
        assertEquals(1595738364u, fieldId("description"))
        assertEquals(1873743348u, fieldId("label"))
    }
}
