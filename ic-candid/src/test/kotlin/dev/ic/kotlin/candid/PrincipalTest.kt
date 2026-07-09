package dev.ic.kotlin.candid

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PrincipalTest {

    @Test
    fun managementCanisterIsEmptyBytes() {
        val principal = Principal.managementCanister()
        assertEquals(0, principal.length)
        assertEquals("aaaaa-aa", principal.toText())
        assertEquals(principal, Principal.fromText("aaaaa-aa"))
    }

    @Test
    fun anonymousIsSingleByte04() {
        val principal = Principal.anonymous()
        assertContentEquals(byteArrayOf(0x04), principal.bytes)
        assertEquals("2vxsx-fae", principal.toText())
        assertEquals(principal, Principal.fromText("2vxsx-fae"))
    }

    @Test
    fun knownCanisterIdRoundTrip() {
        val text = "ryjl3-tyaaa-aaaaa-aaaba-cai"
        val principal = Principal.fromText(text)
        assertEquals(text, principal.toText())
        assertEquals(principal, Principal.fromBytes(principal.bytes))
        // ryjl3-tyaaa-aaaaa-aaaba-cai is the well-known ICP ledger canister id.
        assertContentEquals(
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 2, 1, 1),
            principal.bytes,
        )
    }

    @Test
    fun rejectsBadChecksum() {
        // Change one payload character of the anonymous principal.
        assertFailsWith<IllegalArgumentException> { Principal.fromText("2vxsx-fbe") }
    }

    @Test
    fun rejectsUppercase() {
        assertFailsWith<IllegalArgumentException> { Principal.fromText("2VXSX-FAE") }
    }

    @Test
    fun rejectsWrongDashGrouping() {
        assertFailsWith<IllegalArgumentException> { Principal.fromText("2vxs-xfae") }
        assertFailsWith<IllegalArgumentException> { Principal.fromText("2vxsxfae") }
    }

    @Test
    fun rejectsTooLongBytes() {
        assertFailsWith<IllegalArgumentException> { Principal.fromBytes(ByteArray(30)) }
    }

    @Test
    fun selfAuthenticatingIs29BytesEndingIn02() {
        val principal = Principal.selfAuthenticating(byteArrayOf(1, 2, 3, 4))
        assertEquals(29, principal.length)
        assertEquals(0x02.toByte(), principal.bytes[28])
        // Round-trips through text.
        assertEquals(principal, Principal.fromText(principal.toText()))
    }

    @Test
    fun bytesAreDefensivelyCopied() {
        val source = byteArrayOf(1, 2, 3)
        val principal = Principal.fromBytes(source)
        source[0] = 9
        assertContentEquals(byteArrayOf(1, 2, 3), principal.bytes)
        principal.bytes[0] = 9
        assertContentEquals(byteArrayOf(1, 2, 3), principal.bytes)
    }
}
