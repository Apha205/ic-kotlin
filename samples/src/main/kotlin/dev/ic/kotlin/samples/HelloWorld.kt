@file:Suppress("unused")

package dev.ic.kotlin.samples

import dev.ic.kotlin.agent.IcAgent
import dev.ic.kotlin.agent.OkHttpTransport
import dev.ic.kotlin.agent.Reply
import dev.ic.kotlin.candid.CandidDecoder
import dev.ic.kotlin.candid.CandidEncoder
import dev.ic.kotlin.candid.CandidValue.CandidText
import dev.ic.kotlin.candid.Principal
import okhttp3.OkHttpClient

/**
 * Five-line hello-world for IcAgent.
 *
 * Calls a greet method on a canister and prints the reply.
 */
suspend fun helloWorld() {
    val agent = IcAgent(OkHttpTransport("https://ic0.app", OkHttpClient()))
    val canisterId = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
    val arg = CandidEncoder.encode(listOf(CandidText("World")))
    val reply = agent.call(canisterId, "greet", arg)
    if (reply is Reply.Replied) {
        val result = CandidDecoder.decode(reply.arg)
        println("Canister said: ${(result.first() as CandidText).value}")
    }
}
