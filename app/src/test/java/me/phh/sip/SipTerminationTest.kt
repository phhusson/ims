//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class SipTerminationTest {
    private val invite = SipRequest(
        SipMethod.INVITE,
        "tel:+821000000000",
        """
            Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKinvite;rport
            Via: SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKextra
            From: <sip:caller@example.com>;tag=caller
            To: <sip:callee@example.com>
            Call-ID: local-hangup
            CSeq: 42 INVITE
            Route: <sip:service.example.com;lr>
            Contact: <sip:caller@192.0.2.1;transport=udp>
            Content-Type: application/sdp
            Require: 100rel
        """.toSipHeadersMap(),
        "v=0".toSdpBody(),
    )
    private val transport = "Via: SIP/2.0/UDP 192.0.2.1;rport".toSipHeadersMap()
    private val taggedTo = listOf("<sip:callee@example.com>;tag=callee")

    private fun answer(extra: SipHeadersMap = emptyMap()) =
        SipResponse(200, "OK", invite.headers.filterKeys { it in setOf("call-id", "from", "cseq", "via") } +
            mapOf("to" to taggedTo, "contact" to listOf("<sip:callee@192.0.2.10;transport=udp>")) + extra)

    @Test
    fun `CANCEL and 487 ACK use the original INVITE transaction`() {
        val cancel = invite.cancelForInvite()
        require(cancel.firstLine == "CANCEL ${invite.destination} SIP/2.0")
        require(cancel.headers["cseq"] == listOf("42 CANCEL"))
        require(cancel.headers["to"] == invite.headers["to"])
        require("require" !in cancel.headers)

        val terminated = SipResponse(487, "Request Terminated", mapOf("to" to taggedTo))
        val ack = invite.ackForFinalFailure(terminated)
        require(ack.firstLine == "ACK ${invite.destination} SIP/2.0")
        require(ack.headers["cseq"] == listOf("42 ACK"))
        require(ack.headers["to"] == taggedTo)

        for (request in listOf(cancel, ack)) {
            for (header in listOf("call-id", "from", "route")) {
                require(request.headers[header] == invite.headers[header])
            }
            require(request.headers["via"] == invite.headers.getValue("via").take(1))
            require("content-type" !in request.headers)
            require(request.headers["content-length"] == listOf("0"))
            require(request.toByteArray().toString(Charsets.UTF_8).endsWith("\r\n\r\n"))
        }
    }

    @Test
    fun `outgoing BYE uses Contact and reverses all Record-Route values`() {
        val response = answer("""
            Record-Route: <sip:near-callee.example.com;lr>, "Proxy, two" <sip:middle.example.com;lr>
            Record-Route: <sip:near-caller.example.com;lr>
        """.toSipHeadersMap())
        val dialog = requireNotNull(SipDialog.outgoing(invite, response))
        val ack = dialog.request(SipMethod.ACK, 42, transport)
        val bye = dialog.request(SipMethod.BYE, 45, transport)
        require(bye.firstLine == "BYE sip:callee@192.0.2.10;transport=udp SIP/2.0")
        require(bye.headers["route"] == listOf(
            "<sip:near-caller.example.com;lr>", "\"Proxy, two\" <sip:middle.example.com;lr>",
            "<sip:near-callee.example.com;lr>",
        ))
        require(bye.headers["from"] == invite.headers["from"])
        require(bye.headers["to"] == taggedTo)
        require(bye.headers["call-id"] == invite.headers["call-id"])
        require(bye.headers["cseq"] == listOf("45 BYE"))
        require(bye.headers["via"] != invite.headers.getValue("via").take(1))
        require(bye.headers["via"] != ack.headers["via"])
        require(bye.headers["content-length"] == listOf("0"))
        require(ack.destination == bye.destination)
        require(ack.headers["route"] == bye.headers["route"])
        require(ack.headers["cseq"] == listOf("42 ACK"))
    }

    @Test
    fun `outgoing BYE falls back to the INVITE service route`() {
        val dialog = requireNotNull(SipDialog.outgoing(invite, answer()))
        val bye = dialog.request(SipMethod.BYE, 43, transport)
        require(bye.headers["route"] == invite.headers["route"])
    }

    @Test
    fun `incoming BYE swaps identities and retains Record-Route order`() {
        val incoming = invite.copy(headersParam = invite.headers + """
            Record-Route: <sip:near-callee.example.com;lr>, <sip:near-caller.example.com;lr>
        """.toSipHeadersMap())
        val dialog = requireNotNull(SipDialog.incoming(incoming, incoming.headers + ("to" to taggedTo)))
        val bye = dialog.request(SipMethod.BYE, 1, transport)
        require(bye.firstLine == "BYE sip:caller@192.0.2.1;transport=udp SIP/2.0")
        require(bye.headers["from"] == taggedTo)
        require(bye.headers["to"] == incoming.headers["from"])
        require(bye.headers["route"] == listOf("<sip:near-callee.example.com;lr>", "<sip:near-caller.example.com;lr>"))
        require(bye.headers["cseq"] == listOf("1 BYE"))
    }

    @Test
    fun `strict routing puts the remote target at the end of Route`() {
        val response = answer("""
            Record-Route: <sip:loose.example.com;lr>, <sip:strict.example.com>
        """.toSipHeadersMap())
        val bye = requireNotNull(SipDialog.outgoing(invite, response)).request(SipMethod.BYE, 43, transport)
        require(bye.destination == "sip:strict.example.com")
        require(bye.headers["route"] == listOf("<sip:loose.example.com;lr>", "<sip:callee@192.0.2.10;transport=udp>"))
    }

    private inner class TerminationFixture {
        private val dialog = requireNotNull(SipDialog.outgoing(invite, answer()))
        private val bye = dialog.request(SipMethod.BYE, 45, transport)
        val cancel = invite.cancelForInvite()
        val writes = mutableListOf<Pair<Long, Int>>()
        val events = mutableListOf<String>()
        var completions = 0
        private var now = 0L
        private val tasks = mutableMapOf<Runnable, Long>()
        private val transactions = SipTerminationTransactions(
            now = { now },
            schedule = { task, delay ->
                tasks[task] = now + delay
                true
            },
            cancel = { task -> tasks.remove(task) },
            log = { message, _ -> events += message },
        )

        fun send(request: SipRequest = bye, udp: Boolean = true, failOn: Int? = null) {
            val dialogId = if (request.method == SipMethod.BYE) dialog.id else null
            transactions.send(request, udp, dialogId, transmit = {
                if (it == failOn) throw IOException("write failed")
                writes += now to it
            }, onComplete = { completions++ })
        }

        fun advanceTo(target: Long) {
            while (true) {
                val next = tasks.minByOrNull { it.value } ?: break
                if (next.value > target) break
                now = next.value
                val task = next.key
                tasks.remove(task)
                task.run()
            }
            now = target
        }

        fun response(code: Int, request: SipRequest = bye, via: List<String> = request.headers.getValue("via")) {
            transactions.response(SipResponse(code, "test",
                request.headers.filterKeys { it in setOf("cseq", "call-id") } + ("via" to via)))
        }

        fun peerBye(remoteTag: String = dialog.id.remoteTag, respond: () -> Unit): Boolean {
            val request = SipRequest(SipMethod.BYE, "sip:caller@example.com", mapOf(
                "call-id" to listOf(dialog.id.callId),
                "cseq" to bye.headers.getValue("cseq"),
                "via" to listOf("SIP/2.0/UDP 192.0.2.10;branch=z9hG4bKpeer"),
                "from" to listOf("<tel:+821000000000>;tag=$remoteTag"),
                "to" to invite.headers.getValue("from"),
            ))
            return transactions.crossingBye(requireNotNull(SipDialogId.fromPeerRequest(request)), respond)
        }
    }

    @Test
    fun `Timer E doubles to T2 for unanswered UDP BYE and CANCEL`() {
        for (method in listOf(SipMethod.BYE, SipMethod.CANCEL)) {
            val fixture = TerminationFixture()
            if (method == SipMethod.BYE) fixture.send() else fixture.send(fixture.cancel)
            fixture.advanceTo(31_999)
            val expected = listOf(0L, 500L, 1500L, 3500L, 7500L, 11500L, 15500L, 19500L, 23500L, 27500L, 31500L)
            assertEquals(expected.mapIndexed { index, time -> time to index }, fixture.writes)
            assertEquals(0, fixture.completions)
        }
    }

    @Test
    fun `crossing BYE responds before completing once and cancels both timers`() {
        val fixture = TerminationFixture()
        fixture.send()
        var replies = 0
        assertFalse(fixture.peerBye(remoteTag = "other") { replies++ })
        assertTrue(fixture.peerBye {
            assertEquals(0, fixture.completions)
            replies++
        })
        assertFalse(fixture.peerBye { replies++ })
        fixture.response(200)
        fixture.advanceTo(64_000)
        assertEquals(1, replies)
        assertEquals(1, fixture.completions)
        assertEquals(listOf(0L to 0), fixture.writes)
        assertTrue(fixture.events.any { "completed by crossing BYE" in it })
    }

    @Test
    fun `Timer F completes once at 32 seconds even with a late response`() {
        val fixture = TerminationFixture()
        fixture.send()
        fixture.advanceTo(31_999)
        assertEquals(0, fixture.completions)
        fixture.advanceTo(32_000)
        fixture.response(200)
        assertFalse(fixture.peerBye { error("transaction already completed") })
        fixture.advanceTo(64_000)
        assertEquals(1, fixture.completions)
        assertEquals(31_500L, fixture.writes.last().first)
        assertEquals(1, fixture.events.count { "timeout (Timer F)" in it })
    }

    @Test
    fun `provisional response switches the next Timer E interval to T2 and final error completes once`() {
        val fixture = TerminationFixture()
        fixture.send()
        fixture.response(180)
        fixture.advanceTo(4_500)
        assertEquals(listOf(0L, 500L, 4_500L), fixture.writes.map { it.first })
        fixture.response(481, via = listOf("SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKwrong"))
        assertEquals(0, fixture.completions)
        fixture.response(481)
        fixture.response(481)
        fixture.advanceTo(32_000)
        assertEquals(1, fixture.completions)
        assertEquals(3, fixture.writes.size)
        assertTrue(fixture.events.any { "response 481" in it })
    }

    @Test
    fun `reliable transport only uses Timer F`() {
        val fixture = TerminationFixture()
        fixture.send(udp = false)
        fixture.advanceTo(32_000)
        assertEquals(listOf(0L to 0), fixture.writes)
        assertEquals(1, fixture.completions)
    }

    @Test
    fun `initial and retry transport errors complete once and are logged`() {
        for (attempt in 0..1) {
            val fixture = TerminationFixture()
            fixture.send(failOn = attempt)
            fixture.advanceTo(32_000)
            assertEquals(attempt, fixture.writes.size)
            assertEquals(1, fixture.completions)
            assertTrue(fixture.events.any { "transport error on attempt ${attempt + 1}" in it })
        }
    }
}
