//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

internal fun SipHeadersMap.dialogTag(header: String): String? =
    get(header)?.firstOrNull()?.substringAfterLast('>')?.split(';')
        ?.firstOrNull { it.substringBefore('=').trim().equals("tag", ignoreCase = true) }
        ?.substringAfter('=', "")?.trim()

internal data class SipDialogId(val callId: String, val localTag: String, val remoteTag: String) {
    companion object {
        fun fromPeerRequest(request: SipRequest): SipDialogId? =
            fromHeaders(request.headers, "to", "from")

        fun fromHeaders(headers: SipHeadersMap, local: String, remote: String): SipDialogId? {
            return SipDialogId(
                headers["call-id"]?.firstOrNull() ?: return null,
                headers.dialogTag(local)?.takeIf { it.isNotEmpty() } ?: return null,
                headers.dialogTag(remote)?.takeIf { it.isNotEmpty() } ?: return null,
            )
        }
    }
}

private val routeValue = Regex("""(?:<[^>]*>|"(?:\\.|[^"\\])*"|[^,<"])+""")
private fun List<SipHeader>.routeValues() =
    flatMap { line -> routeValue.findAll(line).map { it.value.trim() }.filter { it.isNotEmpty() }.toList() }

private fun SipHeader.nameAddressUri(): String =
    if ('<' in this) substringAfter('<').substringBefore('>').trim() else trim()

internal class SipDialog private constructor(
    val id: SipDialogId,
    private val target: String,
    private val routeSet: List<SipHeader>,
    private val identities: SipHeadersMap,
) {
    fun request(method: SipMethod, cseq: Int, transportHeaders: SipHeadersMap): SipRequest {
        val firstRoute = routeSet.firstOrNull()?.nameAddressUri()
        val strict = firstRoute != null &&
            firstRoute.substringBefore('?').split(';').drop(1).none {
                it.substringBefore('=').equals("lr", ignoreCase = true)
            }
        val destination = if (strict) checkNotNull(firstRoute) else target
        val routes = if (strict) routeSet.drop(1) + "<$target>" else routeSet
        val headers = transportHeaders.filterKeys {
            it in setOf("via", "max-forwards", "security-verify", "authorization", "proxy-authorization",
                "require", "proxy-require")
        }
        return SipRequest(
            method,
            destination,
            headers + identities + mapOf(
                "route" to routes,
                "cseq" to listOf("$cseq $method"),
            ),
        )
    }

    companion object {
        fun outgoing(invite: SipRequest, answer: SipResponse): SipDialog? =
            create(
                invite.headers + ("to" to answer.headers["to"].orEmpty()),
                answer.headers, "from", "to",
                answer.headers["record-route"].orEmpty().routeValues().asReversed(),
                invite.headers["route"].orEmpty().routeValues(),
                invite.destination,
            )

        fun incoming(invite: SipRequest, responseHeaders: SipHeadersMap): SipDialog? =
            create(
                responseHeaders, invite.headers, "to", "from",
                invite.headers["record-route"].orEmpty().routeValues(),
            )

        private fun create(
            identities: SipHeadersMap,
            peer: SipHeadersMap,
            local: String,
            remote: String,
            routes: List<SipHeader>,
            fallbackRoutes: List<SipHeader> = emptyList(),
            fallbackTarget: String? = null,
        ): SipDialog? {
            val id = SipDialogId.fromHeaders(identities, local, remote) ?: return null
            val target = peer["contact"]?.firstOrNull()?.nameAddressUri() ?: fallbackTarget ?: return null
            return SipDialog(
                id, target, routes.ifEmpty { fallbackRoutes },
                mapOf("from" to identities.getValue(local), "to" to identities.getValue(remote),
                    "call-id" to listOf(id.callId)),
            )
        }
    }
}
