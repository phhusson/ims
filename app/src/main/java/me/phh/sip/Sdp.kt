//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

import java.net.InetAddress
import java.net.UnknownHostException

// SIP serializes the body verbatim. SDP requires CRLF after every field (RFC 8866).
internal fun String.toSdpBody(): ByteArray =
    trim().lineSequence().joinToString("\r\n", postfix = "\r\n").toByteArray()

internal data class AudioSdp(
    val address: InetAddress,
    val port: Int,
    val payloads: List<Int>,
    val attributes: List<String>,
) {
    fun payloadsFor(codec: String): List<Int> = payloads.filter { payload ->
        attributes.any { it.equals("rtpmap:$payload $codec", ignoreCase = true) ||
            it.equals("rtpmap:$payload $codec/1", ignoreCase = true) }
    }

    private fun formatParameters(payload: Int): Map<String, String> =
        attributes.firstOrNull { it.startsWith("fmtp:$payload ") }
            ?.substringAfter(' ')?.split(';')?.map { it.trim() }
            ?.associate { it.substringBefore('=').trim().lowercase() to it.substringAfter('=', "").trim() }
            .orEmpty()

    fun supportsAmr(payload: Int): Boolean {
        if (payload !in payloadsFor("AMR/8000")) return false
        val params = formatParameters(payload)
        return (params["octet-align"] ?: "0") in listOf("0", "1") &&
            (params["crc"] ?: "0") == "0" && (params["robust-sorting"] ?: "0") == "0" &&
            "interleaving" !in params &&
            (params["mode-set"]?.split(',')?.any { it.trim() == "7" } ?: true)
    }

    fun octetAligned(payload: Int): Boolean = formatParameters(payload)["octet-align"] == "1"

    fun amrAnswerFmtp(payload: Int): String {
        val offer = formatParameters(payload)
        val answer = listOfNotNull(
            "mode-set=${offer["mode-set"] ?: "7"}",
            "octet-align=${offer["octet-align"] ?: "0"}",
            offer["crc"]?.let { "crc=$it" },
            offer["robust-sorting"]?.let { "robust-sorting=$it" },
            "max-red=0",
        )
        return "fmtp:$payload ${answer.joinToString(";")}"
    }
}

internal fun ByteArray.parseAudioSdp(): AudioSdp? {
    val lines = toString(Charsets.UTF_8).lineSequence().map(String::trim).toList()
    val mediaIndex = lines.indexOfFirst { it.startsWith("m=") }
    if (mediaIndex < 0) return null
    val media = lines[mediaIndex].removePrefix("m=").split(Regex("\\s+"))
    if (media.size < 4 || media[0] != "audio" || media[2] != "RTP/AVP") return null
    val mediaLines = lines.drop(mediaIndex + 1)
    if (mediaLines.any { it.startsWith("m=") }) return null
    val connection = (mediaLines.firstOrNull { it.startsWith("c=") }
        ?: lines.take(mediaIndex).firstOrNull { it.startsWith("c=") })
        ?.split(Regex("\\s+"))?.getOrNull(2) ?: return null
    val port = media[1].toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
    val address = try {
        InetAddress.getByName(connection)
    } catch (_: UnknownHostException) {
        return null
    }
    return AudioSdp(address, port, media.drop(3).mapNotNull {
        it.toIntOrNull()?.takeIf { payload -> payload in 0..127 }
    }, (lines.take(mediaIndex) + mediaLines).filter { it.startsWith("a=") }.map { it.substring(2) })
}
