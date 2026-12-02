//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

// SIP serializes the body verbatim. SDP requires CRLF after every field (RFC 8866).
internal fun String.toSdpBody(): ByteArray =
    trim().lineSequence().joinToString("\r\n", postfix = "\r\n").toByteArray()
