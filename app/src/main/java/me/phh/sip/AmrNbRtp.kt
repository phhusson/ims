//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

import java.nio.ByteBuffer

/** Single-frame AMR-NB RTP payloads and MediaCodec storage frames (RFC 4867). */
internal object AmrNbRtp {
    const val NO_DATA = 15
    const val RTP_HEADER_BYTES = 12
    private const val CMR = 7
    private val speechBits = intArrayOf(95, 103, 118, 134, 148, 159, 204, 244, 39)

    fun frameType(header: Byte): Int = (header.toInt() shr 3) and 0xf

    private fun bitCount(ft: Int): Int = if (ft == NO_DATA) 0 else speechBits.getOrElse(ft) { -1 }

    fun storageFrameSize(header: Byte): Int {
        val bits = bitCount(frameType(header))
        return if (bits < 0) 0 else 1 + (bits + 7) / 8
    }

    fun pack(frame: ByteArray, offset: Int, octetAligned: Boolean): ByteArray {
        val ft = frameType(frame[offset])
        val quality = (frame[offset].toInt() shr 2) and 1
        val bits = bitCount(ft)
        val speechOffset = if (octetAligned) 16 else 10
        val payload = ByteArray((speechOffset + bits + 7) / 8)
        if (octetAligned) {
            payload[0] = (CMR shl 4).toByte()
            payload[1] = ((ft shl 3) or (quality shl 2)).toByte()
        } else {
            payload[0] = ((CMR shl 4) or (ft shr 1)).toByte()
            payload[1] = (((ft and 1) shl 7) or (quality shl 6)).toByte()
        }
        copyBits(frame, (offset + 1) * 8, payload, speechOffset, bits)
        return payload
    }

    fun unpack(payload: ByteArray, offset: Int, length: Int, octetAligned: Boolean): ByteArray? {
        if (length < 2) return null
        val first = payload[offset].toInt() and 0xff
        val second = payload[offset + 1].toInt() and 0xff
        val speechOffset = if (octetAligned) 16 else 10
        val toc = if (octetAligned) second shr 2 else ((first and 0xf) shl 2) or (second shr 6)
        if ((toc and 0x20) != 0) return null // Multiple ToC entries are unsupported.
        val ft = (toc shr 1) and 0xf
        val bits = bitCount(ft)
        if (bits < 0 || length < (speechOffset + bits + 7) / 8) return null
        val frame = ByteArray(1 + (bits + 7) / 8)
        frame[0] = ((ft shl 3) or ((toc and 1) shl 2)).toByte()
        copyBits(payload, offset * 8 + speechOffset, frame, 8, bits)
        return frame
    }

    fun packet(
        payload: ByteArray, payloadType: Int, marker: Boolean, sequence: Int, timestamp: Int, ssrc: Int,
    ): ByteArray {
        val markerBit = if (marker) 0x80 else 0
        return ByteBuffer.allocate(RTP_HEADER_BYTES + payload.size)
            .put(0x80.toByte())
            .put((markerBit or payloadType).toByte())
            .putShort(sequence.toShort())
            .putInt(timestamp)
            .putInt(ssrc)
            .put(payload)
            .array()
    }

    private fun copyBits(source: ByteArray, from: Int, target: ByteArray, to: Int, count: Int) {
        for (index in 0 until count) {
            val src = from + index
            val dst = to + index
            val bit = (source[src / 8].toInt() shr (7 - src % 8)) and 1
            target[dst / 8] = (target[dst / 8].toInt() or (bit shl (7 - dst % 8))).toByte()
        }
    }
}
