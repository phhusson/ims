//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AmrNbRtpTest {
    @Test
    fun packs122KbpsFrameBitExactly() {
        val frame = hex("3c ff 81 00 " + "00 ".repeat(27) + "af")
        val payload = AmrNbRtp.pack(frame, 0, octetAligned = false)

        // CMR=7, F=0, FT=7, Q=1, then 244 bits. Discard storage padding (0xf).
        assertArrayEquals(hex("73 ff e0 40 " + "00 ".repeat(27) + "28"), payload)
        frame[frame.lastIndex] = 0xa0.toByte()
        assertArrayEquals(frame, AmrNbRtp.unpack(payload, 0, payload.size, octetAligned = false))
    }

    @Test
    fun packsSidAndNoDataWithTheirOwnFrameLengths() {
        val sid = hex("40 ff 00 00 00 ff") // FT=8, Q=0, 39 bits
        val noData = hex("7c") // FT=15, Q=1, no speech bits
        val output = sid + noData
        assertEquals(6, AmrNbRtp.storageFrameSize(output[0]))
        assertEquals(1, AmrNbRtp.storageFrameSize(output[6]))
        assertEquals(0, AmrNbRtp.storageFrameSize(0x48)) // reserved FT=9

        val sidPayload = AmrNbRtp.pack(output, 0, octetAligned = false)
        assertArrayEquals(hex("74 3f c0 00 00 3f 80"), sidPayload)
        sid[sid.lastIndex] = 0xfe.toByte()
        assertArrayEquals(sid, AmrNbRtp.unpack(sidPayload, 0, sidPayload.size, octetAligned = false))
        assertNull(AmrNbRtp.unpack(sidPayload, 0, sidPayload.size - 1, octetAligned = false))

        val noDataPayload = AmrNbRtp.pack(output, 6, octetAligned = false)
        assertArrayEquals(hex("77 c0"), noDataPayload)
        assertArrayEquals(noData, AmrNbRtp.unpack(noDataPayload, 0, 2, octetAligned = false))
        assertArrayEquals(hex("70 7c"), AmrNbRtp.pack(output, 6, octetAligned = true))
    }

    @Test
    fun packsRtpHeaderInNetworkByteOrder() {
        val payload = hex("77 c0")
        assertArrayEquals(
            hex("80 e1 ff ff 00 01 ff a0 89 ab cd ef 77 c0"),
            AmrNbRtp.packet(payload, 97, true, 65535, 0x1ffa0, 0x89abcdef.toInt()),
        )
        assertArrayEquals(
            hex("80 61 00 00 00 02 00 40 89 ab cd ef 77 c0"),
            AmrNbRtp.packet(payload, 97, false, 65536, 0x20040, 0x89abcdef.toInt()),
        )
    }

    private fun hex(bytes: String): ByteArray =
        bytes.trim().split(' ').map { it.toInt(16).toByte() }.toByteArray()
}
