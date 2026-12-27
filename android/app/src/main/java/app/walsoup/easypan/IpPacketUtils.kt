package app.walsoup.easypan

import java.nio.ByteBuffer

object IpPacketUtils {
    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    fun ipToBytes(ip: Int): ByteArray = byteArrayOf(
        ((ip ushr 24) and 0xFF).toByte(),
        ((ip ushr 16) and 0xFF).toByte(),
        ((ip ushr 8) and 0xFF).toByte(),
        (ip and 0xFF).toByte()
    )

    fun bytesToIp(b: ByteArray, offset: Int = 0): Int =
        ((b[offset].toInt() and 0xFF) shl 24) or
            ((b[offset + 1].toInt() and 0xFF) shl 16) or
            ((b[offset + 2].toInt() and 0xFF) shl 8) or
            (b[offset + 3].toInt() and 0xFF)

    fun ipChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun transportChecksum(
        srcIp: Int,
        dstIp: Int,
        protocol: Int,
        packet: ByteArray,
        transportOffset: Int,
        transportLen: Int
    ): Int {
        var sum = 0L
        sum += (srcIp ushr 16) and 0xFFFF
        sum += srcIp and 0xFFFF
        sum += (dstIp ushr 16) and 0xFFFF
        sum += dstIp and 0xFFFF
        sum += protocol and 0xFF
        sum += transportLen and 0xFFFF

        var i = transportOffset
        val end = transportOffset + transportLen
        while (i + 1 < end) {
            val word = ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (packet[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun buildTcpPacket(
        srcIp: Int,
        dstIp: Int,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        window: Int = 65535,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLen: Int = payload.size
    ): ByteArray {
        val ipHeaderLen = 20
        val tcpHeaderLen = 20
        val totalLen = ipHeaderLen + tcpHeaderLen + payloadLen
        val pkt = ByteArray(totalLen)
        val bb = ByteBuffer.wrap(pkt)

        // IPv4 Header
        bb.put(0x45.toByte())
        bb.put(0x00.toByte())
        bb.putShort(totalLen.toShort())
        bb.putShort(0) // ID
        bb.putShort(0x4000.toShort()) // DF
        bb.put(64.toByte()) // TTL
        bb.put(PROTO_TCP.toByte())
        bb.putShort(0) // checksum placeholder
        bb.putInt(srcIp)
        bb.putInt(dstIp)

        // TCP Header
        bb.putShort(srcPort.toShort())
        bb.putShort(dstPort.toShort())
        bb.putInt(seqNum.toInt())
        bb.putInt(ackNum.toInt())
        bb.put(((tcpHeaderLen / 4) shl 4).toByte())
        bb.put((flags and 0xFF).toByte())
        bb.putShort(window.toShort())
        bb.putShort(0) // checksum placeholder
        bb.putShort(0) // urgent pointer

        if (payloadLen > 0) {
            System.arraycopy(payload, payloadOffset, pkt, ipHeaderLen + tcpHeaderLen, payloadLen)
        }

        val ipSum = ipChecksum(pkt, 0, ipHeaderLen)
        pkt[10] = ((ipSum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipSum and 0xFF).toByte()

        val tcpSum = transportChecksum(srcIp, dstIp, PROTO_TCP, pkt, ipHeaderLen, tcpHeaderLen + payloadLen)
        pkt[ipHeaderLen + 16] = ((tcpSum ushr 8) and 0xFF).toByte()
        pkt[ipHeaderLen + 17] = (tcpSum and 0xFF).toByte()

        return pkt
    }

    /** ICMP "port unreachable" for a UDP packet, so its sender gives up at once (RFC 792). */
    fun buildPortUnreachable(packet: ByteArray, ipHeaderLen: Int): ByteArray {
        val quoted = ipHeaderLen + 8 // The offending IP header plus its UDP header.
        val pkt = ByteArray(20 + 8 + quoted)
        val bb = ByteBuffer.wrap(pkt)
        bb.put(0x45.toByte()).put(0).putShort(pkt.size.toShort())
        bb.putInt(0) // ID, flags
        bb.put(64.toByte()).put(PROTO_ICMP.toByte()).putShort(0)
        bb.put(packet, 16, 4).put(packet, 12, 4) // Reply from the destination to the source.
        bb.put(3).put(3).putShort(0).putInt(0) // Destination unreachable, port unreachable.
        bb.put(packet, 0, quoted)
        bb.putShort(10, ipChecksum(pkt, 0, 20).toShort())
        bb.putShort(22, ipChecksum(pkt, 20, pkt.size - 20).toShort())
        return pkt
    }

    fun buildUdpPacket(
        srcIp: Int,
        dstIp: Int,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val udpLen = udpHeaderLen + payload.size
        val totalLen = ipHeaderLen + udpLen
        val pkt = ByteArray(totalLen)
        val bb = ByteBuffer.wrap(pkt)

        // IPv4 Header
        bb.put(0x45.toByte())
        bb.put(0x00.toByte())
        bb.putShort(totalLen.toShort())
        bb.putShort(0)
        bb.putShort(0x4000.toShort())
        bb.put(64.toByte())
        bb.put(PROTO_UDP.toByte())
        bb.putShort(0)
        bb.putInt(srcIp)
        bb.putInt(dstIp)

        // UDP Header
        bb.putShort(srcPort.toShort())
        bb.putShort(dstPort.toShort())
        bb.putShort(udpLen.toShort())
        bb.putShort(0)

        System.arraycopy(payload, 0, pkt, ipHeaderLen + udpHeaderLen, payload.size)

        val ipSum = ipChecksum(pkt, 0, ipHeaderLen)
        pkt[10] = ((ipSum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipSum and 0xFF).toByte()

        var udpSum = transportChecksum(srcIp, dstIp, PROTO_UDP, pkt, ipHeaderLen, udpLen)
        if (udpSum == 0) udpSum = 0xFFFF
        pkt[ipHeaderLen + 6] = ((udpSum ushr 8) and 0xFF).toByte()
        pkt[ipHeaderLen + 7] = (udpSum and 0xFF).toByte()

        return pkt
    }
}
