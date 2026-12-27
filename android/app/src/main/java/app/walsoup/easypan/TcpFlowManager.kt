package app.walsoup.easypan

import java.nio.ByteBuffer
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

/**
 * Non-blocking Split-TCP (Performance Enhancing Proxy) flow manager on Android.
 *
 * Terminates TCP locally against the Android kernel over the TUN interface with
 * per-flow non-blocking receive-window pacing:
 *  - SYN-ACK happens in <1ms locally (zero Bluetooth RTT for 3-way handshake)
 *  - Zero TCP headers or ACKs over Bluetooth RFCOMM
 *  - Non-blocking per-flow send queue respects Android's TCP receive window
 *    without EVER blocking the Bluetooth reader thread (zero head-of-line stalls).
 */
class TcpFlowManager(
    private val sendFrame: (type: Byte, streamId: Int, payload: ByteArray, allowCompress: Boolean) -> Unit,
    private val writeTun: (ByteArray) -> Unit,
    private val onRxStreamDone: (streamId: Int) -> Unit = {},
    private val onStreamResetOrClosed: (streamId: Int) -> Unit = {}
) {
    companion object {
        private const val MAX_SEGMENT_SIZE = 1360
        private const val MAX_IN_FLIGHT = 49152
        private const val MAX_PENDING_BYTES = 1_048_576
        /** Report consumption this often; well under the server's 512KB stream window. */
        private const val CREDIT_STEP = 65_536
        private const val IDLE_TIMEOUT_MS = 300_000L
    }

    data class FlowKey(val srcIp: Int, val srcPort: Int, val dstIp: Int, val dstPort: Int)

    class PendingChunk(val data: ByteArray, var offset: Int = 0)

    class TcpFlow(
        val id: Int,
        val key: FlowKey,
        var clientNextSeq: Long,
        var serverNextSeq: Long,
        var clientAckedSeq: Long,
        var clientWindow: Int = 65535,
        val pendingOut: ArrayDeque<PendingChunk> = ArrayDeque(),
        var pendingBytes: Int = 0,
        var unreportedBytes: Int = 0,
        var remoteFinPending: Boolean = false,
        var remoteFinSent: Boolean = false,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis(),
        @Volatile var localClosed: Boolean = false
    )

    private val nextStreamId = AtomicInteger(1)
    private val flowsByKey = ConcurrentHashMap<FlowKey, TcpFlow>()
    private val flowsById = ConcurrentHashMap<Int, TcpFlow>()

    val activeCount: Int
        get() = flowsById.size

    fun hasFlow(streamId: Int): Boolean = flowsById.containsKey(streamId)

    fun handleTunTcpPacket(
        packet: ByteArray,
        ipHeaderLen: Int,
        totalLen: Int,
        srcIp: Int,
        dstIp: Int
    ) {
        if (totalLen < ipHeaderLen + 20) return
        val bb = ByteBuffer.wrap(packet, ipHeaderLen, totalLen - ipHeaderLen)
        val srcPort = bb.short.toInt() and 0xFFFF
        val dstPort = bb.short.toInt() and 0xFFFF
        val seq = bb.int.toLong() and 0xFFFFFFFFL
        val ack = bb.int.toLong() and 0xFFFFFFFFL
        val dataOffset = ((bb.get().toInt() ushr 4) and 0x0F) * 4
        val flags = bb.get().toInt() and 0xFF
        val win = bb.short.toInt() and 0xFFFF

        val payloadOffset = ipHeaderLen + dataOffset
        if (payloadOffset > totalLen) return
        val payloadLen = totalLen - payloadOffset

        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)
        val isSyn = (flags and IpPacketUtils.TCP_SYN) != 0
        val isAck = (flags and IpPacketUtils.TCP_ACK) != 0
        val isFin = (flags and IpPacketUtils.TCP_FIN) != 0
        val isRst = (flags and IpPacketUtils.TCP_RST) != 0

        if (isRst) {
            val existing = flowsByKey.remove(key)
            if (existing != null) {
                flowsById.remove(existing.id)
                synchronized(existing) {
                    existing.localClosed = true
                    existing.pendingOut.clear()
                }
                sendFrame(EasyPanProtocol.TYPE_TCP_RESET, existing.id, ByteArray(0), false)
                onStreamResetOrClosed(existing.id)
            }
            return
        }

        if (isSyn && !isAck) {
            var flow = flowsByKey[key]
            if (flow != null) {
                val synAck = IpPacketUtils.buildTcpPacket(
                    srcIp = dstIp,
                    dstIp = srcIp,
                    srcPort = dstPort,
                    dstPort = srcPort,
                    seqNum = (flow.serverNextSeq - 1L) and 0xFFFFFFFFL,
                    ackNum = flow.clientNextSeq,
                    flags = IpPacketUtils.TCP_SYN or IpPacketUtils.TCP_ACK
                )
                writeTun(synAck)
                return
            }

            val id = nextStreamId.getAndIncrement()
            val serverIsn = Random.nextInt().toLong() and 0xFFFFFFFFL
            val clientNext = (seq + 1L) and 0xFFFFFFFFL
            val serverNext = (serverIsn + 1L) and 0xFFFFFFFFL
            flow = TcpFlow(
                id = id,
                key = key,
                clientNextSeq = clientNext,
                serverNextSeq = serverNext,
                clientAckedSeq = serverNext,
                clientWindow = if (win > 0) win else 65535
            )
            flowsByKey[key] = flow
            flowsById[id] = flow

            val openPayload = ByteArray(6)
            val ob = ByteBuffer.wrap(openPayload)
            ob.putInt(dstIp)
            ob.putShort(dstPort.toShort())
            sendFrame(EasyPanProtocol.TYPE_TCP_OPEN, id, openPayload, false)

            val synAck = IpPacketUtils.buildTcpPacket(
                srcIp = dstIp,
                dstIp = srcIp,
                srcPort = dstPort,
                dstPort = srcPort,
                seqNum = serverIsn,
                ackNum = clientNext,
                flags = IpPacketUtils.TCP_SYN or IpPacketUtils.TCP_ACK
            )
            writeTun(synAck)
            return
        }

        val flow = flowsByKey[key]
        if (flow == null) {
            if (!isFin) {
                val rst = IpPacketUtils.buildTcpPacket(
                    srcIp = dstIp,
                    dstIp = srcIp,
                    srcPort = dstPort,
                    dstPort = srcPort,
                    seqNum = ack,
                    ackNum = (seq + payloadLen.toLong()) and 0xFFFFFFFFL,
                    flags = IpPacketUtils.TCP_RST or IpPacketUtils.TCP_ACK
                )
                writeTun(rst)
            }
            return
        }

        synchronized(flow) {
            flow.lastActiveMs = System.currentTimeMillis()
            if (isAck) {
                val ackAdvance = (ack - flow.clientAckedSeq).toInt()
                if (ackAdvance > 0) {
                    flow.clientAckedSeq = ack
                }
                flow.clientWindow = win
                flushFlowLocked(flow)
            }

            if (payloadLen > 0) {
                val delta = (seq - flow.clientNextSeq).toInt()
                if (delta == 0) {
                    val data = packet.copyOfRange(payloadOffset, payloadOffset + payloadLen)
                    flow.clientNextSeq = (flow.clientNextSeq + payloadLen.toLong()) and 0xFFFFFFFFL
                    sendFrame(EasyPanProtocol.TYPE_TCP_DATA, flow.id, data, true)
                } else if (delta < 0 && (delta + payloadLen) > 0) {
                    val skip = -delta
                    val newLen = payloadLen - skip
                    val data = packet.copyOfRange(payloadOffset + skip, payloadOffset + payloadLen)
                    flow.clientNextSeq = (flow.clientNextSeq + newLen.toLong()) and 0xFFFFFFFFL
                    sendFrame(EasyPanProtocol.TYPE_TCP_DATA, flow.id, data, true)
                }
                val ackPkt = IpPacketUtils.buildTcpPacket(
                    srcIp = dstIp,
                    dstIp = srcIp,
                    srcPort = dstPort,
                    dstPort = srcPort,
                    seqNum = flow.serverNextSeq,
                    ackNum = flow.clientNextSeq,
                    flags = IpPacketUtils.TCP_ACK
                )
                writeTun(ackPkt)
            }

            if (isFin) {
                if (!flow.localClosed) {
                    flow.localClosed = true
                    flow.clientNextSeq = (flow.clientNextSeq + 1L) and 0xFFFFFFFFL
                    val ackPkt = IpPacketUtils.buildTcpPacket(
                        srcIp = dstIp,
                        dstIp = srcIp,
                        srcPort = dstPort,
                        dstPort = srcPort,
                        seqNum = flow.serverNextSeq,
                        ackNum = flow.clientNextSeq,
                        flags = IpPacketUtils.TCP_ACK
                    )
                    writeTun(ackPkt)
                    sendFrame(EasyPanProtocol.TYPE_TCP_CLOSE, flow.id, ByteArray(0), false)
                }
                if (flow.remoteFinSent) {
                    flowsByKey.remove(key)
                    flowsById.remove(flow.id)
                    onStreamResetOrClosed(flow.id)
                }
            }
        }
    }

    /**
     * Non-blocking: enqueues remote bytes and immediately flushes whatever fits
     * in Android's current TCP receive window. Never blocks the Bluetooth RX thread.
     * Returns false when the flow does not exist or was reset due to buffer overflow.
     */
    fun handleRemoteData(streamId: Int, data: ByteArray): Boolean {
        if (data.isEmpty()) return flowsById.containsKey(streamId)
        val flow = flowsById[streamId] ?: return false
        synchronized(flow) {
            flow.lastActiveMs = System.currentTimeMillis()
            flow.pendingOut.addLast(PendingChunk(data, 0))
            flow.pendingBytes += data.size
            if (flow.pendingBytes > MAX_PENDING_BYTES) {
                // The local app stopped reading; buffering forever would OOM the
                // service and stall the shared Bluetooth reader. Reset just this flow.
                flowsByKey.remove(flow.key)
                flowsById.remove(streamId)
                flow.pendingOut.clear()
                flow.pendingBytes = 0
                val rst = IpPacketUtils.buildTcpPacket(
                    srcIp = flow.key.dstIp,
                    dstIp = flow.key.srcIp,
                    srcPort = flow.key.dstPort,
                    dstPort = flow.key.srcPort,
                    seqNum = flow.serverNextSeq,
                    ackNum = flow.clientNextSeq,
                    flags = IpPacketUtils.TCP_RST or IpPacketUtils.TCP_ACK
                )
                writeTun(rst)
                sendFrame(EasyPanProtocol.TYPE_TCP_RESET, streamId, ByteArray(0), false)
                onStreamResetOrClosed(streamId)
                return false
            }
            flushFlowLocked(flow)
            return true
        }
    }

    private fun flushFlowLocked(flow: TcpFlow) {
        val allowed = minOf(flow.clientWindow, MAX_IN_FLIGHT)
        while (flow.pendingOut.isNotEmpty()) {
            val inFlight = (flow.serverNextSeq - flow.clientAckedSeq).toInt().coerceAtLeast(0)
            val avail = allowed - inFlight
            if (avail <= 0) break

            val head = flow.pendingOut.peekFirst() ?: break
            val remaining = head.data.size - head.offset
            val chunk = minOf(MAX_SEGMENT_SIZE, remaining, avail)
            if (chunk <= 0) break

            val isLastOfChunk = (head.offset + chunk) >= head.data.size
            val flags = if (isLastOfChunk && flow.pendingOut.size == 1) {
                IpPacketUtils.TCP_PSH or IpPacketUtils.TCP_ACK
            } else {
                IpPacketUtils.TCP_ACK
            }

            val pkt = IpPacketUtils.buildTcpPacket(
                srcIp = flow.key.dstIp,
                dstIp = flow.key.srcIp,
                srcPort = flow.key.dstPort,
                dstPort = flow.key.srcPort,
                seqNum = flow.serverNextSeq,
                ackNum = flow.clientNextSeq,
                flags = flags,
                payload = head.data,
                payloadOffset = head.offset,
                payloadLen = chunk
            )
            flow.serverNextSeq = (flow.serverNextSeq + chunk.toLong()) and 0xFFFFFFFFL
            writeTun(pkt)
            flow.pendingBytes -= chunk
            flow.unreportedBytes += chunk

            head.offset += chunk
            if (head.offset >= head.data.size) {
                flow.pendingOut.pollFirst()
            }
        }

        if (flow.unreportedBytes >= CREDIT_STEP) {
            val credit = ByteBuffer.allocate(4).putInt(flow.unreportedBytes).array()
            flow.unreportedBytes = 0
            sendFrame(EasyPanProtocol.TYPE_TCP_ACK_WIN, flow.id, credit, false)
        }

        if (flow.pendingOut.isEmpty() && flow.remoteFinPending && !flow.remoteFinSent) {
            flow.remoteFinSent = true
            val fin = IpPacketUtils.buildTcpPacket(
                srcIp = flow.key.dstIp,
                dstIp = flow.key.srcIp,
                srcPort = flow.key.dstPort,
                dstPort = flow.key.srcPort,
                seqNum = flow.serverNextSeq,
                ackNum = flow.clientNextSeq,
                flags = IpPacketUtils.TCP_FIN or IpPacketUtils.TCP_ACK
            )
            flow.serverNextSeq = (flow.serverNextSeq + 1L) and 0xFFFFFFFFL
            writeTun(fin)
            if (flow.localClosed) {
                flowsByKey.remove(flow.key)
                flowsById.remove(flow.id)
                onStreamResetOrClosed(flow.id)
            }
        }
    }

    fun handleRemoteClose(streamId: Int, reset: Boolean) {
        val flow = flowsById[streamId]
        if (flow == null) {
            if (reset) onStreamResetOrClosed(streamId) else onRxStreamDone(streamId)
            return
        }
        synchronized(flow) {
            if (reset) {
                flowsByKey.remove(flow.key)
                flowsById.remove(streamId)
                flow.pendingOut.clear()
                val rst = IpPacketUtils.buildTcpPacket(
                    srcIp = flow.key.dstIp,
                    dstIp = flow.key.srcIp,
                    srcPort = flow.key.dstPort,
                    dstPort = flow.key.srcPort,
                    seqNum = flow.serverNextSeq,
                    ackNum = flow.clientNextSeq,
                    flags = IpPacketUtils.TCP_RST or IpPacketUtils.TCP_ACK
                )
                writeTun(rst)
                onStreamResetOrClosed(streamId)
            } else {
                flow.remoteFinPending = true
                onRxStreamDone(streamId)
                flushFlowLocked(flow)
            }
        }
    }

    fun cleanupIdle() {
        val now = System.currentTimeMillis()
        for ((id, flow) in flowsById) {
            if (now - flow.lastActiveMs <= IDLE_TIMEOUT_MS) continue
            val expired = synchronized(flow) {
                if (now - flow.lastActiveMs > IDLE_TIMEOUT_MS && flowsById.remove(id, flow)) {
                    flowsByKey.remove(flow.key, flow)
                    flow.localClosed = true
                    flow.pendingOut.clear()
                    true
                } else {
                    false
                }
            }
            if (expired) {
                sendFrame(EasyPanProtocol.TYPE_TCP_CLOSE, id, ByteArray(0), false)
                onStreamResetOrClosed(id)
            }
        }
    }

    fun clearAll() {
        flowsByKey.clear()
        flowsById.clear()
    }
}
