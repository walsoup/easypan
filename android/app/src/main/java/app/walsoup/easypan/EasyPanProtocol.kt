package app.walsoup.easypan

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import java.util.zip.Deflater
import java.util.zip.Inflater
import kotlin.concurrent.withLock

object EasyPanProtocol {
    val SERVICE_UUID: UUID = UUID.fromString("e7a4b210-4c9d-4e3a-9f12-70616e323030")
    /** Default peer preselected in the picker. Ships unset so the picker falls
     *  back to your first bonded device — replace with your own adapter MAC
     *  (`hciconfig`) to preselect yours instead. */
    const val DEFAULT_HOST_MAC = "00:00:00:00:00:00"
    /** Fixed RFCOMM channel the server listens on; used by the direct-channel fallback. */
    const val RFCOMM_CHANNEL = 22

    const val HEADER_SIZE = 8

    const val TYPE_TCP_OPEN: Byte = 0x01
    const val TYPE_TCP_DATA: Byte = 0x02
    const val TYPE_TCP_CLOSE: Byte = 0x03
    const val TYPE_TCP_RESET: Byte = 0x04
    const val TYPE_TCP_ACK_WIN: Byte = 0x05
    const val TYPE_UDP_DATA: Byte = 0x10
    const val TYPE_DNS_REQ: Byte = 0x20
    const val TYPE_DNS_RESP: Byte = 0x21
    const val TYPE_PING: Byte = 0x30
    const val TYPE_PONG: Byte = 0x31

    const val FLAG_ZLIB: Int = 0x01
    const val FLAG_PRIORITY: Int = 0x02

    const val COMPRESS_MIN_BYTES = 256

    data class Frame(
        val type: Byte,
        val flags: Int,
        val streamId: Int,
        val payload: ByteArray
    )

    @Throws(IOException::class)
    fun readFrame(input: DataInputStream): Frame {
        val hdr = ByteArray(HEADER_SIZE)
        input.readFully(hdr)
        val bb = ByteBuffer.wrap(hdr)
        val type = bb.get()
        val flags = bb.get().toInt() and 0xFF
        val streamId = bb.int
        val length = bb.short.toInt() and 0xFFFF

        var payload = if (length > 0) {
            ByteArray(length).also { input.readFully(it) }
        } else {
            ByteArray(0)
        }

        if ((flags and FLAG_ZLIB) != 0 && payload.isNotEmpty()) {
            payload = zlibDecompress(payload)
        }
        return Frame(type, flags, streamId, payload)
    }

    fun zlibCompress(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_SPEED)
        deflater.setInput(data)
        deflater.finish()
        val out = ByteArrayOutputStream(data.size)
        val buf = ByteArray(1024)
        while (!deflater.finished()) {
            val count = deflater.deflate(buf)
            if (count > 0) out.write(buf, 0, count) else break
        }
        deflater.end()
        return out.toByteArray()
    }

    fun zlibDecompress(data: ByteArray): ByteArray {
        val inflater = Inflater()
        inflater.setInput(data)
        val out = ByteArrayOutputStream(data.size * 2)
        val buf = ByteArray(2048)
        try {
            while (!inflater.finished()) {
                val count = inflater.inflate(buf)
                if (count > 0) {
                    out.write(buf, 0, count)
                } else if (inflater.needsInput() || inflater.needsDictionary()) {
                    break
                }
            }
        } finally {
            inflater.end()
        }
        return out.toByteArray()
    }
}

/**
 * 3-tier priority frame writer over Bluetooth RFCOMM.
 * Tier 0 (DNS, control, <=512B WhatsApp/chat/TLS) always preempts Tier 1 and Tier 2 bulk uploads.
 */
class PriorityFrameWriter(private val output: OutputStream) {
    private val queues = arrayOf(
        ConcurrentLinkedQueue<ByteArray>(),
        ConcurrentLinkedQueue<ByteArray>(),
        ConcurrentLinkedQueue<ByteArray>()
    )
    private val lock = ReentrantLock()
    private val cond = lock.newCondition()
    private val closed = AtomicBoolean(false)

    /** Invoked when the blocking Bluetooth write fails; owner must tear the session down. */
    @Volatile
    var onFailure: ((Exception) -> Unit)? = null

    val txBytes = AtomicLong(0)
    val savedBytes = AtomicLong(0)
    private val streamBytes = java.util.concurrent.ConcurrentHashMap<Int, Long>()

    fun enqueue(
        type: Byte,
        streamId: Int,
        payload: ByteArray,
        forcedTier: Int? = null,
        allowCompress: Boolean = false
    ) {
        if (closed.get()) return
        val rawLen = payload.size.toLong()
        var data = payload
        var flags = 0

        if (allowCompress && data.size >= EasyPanProtocol.COMPRESS_MIN_BYTES) {
            val comp = EasyPanProtocol.zlibCompress(data)
            if (comp.size + 16 < (data.size * 85) / 100) {
                savedBytes.addAndGet((data.size - comp.size).toLong())
                data = comp
                flags = flags or EasyPanProtocol.FLAG_ZLIB
            }
        }

        val tier = forcedTier ?: when {
            type == EasyPanProtocol.TYPE_DNS_REQ ||
                type == EasyPanProtocol.TYPE_TCP_OPEN ||
                type == EasyPanProtocol.TYPE_TCP_CLOSE ||
                type == EasyPanProtocol.TYPE_TCP_RESET ||
                type == EasyPanProtocol.TYPE_PING -> 0
            type == EasyPanProtocol.TYPE_TCP_DATA -> {
                val total = (streamBytes[streamId] ?: 0L) + rawLen
                streamBytes[streamId] = total
                if (total <= 32768L) 1 else 2
            }
            type == EasyPanProtocol.TYPE_UDP_DATA -> 1
            else -> 2
        }

        if (tier == 0) {
            flags = flags or EasyPanProtocol.FLAG_PRIORITY
        }

        val frame = ByteArray(EasyPanProtocol.HEADER_SIZE + data.size)
        val bb = ByteBuffer.wrap(frame)
        bb.put(type)
        bb.put(flags.toByte())
        bb.putInt(streamId)
        bb.putShort(data.size.toShort())
        if (data.isNotEmpty()) {
            bb.put(data)
        }

        queues[tier].add(frame)
        lock.withLock { cond.signal() }
    }

    private fun popNext(): ByteArray? {
        for (i in 0..2) {
            val f = queues[i].poll()
            if (f != null) return f
        }
        return null
    }

    fun runLoop() {
        val batch = ByteArrayOutputStream(4096)
        try {
            while (!closed.get()) {
                var frame = popNext()
                if (frame == null) {
                    lock.withLock {
                        while (!closed.get() && queues[0].isEmpty() && queues[1].isEmpty() && queues[2].isEmpty()) {
                            cond.await()
                        }
                    }
                    if (closed.get()) break
                    frame = popNext() ?: continue
                }

                batch.reset()
                batch.write(frame)
                while (batch.size() < 3500) {
                    val nxt = popNext() ?: break
                    batch.write(nxt)
                }
                val bytes = batch.toByteArray()
                output.write(bytes)
                output.flush()
                txBytes.addAndGet(bytes.size.toLong())
            }
        } catch (e: Exception) {
            // A dead writer must not leave the session looking connected while
            // every enqueue is silently dropped.
            try {
                onFailure?.invoke(e)
            } catch (_: Exception) {
            }
        } finally {
            close()
        }
    }

    fun close() {
        if (closed.compareAndSet(false, true)) {
            lock.withLock { cond.signalAll() }
        }
    }
}
