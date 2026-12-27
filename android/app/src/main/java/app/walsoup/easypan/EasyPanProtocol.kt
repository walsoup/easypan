package app.walsoup.easypan

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.util.LinkedHashMap
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import java.util.zip.DataFormatException
import java.util.zip.Deflater
import java.util.zip.Inflater
import kotlin.concurrent.withLock
import kotlin.math.pow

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

    /** Our capabilities, first frame of a session. Old servers ignore it. */
    const val TYPE_HELLO: Byte = 0x40
    const val TYPE_BENCH_START: Byte = 0x60
    const val TYPE_BENCH_DATA: Byte = 0x61
    const val TYPE_BENCH_DONE: Byte = 0x62

    const val BENCH_DIR_DOWN = 1
    const val BENCH_DIR_UP = 2
    const val BENCH_FLAG_NO_FLUSH = 1

    const val CAP_CREDIT: Byte = 0x01
    const val CAP_STREAM_DEFLATE: Byte = 0x02
    const val CAP_APP_SAVER: Byte = 0x20
    const val CAP_RAW_BENCH: Byte = 0x40
    const val CLIENT_CAPS: Byte = 0x43 // CAP_CREDIT | CAP_STREAM_DEFLATE | CAP_RAW_BENCH

    fun clientCaps(appSaver: Boolean): Byte =
        if (appSaver) (CLIENT_CAPS.toInt() or CAP_APP_SAVER.toInt()).toByte() else CLIENT_CAPS

    /**
     * RFCOMM frame size Android negotiates (BTA_JV_DEF_RFC_MTU). Each one rides in
     * one 3-DH5 radio packet. BluetoothSocket.getMaxTransmitPacketSize() is 0 for
     * RFCOMM, so it cannot be queried.
     */
    const val RFCOMM_MTU = 990

    const val FLAG_ZLIB: Int = 0x01
    const val FLAG_PRIORITY: Int = 0x02
    const val FLAG_STREAM_DEFLATE: Int = 0x04

    const val COMPRESS_MIN_BYTES = 256
    const val STREAM_COMPRESS_MIN_BYTES = 32
    const val MAX_TCP_CHUNK = 8192
    const val MAX_STREAM_DEFLATE_INPUT = 32768
    const val MAX_FRAME_PAYLOAD = 65535
    const val MAX_DECOMPRESSED_FRAME = 1_048_576
    const val MAX_STREAM_ENCODERS = 64
    const val MAX_STREAM_DECODERS = 128
    const val MAX_ENCODER_STATE_ENTRIES = 4096

    class StreamCorruptException(
        val streamId: Int,
        message: String,
        cause: Throwable? = null
    ) : Exception(message, cause)

    data class Frame(
        val type: Byte,
        val flags: Int,
        val streamId: Int,
        val payload: ByteArray
    )

    fun isTlsRecord(data: ByteArray): Boolean {
        if (data.size < 5) return false
        val b0 = data[0].toInt() and 0xFF
        val b1 = data[1].toInt() and 0xFF
        val b2 = data[2].toInt() and 0xFF
        return (b0 == 0x16 || b0 == 0x17) && b1 == 0x03 && b2 <= 0x04
    }

    fun hasCompressedMagic(data: ByteArray): Boolean {
        val n = data.size
        if (n < 4) return false
        val b0 = data[0].toInt() and 0xFF
        val b1 = data[1].toInt() and 0xFF
        val b2 = data[2].toInt() and 0xFF
        val b3 = data[3].toInt() and 0xFF
        if (b0 == 0x1F && b1 == 0x8B) return true // gzip
        if (b0 == 0xFF && b1 == 0xD8 && b2 == 0xFF) return true // JPEG
        if (b0 == 0x89 && b1 == 0x50 && b2 == 0x4E && b3 == 0x47) return true // PNG
        if (b0 == 0x50 && b1 == 0x4B && b2 == 0x03 && b3 == 0x04) return true // ZIP
        if (b0 == 0x28 && b1 == 0xB5 && b2 == 0x2F && b3 == 0xFD) return true // Zstd
        if (b0 == 0x4F && b1 == 0x67 && b2 == 0x67 && b3 == 0x53) return true // Ogg
        if (b0 == 0x42 && b1 == 0x5A && b2 == 0x68) return true // BZip2
        if (n >= 6 && b0 == 0xFD && b1 == 0x37 && b2 == 0x7A && b3 == 0x58 &&
            (data[4].toInt() and 0xFF) == 0x5A && (data[5].toInt() and 0xFF) == 0x00
        ) return true // XZ
        if (n >= 8 &&
            (data[4].toInt() and 0xFF) == 0x66 && (data[5].toInt() and 0xFF) == 0x74 &&
            (data[6].toInt() and 0xFF) == 0x79 && (data[7].toInt() and 0xFF) == 0x70
        ) return true // MP4/MOV/HEIF (ftyp)
        if (n >= 12 &&
            b0 == 0x52 && b1 == 0x49 && b2 == 0x46 && b3 == 0x46 &&
            (data[8].toInt() and 0xFF) == 0x57 && (data[9].toInt() and 0xFF) == 0x45 &&
            (data[10].toInt() and 0xFF) == 0x42 && (data[11].toInt() and 0xFF) == 0x50
        ) return true // RIFF....WEBP
        return false
    }

    /** Cheap pre-filter to skip TLS, compressed media, and high-entropy data without touching Deflater. */
    fun looksIncompressible(data: ByteArray): Boolean {
        val n = data.size
        if (n < STREAM_COMPRESS_MIN_BYTES) return true
        if (isTlsRecord(data) || hasCompressedMagic(data)) return true

        var high = 0
        var b0 = 0L
        var b1 = 0L
        var b2 = 0L
        var b3 = 0L
        var sampleLen = 0

        fun scanRange(start: Int, count: Int) {
            val end = start + count
            for (i in start until end) {
                val v = data[i].toInt() and 0xFF
                if (v >= 0x80 || (v < 0x20 && v != 9 && v != 10 && v != 13)) {
                    high++
                }
                when (v ushr 6) {
                    0 -> b0 = b0 or (1L shl (v and 63))
                    1 -> b1 = b1 or (1L shl (v and 63))
                    2 -> b2 = b2 or (1L shl (v and 63))
                    else -> b3 = b3 or (1L shl (v and 63))
                }
            }
            sampleLen += count
        }

        if (n <= 256) {
            scanRange(0, n)
        } else {
            val q = n / 4
            scanRange(q, 64)
            scanRange(2 * q, 64)
            scanRange(3 * q, 64)
            scanRange(n - 64, 64)
        }

        if (high * 4 < sampleLen) return false
        val uniq = java.lang.Long.bitCount(b0) +
            java.lang.Long.bitCount(b1) +
            java.lang.Long.bitCount(b2) +
            java.lang.Long.bitCount(b3)
        val thresh = (256.0 * (1.0 - (255.0 / 256.0).pow(sampleLen.toDouble())) * 0.80).toInt()
        return uniq >= thresh
    }

    internal fun deflateSyncFlush(deflater: Deflater, data: ByteArray): ByteArray {
        deflater.setInput(data)
        val out = ByteArrayOutputStream(minOf(data.size + 16, 4096))
        val buf = ByteArray(2048)
        while (true) {
            val count = deflater.deflate(buf, 0, buf.size, Deflater.SYNC_FLUSH)
            if (count > 0) {
                out.write(buf, 0, count)
            }
            if (count < buf.size && deflater.needsInput()) {
                break
            }
            if (count == 0 && deflater.finished()) {
                break
            }
        }
        val raw = out.toByteArray()
        return if (raw.size >= 4 &&
            raw[raw.size - 4] == 0x00.toByte() &&
            raw[raw.size - 3] == 0x00.toByte() &&
            raw[raw.size - 2] == 0xFF.toByte() &&
            raw[raw.size - 1] == 0xFF.toByte()
        ) {
            raw.copyOf(raw.size - 4)
        } else {
            raw
        }
    }

    @Throws(IOException::class, StreamCorruptException::class)
    fun readFrame(input: DataInputStream, inflaterPool: StreamInflaterPool? = null): Frame {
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

        val hasStreamDeflate = (flags and FLAG_STREAM_DEFLATE) != 0
        val hasZlib = (flags and FLAG_ZLIB) != 0
        if (hasStreamDeflate && hasZlib) {
            inflaterPool?.drop(streamId)
            throw StreamCorruptException(streamId, "conflicting compression flags")
        }
        if (hasStreamDeflate) {
            val pool = inflaterPool ?: throw StreamCorruptException(streamId, "stream deflate pool unavailable")
            payload = pool.decompress(streamId, payload)
        } else if (hasZlib && payload.isNotEmpty()) {
            payload = zlibDecompress(payload, streamId)
        }
        return Frame(type, flags, streamId, payload)
    }

    fun zlibCompress(data: ByteArray): ByteArray {
        // Air is the bottleneck, not the CPU.
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION)
        return try {
            deflater.setInput(data)
            deflater.finish()
            val out = ByteArrayOutputStream(data.size)
            val buf = ByteArray(1024)
            while (!deflater.finished()) {
                val count = deflater.deflate(buf)
                if (count > 0) out.write(buf, 0, count) else break
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    @Throws(StreamCorruptException::class)
    fun zlibDecompress(data: ByteArray, streamId: Int = 0): ByteArray {
        val inflater = Inflater()
        val out = ByteArrayOutputStream(minOf(data.size * 2, 65536))
        val buf = ByteArray(2048)
        var total = 0
        try {
            inflater.setInput(data)
            while (!inflater.finished()) {
                val count = inflater.inflate(buf)
                if (count > 0) {
                    total += count
                    if (total > MAX_DECOMPRESSED_FRAME) {
                        throw StreamCorruptException(streamId, "legacy zlib frame exceeds limit")
                    }
                    out.write(buf, 0, count)
                } else if (inflater.needsInput() || inflater.needsDictionary()) {
                    throw StreamCorruptException(streamId, "truncated or malformed legacy zlib frame")
                } else {
                    throw StreamCorruptException(streamId, "legacy zlib inflate stalled")
                }
            }
            return out.toByteArray()
        } catch (e: DataFormatException) {
            throw StreamCorruptException(streamId, "legacy zlib inflate failed: ${e.message}", e)
        } finally {
            inflater.end()
        }
    }
}

/**
 * Thread-safe per-stream persistent raw-deflate encoder pool.
 *
 * Lock discipline: [poolLock] protects map lookup/insertion/removal; each [Entry]'s
 * monitor serializes native [Deflater.deflate] against [Deflater.end]. The two locks
 * are never nested, preventing deadlock and native use-after-end races.
 */
class StreamDeflaterPool(
    private val maxEncoders: Int = EasyPanProtocol.MAX_STREAM_ENCODERS
) {
    data class Encoded(val data: ByteArray, val flag: Int)

    private class Entry {
        var deflater: Deflater? = null
        var bypassPermanent: Boolean = false
        var skipRemaining: Int = 0
        var skipBackoff: Int = 0
        var closed: Boolean = false
    }

    private val poolLock = Any()
    private val entries = LinkedHashMap<Int, Entry>(32, 0.75f, true)
    private var activeDeflaters = 0
    private var poolClosed = false

    fun encode(streamId: Int, data: ByteArray): Encoded? {
        val n = data.size
        if (n < EasyPanProtocol.STREAM_COMPRESS_MIN_BYTES || n > EasyPanProtocol.MAX_STREAM_DEFLATE_INPUT) {
            return null
        }

        val entry = synchronized(poolLock) {
            if (poolClosed) return null
            var e = entries[streamId]
            if (e == null) {
                if (entries.size >= EasyPanProtocol.MAX_ENCODER_STATE_ENTRIES) {
                    val it = entries.entries.iterator()
                    while (it.hasNext() && entries.size >= EasyPanProtocol.MAX_ENCODER_STATE_ENTRIES) {
                        val candidate = it.next().value
                        if (candidate.deflater == null) {
                            it.remove()
                        }
                    }
                }
                e = Entry()
                entries[streamId] = e
            }
            e
        }

        var releaseSlot = false
        val result: Encoded? = synchronized(entry) {
            if (entry.closed) return@synchronized null

            if (EasyPanProtocol.isTlsRecord(data)) {
                entry.bypassPermanent = true
                if (entry.deflater != null) {
                    entry.deflater?.end()
                    entry.deflater = null
                    releaseSlot = true
                }
                return@synchronized null
            }
            if (entry.bypassPermanent) return@synchronized null
            if (entry.skipRemaining > 0) {
                entry.skipRemaining--
                return@synchronized null
            }
            if (EasyPanProtocol.hasCompressedMagic(data) || EasyPanProtocol.looksIncompressible(data)) {
                return@synchronized null
            }

            val existing = entry.deflater
            if (existing == null) {
                val reserved = synchronized(poolLock) {
                    if (poolClosed || activeDeflaters >= maxEncoders) {
                        false
                    } else {
                        activeDeflaters++
                        true
                    }
                }
                if (!reserved) {
                    // Cap reached: fall back to stateless per-frame zlib (0 persistent memory).
                    if (n >= EasyPanProtocol.COMPRESS_MIN_BYTES) {
                        val comp = EasyPanProtocol.zlibCompress(data)
                        if (comp.size + 16 < (n * 85) / 100 && comp.size <= EasyPanProtocol.MAX_FRAME_PAYLOAD) {
                            return@synchronized Encoded(comp, EasyPanProtocol.FLAG_ZLIB)
                        }
                    }
                    return@synchronized null
                }

                val fresh = Deflater(Deflater.DEFAULT_COMPRESSION, true)
                val out = try {
                    EasyPanProtocol.deflateSyncFlush(fresh, data)
                } catch (e: Exception) {
                    fresh.end()
                    releaseSlot = true
                    return@synchronized null
                }
                val reject = out.isEmpty() || out.size > EasyPanProtocol.MAX_FRAME_PAYLOAD ||
                    (n >= EasyPanProtocol.COMPRESS_MIN_BYTES && out.size >= n) ||
                    (n < EasyPanProtocol.COMPRESS_MIN_BYTES && out.size >= n + 8)
                if (reject) {
                    fresh.end()
                    releaseSlot = true
                    entry.skipBackoff = minOf(maxOf(entry.skipBackoff * 2, 4), 64)
                    entry.skipRemaining = entry.skipBackoff
                    return@synchronized null
                }
                entry.deflater = fresh
                entry.skipBackoff = 0
                return@synchronized Encoded(out, EasyPanProtocol.FLAG_STREAM_DEFLATE)
            }

            val out = EasyPanProtocol.deflateSyncFlush(existing, data)
            if (out.isEmpty() || out.size > EasyPanProtocol.MAX_FRAME_PAYLOAD) {
                existing.end()
                entry.deflater = null
                entry.bypassPermanent = true
                releaseSlot = true
                return@synchronized null
            }
            if (n >= EasyPanProtocol.COMPRESS_MIN_BYTES && out.size >= n) {
                entry.skipBackoff = minOf(maxOf(entry.skipBackoff * 2, 4), 64)
                entry.skipRemaining = entry.skipBackoff
            } else if (out.size * 10 < n * 9) {
                entry.skipBackoff = 0
            }
            Encoded(out, EasyPanProtocol.FLAG_STREAM_DEFLATE)
        }

        if (releaseSlot) {
            synchronized(poolLock) {
                if (activeDeflaters > 0) activeDeflaters--
            }
        }
        return result
    }

    fun drop(streamId: Int) {
        val entry = synchronized(poolLock) { entries.remove(streamId) } ?: return
        var hadDeflater = false
        synchronized(entry) {
            if (!entry.closed) {
                entry.closed = true
                if (entry.deflater != null) {
                    entry.deflater?.end()
                    entry.deflater = null
                    hadDeflater = true
                }
            }
        }
        if (hadDeflater) {
            synchronized(poolLock) {
                if (activeDeflaters > 0) activeDeflaters--
            }
        }
    }

    fun closeAll() {
        val all = synchronized(poolLock) {
            poolClosed = true
            val list = entries.values.toList()
            entries.clear()
            activeDeflaters = 0
            list
        }
        for (entry in all) {
            synchronized(entry) {
                if (!entry.closed) {
                    entry.closed = true
                    entry.deflater?.end()
                    entry.deflater = null
                }
            }
        }
    }
}

/**
 * Thread-safe per-stream persistent raw-deflate decoder pool.
 *
 * Serializes native [Inflater.inflate] against [Inflater.end] per stream so
 * concurrent stream resets, idle cleanup, and session shutdown cannot crash JNI.
 */
class StreamInflaterPool(
    private val maxDecoders: Int = EasyPanProtocol.MAX_STREAM_DECODERS
) {
    private class Entry(var inflater: Inflater?) {
        var closed: Boolean = false
    }

    private val poolLock = Any()
    private val entries = HashMap<Int, Entry>()
    private var poolClosed = false

    @Throws(EasyPanProtocol.StreamCorruptException::class)
    fun decompress(streamId: Int, payload: ByteArray): ByteArray {
        if (payload.isEmpty()) {
            drop(streamId)
            throw EasyPanProtocol.StreamCorruptException(streamId, "empty stream deflate payload")
        }
        val entry = synchronized(poolLock) {
            if (poolClosed) {
                throw EasyPanProtocol.StreamCorruptException(streamId, "decoder pool closed")
            }
            var e = entries[streamId]
            if (e == null) {
                if (entries.size >= maxDecoders) {
                    throw EasyPanProtocol.StreamCorruptException(streamId, "too many active stream decoders")
                }
                e = Entry(Inflater(true))
                entries[streamId] = e
            }
            e
        }

        try {
            return synchronized(entry) {
                val inflater = entry.inflater
                if (entry.closed || inflater == null) {
                    throw EasyPanProtocol.StreamCorruptException(streamId, "stream decoder closed")
                }
                val full = ByteArray(payload.size + 4)
                System.arraycopy(payload, 0, full, 0, payload.size)
                full[payload.size] = 0x00
                full[payload.size + 1] = 0x00
                full[payload.size + 2] = 0xFF.toByte()
                full[payload.size + 3] = 0xFF.toByte()

                inflater.setInput(full)
                val out = ByteArrayOutputStream(minOf(payload.size * 2, 65536))
                val buf = ByteArray(2048)
                var total = 0
                while (true) {
                    val count = inflater.inflate(buf)
                    if (count > 0) {
                        total += count
                        if (total > EasyPanProtocol.MAX_DECOMPRESSED_FRAME) {
                            throw EasyPanProtocol.StreamCorruptException(streamId, "decompressed frame exceeds limit")
                        }
                        out.write(buf, 0, count)
                    } else if (inflater.finished() || inflater.needsDictionary()) {
                        throw EasyPanProtocol.StreamCorruptException(streamId, "malformed stream deflate block")
                    } else if (inflater.needsInput()) {
                        break
                    } else {
                        throw EasyPanProtocol.StreamCorruptException(streamId, "stream inflate stalled")
                    }
                }
                if (inflater.remaining != 0) {
                    throw EasyPanProtocol.StreamCorruptException(streamId, "unconsumed trailing bytes in stream deflate")
                }
                out.toByteArray()
            }
        } catch (e: EasyPanProtocol.StreamCorruptException) {
            drop(streamId)
            throw e
        } catch (e: DataFormatException) {
            drop(streamId)
            throw EasyPanProtocol.StreamCorruptException(streamId, "stream inflate failed: ${e.message}", e)
        }
    }

    fun drop(streamId: Int) {
        val entry = synchronized(poolLock) { entries.remove(streamId) } ?: return
        synchronized(entry) {
            if (!entry.closed) {
                entry.closed = true
                entry.inflater?.end()
                entry.inflater = null
            }
        }
    }

    fun closeAll() {
        val all = synchronized(poolLock) {
            poolClosed = true
            val list = entries.values.toList()
            entries.clear()
            list
        }
        for (entry in all) {
            synchronized(entry) {
                if (!entry.closed) {
                    entry.closed = true
                    entry.inflater?.end()
                    entry.inflater = null
                }
            }
        }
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
    private val spaceCond = lock.newCondition()
    private val closed = AtomicBoolean(false)

    /**
     * flush() may wait until the Bluetooth stack has taken the write. That keeps data in our
     * priority queue, but could leave gaps on the air. The raw benchmark turns it off to compare.
     */
    @Volatile
    var flushWrites = true
    private val queuedFrames = java.util.concurrent.atomic.AtomicInteger(0)

    /** Invoked when the blocking Bluetooth write fails; owner must tear the session down. */
    @Volatile
    var onFailure: ((Exception) -> Unit)? = null

    val txBytes = AtomicLong(0)
    val savedBytes = AtomicLong(0)
    private val streamBytes = java.util.concurrent.ConcurrentHashMap<Int, Long>()
    private val encoders = StreamDeflaterPool()

    @Volatile
    private var streamDeflateEnabled = false

    fun enableStreamDeflate() {
        streamDeflateEnabled = true
    }

    fun dropStream(streamId: Int) {
        encoders.drop(streamId)
        streamBytes.remove(streamId)
    }

    fun waitForQueueSpace(maxFrames: Int) {
        if (closed.get() || queuedFrames.get() < maxFrames) return
        lock.withLock {
            while (!closed.get() && queuedFrames.get() >= maxFrames) {
                spaceCond.await()
            }
        }
    }

    private fun enqueueEncoded(
        type: Byte,
        streamId: Int,
        wireData: ByteArray,
        rawLen: Long,
        baseFlags: Int,
        forcedTier: Int?
    ) {
        if (closed.get()) return
        require(wireData.size <= EasyPanProtocol.MAX_FRAME_PAYLOAD) {
            "Frame payload ${wireData.size} exceeds ${EasyPanProtocol.MAX_FRAME_PAYLOAD}"
        }
        var flags = baseFlags
        val tier = forcedTier ?: when {
            type == EasyPanProtocol.TYPE_DNS_REQ ||
                type == EasyPanProtocol.TYPE_TCP_OPEN ||
                type == EasyPanProtocol.TYPE_TCP_RESET ||
                type == EasyPanProtocol.TYPE_TCP_ACK_WIN ||
                type == EasyPanProtocol.TYPE_HELLO ||
                type == EasyPanProtocol.TYPE_BENCH_START ||
                type == EasyPanProtocol.TYPE_BENCH_DONE ||
                type == EasyPanProtocol.TYPE_PONG ||
                type == EasyPanProtocol.TYPE_PING -> 0
            // Behind the stream's own data: jumping the queue cut off its tail.
            type == EasyPanProtocol.TYPE_TCP_CLOSE ->
                if ((streamBytes.remove(streamId) ?: 0L) <= 32768L) 1 else 2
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

        val frame = ByteArray(EasyPanProtocol.HEADER_SIZE + wireData.size)
        val bb = ByteBuffer.wrap(frame)
        bb.put(type)
        bb.put(flags.toByte())
        bb.putInt(streamId)
        bb.putShort(wireData.size.toShort())
        if (wireData.isNotEmpty()) {
            bb.put(wireData)
        }

        queues[tier].add(frame)
        queuedFrames.incrementAndGet()
        lock.withLock { cond.signal() }

        if (type == EasyPanProtocol.TYPE_TCP_CLOSE) {
            encoders.drop(streamId)
        } else if (type == EasyPanProtocol.TYPE_TCP_RESET) {
            encoders.drop(streamId)
            streamBytes.remove(streamId)
        }
    }

    fun enqueue(
        type: Byte,
        streamId: Int,
        payload: ByteArray,
        forcedTier: Int? = null,
        allowCompress: Boolean = false
    ) {
        if (closed.get()) return

        if (allowCompress && type == EasyPanProtocol.TYPE_TCP_DATA) {
            var offset = 0
            while (offset < payload.size) {
                val end = minOf(offset + EasyPanProtocol.MAX_STREAM_DEFLATE_INPUT, payload.size)
                val chunk = if (offset == 0 && end == payload.size) payload else payload.copyOfRange(offset, end)
                offset = end

                if (streamDeflateEnabled) {
                    val encoded = encoders.encode(streamId, chunk)
                    if (encoded != null) {
                        val saved = chunk.size - encoded.data.size
                        if (saved > 0) savedBytes.addAndGet(saved.toLong())
                        enqueueEncoded(type, streamId, encoded.data, chunk.size.toLong(), encoded.flag, forcedTier)
                        continue
                    }
                } else if (chunk.size >= EasyPanProtocol.COMPRESS_MIN_BYTES && !EasyPanProtocol.looksIncompressible(chunk)) {
                    val comp = EasyPanProtocol.zlibCompress(chunk)
                    if (comp.size + 16 < (chunk.size * 85) / 100 && comp.size <= EasyPanProtocol.MAX_FRAME_PAYLOAD) {
                        savedBytes.addAndGet((chunk.size - comp.size).toLong())
                        enqueueEncoded(type, streamId, comp, chunk.size.toLong(), EasyPanProtocol.FLAG_ZLIB, forcedTier)
                        continue
                    }
                }

                // Uncompressed fallback: split large chunks so urgent frames can cut in and never exceed 65535.
                var rawOff = 0
                while (rawOff < chunk.size) {
                    val rawEnd = minOf(rawOff + EasyPanProtocol.MAX_TCP_CHUNK, chunk.size)
                    val part = if (rawOff == 0 && rawEnd == chunk.size) chunk else chunk.copyOfRange(rawOff, rawEnd)
                    rawOff = rawEnd
                    enqueueEncoded(type, streamId, part, part.size.toLong(), 0, forcedTier)
                }
            }
            return
        }

        if (type == EasyPanProtocol.TYPE_TCP_DATA && payload.size > EasyPanProtocol.MAX_FRAME_PAYLOAD) {
            var rawOff = 0
            while (rawOff < payload.size) {
                val rawEnd = minOf(rawOff + EasyPanProtocol.MAX_TCP_CHUNK, payload.size)
                val part = payload.copyOfRange(rawOff, rawEnd)
                rawOff = rawEnd
                enqueueEncoded(type, streamId, part, part.size.toLong(), 0, forcedTier)
            }
            return
        }

        enqueueEncoded(type, streamId, payload, payload.size.toLong(), 0, forcedTier)
    }

    private fun popNext(): ByteArray? {
        for (i in 0..2) {
            val f = queues[i].poll()
            if (f != null) {
                val rem = queuedFrames.decrementAndGet()
                if (rem <= 8) {
                    lock.withLock { spaceCond.signalAll() }
                }
                return f
            }
        }
        return null
    }

    fun runLoop() {
        // Frames are a byte stream to RFCOMM, so a write may end mid-frame. While
        // busy, send whole packets only and keep the remainder for the next write.
        val batchBytes = 4 * EasyPanProtocol.RFCOMM_MTU
        var buf = ByteArray(batchBytes + 2048)
        var len = 0
        try {
            while (!closed.get()) {
                while (len < batchBytes) {
                    val frame = popNext() ?: break
                    if (len + frame.size > buf.size) buf = buf.copyOf(len + frame.size)
                    System.arraycopy(frame, 0, buf, len, frame.size)
                    len += frame.size
                }
                if (len == 0) {
                    lock.withLock {
                        while (!closed.get() && queues[0].isEmpty() && queues[1].isEmpty() && queues[2].isEmpty()) {
                            cond.await()
                        }
                    }
                    continue
                }
                val size = if (len >= batchBytes) len - len % EasyPanProtocol.RFCOMM_MTU else len
                output.write(buf, 0, size)
                if (flushWrites) output.flush()
                System.arraycopy(buf, size, buf, 0, len - size)
                len -= size
                txBytes.addAndGet(size.toLong())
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
            encoders.closeAll()
            streamBytes.clear()
            lock.withLock {
                cond.signalAll()
                spaceCond.signalAll()
            }
        }
    }
}
