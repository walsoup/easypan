package app.walsoup.easypan

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import java.net.SocketTimeoutException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import androidx.compose.ui.graphics.toArgb
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class EasyPanStats(
    val running: Boolean = false,
    val connected: Boolean = false,
    val statusText: String = "Disconnected",
    val hostName: String = "",
    val rttMs: Long = -1,
    val activeStreams: Int = 0,
    val dnsHits: Long = 0,
    val txBytes: Long = 0,
    val rxBytes: Long = 0,
    val savedBytes: Long = 0,
    val logs: List<String> = emptyList()
)

object EasyPanState {
    private val _stats = MutableStateFlow(EasyPanStats())
    val stats: StateFlow<EasyPanStats> = _stats
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun update(block: (EasyPanStats) -> EasyPanStats) {
        _stats.value = block(_stats.value)
    }

    fun log(msg: String) {
        val line = "[${timeFmt.format(Date())}] $msg"
        _stats.value = _stats.value.let { cur ->
            val next = (cur.logs + line).takeLast(40)
            cur.copy(logs = next)
        }
    }

    fun clearLogs() {
        _stats.value = _stats.value.copy(logs = emptyList())
    }
}

class EasyPanVpnService : VpnService() {
    companion object {
        const val ACTION_START = "app.walsoup.easypan.START"
        const val ACTION_STOP = "app.walsoup.easypan.STOP"
        const val EXTRA_HOST_MAC = "host_mac"
        const val EXTRA_HOST_NAME = "host_name"

        private const val CHANNEL_ID = "easypan_tunnel"
        private const val NOTIF_ID = 2001

        /** No PONG for this long means the RFCOMM link is half-dead: force a reconnect. */
        private const val WATCHDOG_TIMEOUT_MS = 20_000L
        private const val PING_ACTIVE_MS = 1_500L
        private const val PING_IDLE_MS = 5_000L

        /** One RFCOMM connect() may block this long before we kill it and try the next fallback. */
        private const val CONNECT_TIMEOUT_MS = 5_000L

        const val VPN_CLIENT_IP = "10.200.0.2"
        const val VPN_MTU = 1420
        private const val VPN_DNS_IP = "10.200.0.1"
        private const val QUIC_PORT = 443
        private val VPN_CLIENT_IP_INT = (10 shl 24) or (200 shl 16) or 2
        private val VPN_DNS_IP_INT = (10 shl 24) or (200 shl 16) or 1
    }

    private val running = AtomicBoolean(false)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var btSocket: BluetoothSocket? = null
    private var workerThread: Thread? = null
    private var hostMac: String = EasyPanProtocol.DEFAULT_HOST_MAC
    private var hostName: String = "laptop"

    private val tunWriteLock = Any()
    private val lastTrafficMs = AtomicLong(0L)
    private val rxBytes = AtomicLong(0L)
    private val dnsOriginalServer = ConcurrentHashMap<Int, Int>()

    // Live session handles read by the single TUN reader thread (see runReconnectLoop).
    @Volatile
    private var currentTcpMgr: TcpFlowManager? = null

    @Volatile
    private var currentWriter: PriorityFrameWriter? = null
    private var tunReaderThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                hostMac = intent?.getStringExtra(EXTRA_HOST_MAC) ?: EasyPanProtocol.DEFAULT_HOST_MAC
                hostName = intent?.getStringExtra(EXTRA_HOST_NAME) ?: hostMac
                startTunnel()
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopTunnel()
        stopSelf()
        super.onRevoke()
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val ch = NotificationChannel(
            CHANNEL_ID,
            "EasyPan Tunnel",
            NotificationManager.IMPORTANCE_LOW
        )
        nm.createNotificationChannel(ch)
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, EasyPanVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("EasyPan")
            .setContentText(text)
            .setColor(EasyPanBlue.toArgb())
            .setSmallIcon(R.drawable.ic_pan2_notif)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "Disconnect", stopIntent).build())
            .setOngoing(true)
            .build()
    }

    @Volatile
    private var lastNotifText: String? = null

    private fun updateNotification(text: String) {
        if (text == lastNotifText) return
        lastNotifText = text
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    private fun startTunnel() {
        if (!running.compareAndSet(false, true)) return

        lastNotifText = null
        ensureNotificationChannel()
        val notif = buildNotification("Connecting to $hostName...")
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }

        val tun = try {
            Builder()
                .setSession("EasyPan")
                .addAddress(VPN_CLIENT_IP, 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(VPN_DNS_IP)
                .setMtu(VPN_MTU)
                .setMetered(false)
                .apply {
                    try {
                        addDisallowedApplication(packageName)
                    } catch (_: Exception) {
                    }
                }
                .establish()
        } catch (e: Exception) {
            EasyPanState.log("VPN establish failed: ${e.message}")
            null
        }

        if (tun == null) {
            running.set(false)
            EasyPanState.update { it.copy(running = false, connected = false, statusText = "VPN permission failed") }
            stopSelf()
            return
        }

        vpnInterface = tun
        EasyPanState.update {
            it.copy(
                running = true,
                connected = false,
                hostName = hostName,
                statusText = "Connecting to $hostName..."
            )
        }
        EasyPanState.log("VPN TUN up ($VPN_CLIENT_IP, MTU $VPN_MTU). Connecting Bluetooth...")

        workerThread = Thread({ runReconnectLoop(tun) }, "easypan-main").apply { start() }
    }

    private fun stopTunnel() {
        running.set(false)
        currentTcpMgr = null
        currentWriter = null
        try {
            btSocket?.close()
        } catch (_: Exception) {
        }
        btSocket = null
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        workerThread?.interrupt()
        workerThread = null
        EasyPanState.update {
            it.copy(
                running = false,
                connected = false,
                statusText = "Disconnected",
                rttMs = -1,
                activeStreams = 0
            )
        }
        EasyPanState.log("Disconnected.")
    }

    @SuppressLint("MissingPermission")
    private fun connectRfcomm(): BluetoothSocket {
        val btMgr = getSystemService(BluetoothManager::class.java)
        val adapter: BluetoothAdapter = btMgr.adapter
            ?: throw IllegalStateException("Bluetooth adapter unavailable")
        if (!adapter.isEnabled) {
            throw IllegalStateException("Bluetooth is turned off")
        }
        // An active inquiry steals baseband slots and makes connect() fail with
        // "read failed, socket might closed" — always cancel discovery first.
        try {
            if (adapter.isDiscovering) adapter.cancelDiscovery()
        } catch (_: Exception) {
        }
        val device = adapter.getRemoteDevice(hostMac)
        val errors = mutableListOf<String>()

        // Attempts 1-2: SDP-based secure then insecure socket. Every failed
        // socket is closed: a leaked half-open socket can complete a stale
        // connection later, and the server would kill the good session for it.
        val factories = listOf(
            "secure" to { device.createRfcommSocketToServiceRecord(EasyPanProtocol.SERVICE_UUID) },
            "insecure" to { device.createInsecureRfcommSocketToServiceRecord(EasyPanProtocol.SERVICE_UUID) },
        )
        for ((name, make) in factories) {
            var s: BluetoothSocket? = null
            val attemptStart = SystemClock.elapsedRealtime()
            try {
                s = make()
                val err = connectWithTimeout(s, CONNECT_TIMEOUT_MS)
                if (err != null) throw err
                val took = SystemClock.elapsedRealtime() - attemptStart
                if (errors.isNotEmpty()) {
                    EasyPanState.log("RFCOMM $name fallback worked after ${took}ms.")
                } else {
                    EasyPanState.log("RFCOMM $name connected in ${took}ms.")
                }
                return s
            } catch (e: Exception) {
                val took = SystemClock.elapsedRealtime() - attemptStart
                errors += "$name: ${e.message}"
                EasyPanState.log("RFCOMM $name failed after ${took}ms (${e.message}), trying next...")
                try {
                    s?.close()
                } catch (_: Exception) {
                }
            }
        }
        // Attempt 3: direct-channel socket bypassing SDP entirely. This is the
        // well-known workaround for stacks stuck returning "read failed" on
        // ServiceRecord lookups; the server always listens on this channel.
        var s: BluetoothSocket? = null
        val directStart = SystemClock.elapsedRealtime()
        try {
            val m = device.javaClass.getMethod("createRfcommSocket", Int::class.javaPrimitiveType)
            s = m.invoke(device, EasyPanProtocol.RFCOMM_CHANNEL) as BluetoothSocket
            val err = connectWithTimeout(s, CONNECT_TIMEOUT_MS)
            if (err != null) throw err
            val took = SystemClock.elapsedRealtime() - directStart
            EasyPanState.log("RFCOMM direct-channel fallback worked after ${took}ms.")
            return s
        } catch (e: Exception) {
            errors += "ch${EasyPanProtocol.RFCOMM_CHANNEL}: ${(e.cause ?: e).message}"
            try {
                s?.close()
            } catch (_: Exception) {
            }
        }
        throw IllegalStateException("RFCOMM connect failed (${errors.joinToString("; ")})")
    }

    /**
     * connect() with a timeout (returns null on success). BluetoothSocket has
     * no timeout API and can block 10-20s on a cold link; racing it on a worker
     * thread and closing the socket on timeout keeps one stuck attempt from
     * eating the whole fallback chain. Join gives us the happens-before edge
     * for [failure], and the socket is always closed on the way out.
     */
    private fun connectWithTimeout(sock: BluetoothSocket, timeoutMs: Long): Exception? {
        var failure: Exception? = null
        val t = Thread({
            try {
                sock.connect()
            } catch (e: Exception) {
                failure = e
            }
        }, "easypan-connect")
        t.isDaemon = true
        t.start()
        t.join(timeoutMs)
        if (t.isAlive) {
            try {
                sock.close()
            } catch (_: Exception) {
            }
            t.join(1000)
            return SocketTimeoutException("connect timed out after ${timeoutMs}ms")
        }
        return failure
    }

    private fun runReconnectLoop(tun: ParcelFileDescriptor) {
        // One TUN reader for the whole tunnel lifetime. Creating a new reader per
        // Bluetooth session left the old thread blocked in read() on the same fd,
        // where it stole and blackholed a packet after every reconnect.
        val tunIn = FileInputStream(tun.fileDescriptor)
        val tunOut = FileOutputStream(tun.fileDescriptor)
        val writeTun: (ByteArray) -> Unit = { pkt ->
            synchronized(tunWriteLock) {
                try {
                    tunOut.write(pkt)
                } catch (_: Exception) {
                }
            }
        }
        startTunReader(tunIn, writeTun)

        var backoffMs = 1000L
        while (running.get()) {
            try {
                EasyPanState.update { it.copy(connected = false, statusText = "Connecting to $hostName...") }
                updateNotification("Connecting to $hostName...")

                val sock = connectRfcomm()
                btSocket = sock
                backoffMs = 1000L

                EasyPanState.log("RFCOMM connected to $hostName!")
                EasyPanState.update { it.copy(connected = true, statusText = "Connected") }
                updateNotification("Connected to $hostName")

                runSession(sock, writeTun)
                // Session dropped: give both Bluetooth stacks a beat to tear the
                // old RFCOMM channel down before reconnecting, or the next
                // connect() grabs a dead channel ("read failed") or a
                // dead-on-arrival socket that dies with 0 bytes.
                if (!running.get()) break
                if (!EasyPanPrefs.autoReconnect(this)) {
                    EasyPanState.log("Link dropped and auto-reconnect is off; stopping.")
                    stopTunnel()
                    stopSelf()
                    break
                }
                try {
                    Thread.sleep(600)
                } catch (_: InterruptedException) {
                    break
                }
            } catch (e: Exception) {
                if (!running.get()) break
                if (!EasyPanPrefs.autoReconnect(this)) {
                    EasyPanState.log("Link error and auto-reconnect is off; stopping.")
                    stopTunnel()
                    stopSelf()
                    break
                }
                EasyPanState.log("Link error: ${e.message ?: "disconnected"}. Retrying in ${backoffMs / 1000}s...")
                EasyPanState.update { it.copy(connected = false, statusText = "Reconnecting...", rttMs = -1) }
                updateNotification("Reconnecting to $hostName...")
                try {
                    btSocket?.close()
                } catch (_: Exception) {
                }
                btSocket = null
                try {
                    Thread.sleep(backoffMs)
                } catch (_: InterruptedException) {
                    break
                }
                backoffMs = minOf(backoffMs * 2, 5000L)
            }
        }
    }

    /** Single lifetime TUN reader: dispatches to whichever Bluetooth session is live. */
    private fun startTunReader(tunIn: FileInputStream, writeTun: (ByteArray) -> Unit) {
        tunReaderThread = Thread({
            val buf = ByteArray(4096)
            try {
                while (running.get()) {
                    val len = tunIn.read(buf)
                    if (len < 0) {
                        EasyPanState.log("TUN EOF (len=$len)")
                        break
                    }
                    if (len == 0) {
                        Thread.sleep(2)
                        continue
                    }
                    if (len < 20) continue
                    val version = (buf[0].toInt() ushr 4) and 0x0F
                    if (version != 4) continue // IPv4 only

                    val ihl = (buf[0].toInt() and 0x0F) * 4
                    if (ihl < 20 || len < ihl) continue
                    val proto = buf[9].toInt() and 0xFF
                    val srcIp = IpPacketUtils.bytesToIp(buf, 12)
                    val dstIp = IpPacketUtils.bytesToIp(buf, 16)

                    when (proto) {
                        IpPacketUtils.PROTO_TCP -> {
                            // No live session: drop; the kernel retransmits and the
                            // retransmit lands in the next session.
                            currentTcpMgr?.handleTunTcpPacket(buf, ihl, len, srcIp, dstIp)
                        }
                        IpPacketUtils.PROTO_UDP -> {
                            val writer = currentWriter
                            if (writer != null && len >= ihl + 8) {
                                val srcPort = ((buf[ihl].toInt() and 0xFF) shl 8) or (buf[ihl + 1].toInt() and 0xFF)
                                val dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)
                                val payloadOffset = ihl + 8
                                val payloadLen = len - payloadOffset
                                if (payloadLen > 0) {
                                    if (dstPort == QUIC_PORT &&
                                        (EasyPanPrefs.avoidQuic(this) || EasyPanPrefs.appSaver(this))
                                    ) {
                                        // QUIC skips split TCP: its ACKs and retransmits all cross
                                        // Bluetooth. Refused, apps fall back to TCP right away.
                                        writeTun(IpPacketUtils.buildPortUnreachable(buf, ihl))
                                        continue
                                    }
                                    lastTrafficMs.set(System.currentTimeMillis())
                                    if (dstPort == 53) {
                                        dnsOriginalServer[srcPort] = dstIp
                                        val p = ByteArray(2 + payloadLen)
                                        p[0] = ((srcPort ushr 8) and 0xFF).toByte()
                                        p[1] = (srcPort and 0xFF).toByte()
                                        System.arraycopy(buf, payloadOffset, p, 2, payloadLen)
                                        writer.enqueue(EasyPanProtocol.TYPE_DNS_REQ, 0, p, forcedTier = 0)
                                    } else {
                                        val p = ByteArray(8 + payloadLen)
                                        val bb = ByteBuffer.wrap(p)
                                        bb.putInt(dstIp)
                                        bb.putShort(dstPort.toShort())
                                        bb.putShort(srcPort.toShort())
                                        System.arraycopy(buf, payloadOffset, p, 8, payloadLen)
                                        writer.enqueue(EasyPanProtocol.TYPE_UDP_DATA, 0, p)
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                if (running.get()) {
                    EasyPanState.log("TUN reader error: ${e.javaClass.simpleName}: ${e.message}")
                }
            } finally {
                // The TUN is the tunnel: if its reader dies, nothing can reach the
                // phone's apps. Tear down instead of looking connected forever.
                if (running.get()) {
                    EasyPanState.log("TUN reader died; stopping tunnel.")
                    stopTunnel()
                    stopSelf()
                }
            }
        }, "easypan-tun-rx").apply { start() }
    }

    private fun runSession(sock: BluetoothSocket, writeTun: (ByteArray) -> Unit) {
        // 64KB buffer drains Android's Bluetooth LocalSocket in bulk instead of
        // two unbuffered syscalls per frame, preventing RFCOMM credit-window stalls.
        val btIn = DataInputStream(BufferedInputStream(sock.inputStream, 65536))
        val writer = PriorityFrameWriter(sock.outputStream)
        val inflaterPool = StreamInflaterPool()
        val sessionAlive = AtomicBoolean(true)
        val benchActive = AtomicBoolean(false)
        val lastPongMs = AtomicLong(System.currentTimeMillis())
        var benchThread: Thread? = null

        // Raw link benchmark RX state (only mutated on this reader thread).
        var benchDownId = 0
        var benchDownBytes = 0L
        var benchDownFrames = 0
        var benchDownFirstNs = 0L

        try {
            EasyPanState.log(
                "BT socket ready (type=${sock.connectionType}, " +
                    "maxTx=${sock.maxTransmitPacketSize}, maxRx=${sock.maxReceivePacketSize})"
            )
        } catch (_: Exception) {
        }

        fun killSession(reason: String) {
            if (sessionAlive.compareAndSet(true, false)) {
                EasyPanState.log(reason)
                writer.close()
                try {
                    sock.close()
                } catch (_: Exception) {
                }
            }
        }
        writer.onFailure = { e ->
            killSession("Bluetooth writer failed (${e.message}); forcing reconnect.")
        }
        currentWriter = writer

        val tcpMgr = TcpFlowManager(
            sendFrame = { type, streamId, payload, allowCompress ->
                lastTrafficMs.set(System.currentTimeMillis())
                writer.enqueue(type, streamId, payload, allowCompress = allowCompress)
            },
            writeTun = writeTun,
            onRxStreamDone = { streamId ->
                inflaterPool.drop(streamId)
            },
            onStreamResetOrClosed = { streamId ->
                writer.dropStream(streamId)
                inflaterPool.drop(streamId)
            }
        )

        // Must precede the first TCP_OPEN: advertise credit pacing and streaming deflate.
        // Old servers ignore unknown capability bits and never reply with TYPE_HELLO.
        var sentAppSaver = EasyPanPrefs.appSaver(this)
        writer.enqueue(EasyPanProtocol.TYPE_HELLO, 0, byteArrayOf(EasyPanProtocol.clientCaps(sentAppSaver)))
        val writerThread = Thread({ writer.runLoop() }, "easypan-bt-tx").apply { start() }

        currentTcpMgr = tcpMgr

        // Adaptive anti-sniff keepalive + liveness watchdog + stats publisher.
        // BluetoothSocket has no read timeout, so the watchdog is what rescues a
        // half-dead link: no PONG within WATCHDOG_TIMEOUT_MS closes the socket,
        // which unblocks the reader thread and triggers the reconnect loop.
        val pingThread = Thread({
            var lastPingMs = 0L
            while (running.get() && sessionAlive.get()) {
                try {
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                }
                val now = System.currentTimeMillis()
                if (!benchActive.get() && now - lastPongMs.get() > WATCHDOG_TIMEOUT_MS) {
                    killSession(
                        "Watchdog: no PONG for ${(now - lastPongMs.get()) / 1000}s; " +
                            "link looks dead, forcing reconnect."
                    )
                    break
                }
                if (!benchActive.get()) {
                    val activeRecently = (now - lastTrafficMs.get()) < 15_000L
                    val interval = if (activeRecently) PING_ACTIVE_MS else PING_IDLE_MS
                    if (now - lastPingMs >= interval) {
                        lastPingMs = now
                        val p = ByteBuffer.allocate(8).putLong(now).array()
                        writer.enqueue(EasyPanProtocol.TYPE_PING, 0, p, forcedTier = 0)
                    }
                }
                val appSaver = EasyPanPrefs.appSaver(this)
                if (appSaver != sentAppSaver) {
                    // Another HELLO flips it live; no reconnect needed.
                    sentAppSaver = appSaver
                    writer.enqueue(EasyPanProtocol.TYPE_HELLO, 0, byteArrayOf(EasyPanProtocol.clientCaps(appSaver)))
                }
                tcpMgr.cleanupIdle()
                EasyPanState.update {
                    it.copy(
                        activeStreams = tcpMgr.activeCount,
                        txBytes = writer.txBytes.get(),
                        rxBytes = rxBytes.get(),
                        savedBytes = writer.savedBytes.get()
                    )
                }
            }
        }, "easypan-ping").apply { start() }

        // Current thread: Read frames from Bluetooth RFCOMM -> inject into TUN
        try {
            while (running.get() && sessionAlive.get()) {
                val frame = try {
                    EasyPanProtocol.readFrame(btIn, inflaterPool)
                } catch (e: EasyPanProtocol.StreamCorruptException) {
                    // Late data for a flow we closed, whose decoder is gone. Not corruption.
                    if (!tcpMgr.hasFlow(e.streamId)) continue
                    EasyPanState.log("Corrupt compressed frame on stream ${e.streamId} (${e.message}); resetting stream.")
                    inflaterPool.drop(e.streamId)
                    writer.dropStream(e.streamId)
                    if (e.streamId != 0) {
                        tcpMgr.handleRemoteClose(e.streamId, reset = true)
                        writer.enqueue(EasyPanProtocol.TYPE_TCP_RESET, e.streamId, ByteArray(0), forcedTier = 0)
                    }
                    continue
                }
                rxBytes.addAndGet((EasyPanProtocol.HEADER_SIZE + frame.payload.size).toLong())
                when (frame.type) {
                    EasyPanProtocol.TYPE_HELLO -> {
                        if (frame.payload.isNotEmpty() &&
                            (frame.payload[0].toInt() and EasyPanProtocol.CAP_STREAM_DEFLATE.toInt()) != 0
                        ) {
                            writer.enableStreamDeflate()
                        }
                    }
                    EasyPanProtocol.TYPE_TCP_DATA -> {
                        if (!tcpMgr.handleRemoteData(frame.streamId, frame.payload)) {
                            inflaterPool.drop(frame.streamId)
                        }
                    }
                    EasyPanProtocol.TYPE_TCP_CLOSE -> {
                        tcpMgr.handleRemoteClose(frame.streamId, reset = false)
                    }
                    EasyPanProtocol.TYPE_TCP_RESET -> {
                        tcpMgr.handleRemoteClose(frame.streamId, reset = true)
                    }
                    EasyPanProtocol.TYPE_DNS_RESP -> {
                        if (frame.payload.size > 2) {
                            val srcPort = ((frame.payload[0].toInt() and 0xFF) shl 8) or (frame.payload[1].toInt() and 0xFF)
                            val dnsResp = frame.payload.copyOfRange(2, frame.payload.size)
                            val serverIp = dnsOriginalServer.remove(srcPort) ?: VPN_DNS_IP_INT
                            val udpPkt = IpPacketUtils.buildUdpPacket(
                                srcIp = serverIp,
                                dstIp = VPN_CLIENT_IP_INT,
                                srcPort = 53,
                                dstPort = srcPort,
                                payload = dnsResp
                            )
                            writeTun(udpPkt)
                        }
                    }
                    EasyPanProtocol.TYPE_UDP_DATA -> {
                        if (frame.payload.size > 8) {
                            val bb = ByteBuffer.wrap(frame.payload)
                            val remoteIp = bb.int
                            val remotePort = bb.short.toInt() and 0xFFFF
                            val localPort = bb.short.toInt() and 0xFFFF
                            val udpPayload = frame.payload.copyOfRange(8, frame.payload.size)
                            val udpPkt = IpPacketUtils.buildUdpPacket(
                                srcIp = remoteIp,
                                dstIp = VPN_CLIENT_IP_INT,
                                srcPort = remotePort,
                                dstPort = localPort,
                                payload = udpPayload
                            )
                            writeTun(udpPkt)
                        }
                    }
                    EasyPanProtocol.TYPE_PING -> {
                        lastPongMs.set(System.currentTimeMillis())
                        val pong = ByteArray(14)
                        val copyLen = minOf(frame.payload.size, 8)
                        System.arraycopy(frame.payload, 0, pong, 0, copyLen)
                        writer.enqueue(EasyPanProtocol.TYPE_PONG, 0, pong, forcedTier = 0)
                    }
                    EasyPanProtocol.TYPE_BENCH_START -> {
                        if (frame.payload.size >= 12) {
                            lastPongMs.set(System.currentTimeMillis())
                            val bb = ByteBuffer.wrap(frame.payload)
                            val dir = bb.get().toInt() and 0xFF
                            val benchFlags = bb.get().toInt()
                            val chunkSize = (bb.short.toInt() and 0xFFFF).coerceIn(256, EasyPanProtocol.MAX_FRAME_PAYLOAD)
                            val durationMs = (bb.int.toLong() and 0xFFFFFFFFL).coerceIn(500L, 25_000L)
                            benchActive.set(true)
                            if (dir == EasyPanProtocol.BENCH_DIR_DOWN) {
                                benchDownId = frame.streamId
                                benchDownBytes = 0L
                                benchDownFrames = 0
                                benchDownFirstNs = 0L
                                EasyPanState.log("Raw bench DOWN (${durationMs / 1000}s, ${chunkSize}B chunks)...")
                            } else if (dir == EasyPanProtocol.BENCH_DIR_UP) {
                                val benchId = frame.streamId
                                writer.flushWrites = benchFlags and EasyPanProtocol.BENCH_FLAG_NO_FLUSH == 0
                                EasyPanState.log("Raw bench UP (${durationMs / 1000}s, ${chunkSize}B chunks)...")
                                benchThread?.interrupt()
                                benchThread = Thread({
                                    try {
                                        val rng = SecureRandom()
                                        val ringCount = maxOf(4, minOf(16, (131_072 + chunkSize - 1) / chunkSize))
                                        val ring = Array(ringCount) { ByteArray(chunkSize).also { rng.nextBytes(it) } }
                                        val startNs = System.nanoTime()
                                        val deadlineNs = startNs + durationMs * 1_000_000L
                                        var sentBytes = 0L
                                        var sentFrames = 0
                                        while (running.get() && sessionAlive.get()) {
                                            if (System.nanoTime() >= deadlineNs && sentFrames > 0) break
                                            writer.waitForQueueSpace(16)
                                            if (!running.get() || !sessionAlive.get()) break
                                            writer.enqueue(
                                                EasyPanProtocol.TYPE_BENCH_DATA,
                                                benchId,
                                                ring[sentFrames % ringCount],
                                                forcedTier = 2,
                                                allowCompress = false
                                            )
                                            sentBytes += chunkSize.toLong()
                                            sentFrames++
                                        }
                                        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                                        val donePayload = ByteBuffer.allocate(16)
                                            .putLong(sentBytes)
                                            .putInt(elapsedMs.toInt())
                                            .putInt(sentFrames)
                                            .array()
                                        // Tier 2 ensures BENCH_DONE arrives strictly AFTER all queued BENCH_DATA.
                                        writer.enqueue(EasyPanProtocol.TYPE_BENCH_DONE, benchId, donePayload, forcedTier = 2)
                                        val mbps = (sentBytes * 8.0) / (elapsedMs * 1000.0)
                                        EasyPanState.log("Raw bench UP done: ${String.format(Locale.US, "%.3f", mbps)} Mbps")
                                    } finally {
                                        writer.flushWrites = true
                                        lastPongMs.set(System.currentTimeMillis())
                                        benchActive.set(false)
                                    }
                                }, "easypan-bench-up").apply {
                                    isDaemon = true
                                    start()
                                }
                            }
                        }
                    }
                    EasyPanProtocol.TYPE_BENCH_DATA -> {
                        if (frame.streamId == benchDownId) {
                            if (benchDownFirstNs == 0L) {
                                benchDownFirstNs = System.nanoTime()
                            }
                            benchDownBytes += frame.payload.size.toLong()
                            benchDownFrames++
                            lastPongMs.set(System.currentTimeMillis())
                        }
                    }
                    EasyPanProtocol.TYPE_BENCH_DONE -> {
                        if (frame.streamId == benchDownId) {
                            val elapsedMs = if (benchDownFirstNs != 0L) {
                                ((System.nanoTime() - benchDownFirstNs) / 1_000_000L).coerceAtLeast(1L)
                            } else {
                                1L
                            }
                            val reply = ByteBuffer.allocate(16)
                                .putLong(benchDownBytes)
                                .putInt(elapsedMs.toInt())
                                .putInt(benchDownFrames)
                                .array()
                            writer.enqueue(EasyPanProtocol.TYPE_BENCH_DONE, benchDownId, reply, forcedTier = 0)
                            val mbps = (benchDownBytes * 8.0) / (elapsedMs * 1000.0)
                            EasyPanState.log("Raw bench DOWN done: ${String.format(Locale.US, "%.3f", mbps)} Mbps")
                            lastPongMs.set(System.currentTimeMillis())
                            benchActive.set(false)
                        }
                    }
                    EasyPanProtocol.TYPE_PONG -> {
                        lastPongMs.set(System.currentTimeMillis())
                        if (frame.payload.size >= 14) {
                            val bb = ByteBuffer.wrap(frame.payload)
                            val sentTs = bb.long
                            val dnsHits = bb.int.toLong() and 0xFFFFFFFFL
                            val rtt = (System.currentTimeMillis() - sentTs).coerceAtLeast(1)
                            EasyPanState.update {
                                it.copy(
                                    rttMs = rtt,
                                    dnsHits = dnsHits,
                                    activeStreams = tcpMgr.activeCount
                                )
                            }
                            updateNotification(
                                if (EasyPanPrefs.detailedNotification(this)) {
                                    "Connected • ${rtt}ms RTT • ${tcpMgr.activeCount} streams"
                                } else {
                                    "Connected to $hostName"
                                }
                            )
                        }
                    }
                }
            }
        } catch (e: Exception) {
            if (running.get() && sessionAlive.get()) {
                EasyPanState.log("Bluetooth reader error: ${e.javaClass.simpleName}: ${e.message}")
            }
        } finally {
            sessionAlive.set(false)
            if (currentTcpMgr === tcpMgr) currentTcpMgr = null
            if (currentWriter === writer) currentWriter = null
            writer.close()
            inflaterPool.closeAll()
            tcpMgr.clearAll()
            pingThread.interrupt()
            benchThread?.interrupt()
            try {
                sock.close()
            } catch (_: Exception) {
            }
            writerThread.join(500)
        }
    }
}
