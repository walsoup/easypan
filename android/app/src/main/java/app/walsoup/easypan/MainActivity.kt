package app.walsoup.easypan

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.view.WindowInsetsControllerCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.walsoup.linen.Linen
import com.walsoup.linen.LinenTheme
import com.walsoup.linen.RoundIconButton
import com.walsoup.linen.ScreenMargin
import java.util.Locale

class MainActivity : ComponentActivity() {
    private companion object {
        const val LOGO_CHEVRON_1 = "M5.94 6.18L11.24 10.16L9.74 11.28L4.86 7.62L6.28 7.56Z"
        const val LOGO_CHEVRON_2 = "M14.66 12.72L18.7 15.75V17.25L14.82 20.16L16.24 20.72L12.2 21L13.6 17.2L13.74 18.72L16.7 16.5L13.16 13.84Z"
        const val LOGO_ARROW_1 = "M7.26 14.58L16.7 7.5L13.74 5.28L13.6 6.8L12.2 3L16.24 3.28L14.82 3.84L18.1 6.3A1.5 1.5 0 0 1 18.1 8.7L8.34 16.02Z"
        const val LOGO_ARROW_2 = "M6.38 15.24L7.46 16.68L6.34 17.52A0.9 0.9 0 0 1 5.26 16.08Z"
    }

    private val pairedDevices = mutableStateListOf<BluetoothDevice>()
    private var selectedMac by mutableStateOf<String?>(null)

    /** Nearby unpaired devices seen by inquiry scan (mac -> device). */
    private val nearbyDevices = mutableStateListOf<BluetoothDevice>()
    private var discovering by mutableStateOf(false)
    private var bondingMac by mutableStateOf<String?>(null)

    /** Macs proven (not) to offer the EasyPan UUID via SDP, uppercased. */
    private var capableMacs by mutableStateOf(setOf<String>())
    private var uuidCheckedMacs by mutableStateOf(setOf<String>())
    private var showSettings by mutableStateOf(false)
    private var theme by mutableStateOf(EasyPanPrefs.THEME_SYSTEM)
    private var autoReconnectUi by mutableStateOf(true)
    private var detailedNotifUi by mutableStateOf(true)
    private var avoidQuicUi by mutableStateOf(true)
    private var appSaverUi by mutableStateOf(false)

    private val permsLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
            refreshPairedDevices()
        }

    private val vpnLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                launchVpnService()
            }
        }

    private val btReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                BluetoothDevice.ACTION_FOUND -> {
                    val device: BluetoothDevice? =
                        intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE)
                    if (device != null && device.address != null &&
                        pairedDevices.none { it.address == device.address } &&
                        nearbyDevices.none { it.address == device.address }
                    ) {
                        nearbyDevices.add(device)
                    }
                }
                BluetoothAdapter.ACTION_DISCOVERY_FINISHED -> discovering = false
                BluetoothDevice.ACTION_UUID -> {
                    val device: BluetoothDevice? =
                        intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE)
                    if (device != null) onServiceUuids(device)
                }
                BluetoothDevice.ACTION_BOND_STATE_CHANGED -> {
                    val device: BluetoothDevice? =
                        intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE)
                    val state = intent.getIntExtra(
                        BluetoothDevice.EXTRA_BOND_STATE, BluetoothDevice.BOND_NONE
                    )
                    if (device != null && state == BluetoothDevice.BOND_BONDED) {
                        bondingMac = null
                        nearbyDevices.removeAll { it.address == device.address }
                        refreshPairedDevices()
                        selectPeer(device.address, persist = true)
                        Toast.makeText(
                            this@MainActivity, "Paired with ${device.name ?: device.address}",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        registerReceiver(
            btReceiver,
            IntentFilter().apply {
                addAction(BluetoothDevice.ACTION_FOUND)
                addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
                addAction(BluetoothDevice.ACTION_UUID)
                addAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED)
            }
        )
        ensurePermissions()
        selectedMac = EasyPanPrefs.lastMac(this)
        refreshPairedDevices()
        if (pairedDevices.isEmpty()) startScan()
        refreshSettingsUi()
        setContent {
            val dark = when (theme) {
                EasyPanPrefs.THEME_LIGHT -> false
                EasyPanPrefs.THEME_DARK -> true
                else -> isSystemInDarkTheme()
            }
            LinenTheme(dialect = EasyPanDialect, darkTheme = dark) {
                // Match the status-bar icon tint to the active theme, not the system one.
                val view = LocalView.current
                SideEffect {
                    WindowInsetsControllerCompat(window, view).isAppearanceLightStatusBars = !dark
                }
                BackHandler(enabled = showSettings) { showSettings = false }
                if (showSettings) {
                    SettingsScreen(
                        theme = theme,
                        onThemeChange = {
                            theme = it
                            EasyPanPrefs.setTheme(this, it)
                        },
                        autoReconnect = autoReconnectUi,
                        onAutoReconnectChange = {
                            autoReconnectUi = it
                            EasyPanPrefs.setAutoReconnect(this, it)
                        },
                        avoidQuic = avoidQuicUi,
                        onAvoidQuicChange = {
                            avoidQuicUi = it
                            EasyPanPrefs.setAvoidQuic(this, it)
                        },
                        appSaver = appSaverUi,
                        onAppSaverChange = {
                            appSaverUi = it
                            EasyPanPrefs.setAppSaver(this, it)
                        },
                        detailedNotification = detailedNotifUi,
                        onDetailedNotificationChange = {
                            detailedNotifUi = it
                            EasyPanPrefs.setDetailedNotification(this, it)
                        },
                        appVersion = appVersion(),
                        onCopyLog = { copyLogToClipboard(EasyPanState.stats.value.logs) },
                        onClearLog = { EasyPanState.clearLogs() },
                        onOpenUrl = { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(it))) },
                        onBack = { showSettings = false },
                    )
                } else {
                    TetherScreen(onOpenSettings = {
                        refreshSettingsUi()
                        showSettings = true
                    })
                }
            }
        }
    }

    private fun refreshSettingsUi() {
        theme = EasyPanPrefs.getTheme(this)
        autoReconnectUi = EasyPanPrefs.autoReconnect(this)
        detailedNotifUi = EasyPanPrefs.detailedNotification(this)
        avoidQuicUi = EasyPanPrefs.avoidQuic(this)
        appSaverUi = EasyPanPrefs.appSaver(this)
    }

    private fun appVersion(): String = try {
        val pi = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, 0)
        }
        pi.versionName ?: "?"
    } catch (_: Exception) {
        "?"
    }

    override fun onDestroy() {
        try {
            unregisterReceiver(btReceiver)
        } catch (_: Exception) {
        }
        super.onDestroy()
    }

    private fun ensurePermissions() {
        val needed = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= 31 &&
            checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED
        ) {
            needed += Manifest.permission.BLUETOOTH_CONNECT
        }
        if (Build.VERSION.SDK_INT >= 31 &&
            checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) != PackageManager.PERMISSION_GRANTED
        ) {
            needed += Manifest.permission.BLUETOOTH_SCAN
        }
        if (Build.VERSION.SDK_INT <= 30 &&
            checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED
        ) {
            needed += Manifest.permission.ACCESS_FINE_LOCATION
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            needed += Manifest.permission.POST_NOTIFICATIONS
        }
        if (needed.isNotEmpty()) {
            permsLauncher.launch(needed.toTypedArray())
        }
    }

    @SuppressLint("MissingPermission")
    private fun refreshPairedDevices() {
        val btMgr = getSystemService(BluetoothManager::class.java)
        val adapter = btMgr?.adapter
        if (adapter == null ||
            (Build.VERSION.SDK_INT >= 31 &&
                checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED)
        ) {
            pairedDevices.clear()
            return
        }
        val bonded = adapter.bondedDevices?.toList().orEmpty()
        pairedDevices.clear()
        pairedDevices.addAll(bonded)
        nearbyDevices.removeAll { near -> bonded.any { it.address == near.address } }
        // SDP-probe every bonded device so we can auto-pick the one that
        // actually speaks EasyPan (results arrive via ACTION_UUID).
        bonded.forEach {
            try {
                it.fetchUuidsWithSdp()
            } catch (_: Exception) {
            }
        }
        autoSelectPeer()
    }

    /** Best peer wins: saved MAC, SDP-proven peer, default MAC, first bonded. */
    private fun autoSelectPeer() {
        val bonded = pairedDevices.toList()
        if (bonded.any { it.address.equals(selectedMac, ignoreCase = true) }) return
        val saved = EasyPanPrefs.lastMac(this)
        selectPeer(
            bonded.firstOrNull { it.address.equals(saved, ignoreCase = true) }?.address
                ?: bonded.firstOrNull { capableMacs.contains(it.address.uppercase()) }?.address
                ?: bonded.firstOrNull {
                    it.address.equals(EasyPanProtocol.DEFAULT_HOST_MAC, ignoreCase = true)
                }?.address
                ?: bonded.firstOrNull()?.address,
            persist = true,
        )
    }

    private fun selectPeer(mac: String?, persist: Boolean) {
        selectedMac = mac
        if (persist && mac != null) EasyPanPrefs.setLastMac(this, mac)
    }

    /** ACTION_UUID handler: record SDP proof and steal selection if ours is a dud. */
    private fun onServiceUuids(device: BluetoothDevice) {
        val mac = device.address.uppercase()
        val uuids = try {
            device.uuids?.toList().orEmpty()
        } catch (_: Exception) {
            return
        }
        uuidCheckedMacs = uuidCheckedMacs + mac
        if (uuids.any { it.uuid == EasyPanProtocol.SERVICE_UUID }) {
            capableMacs = capableMacs + mac
            val currentDud = selectedMac != null &&
                uuidCheckedMacs.contains(selectedMac!!.uppercase()) &&
                !capableMacs.contains(selectedMac!!.uppercase())
            if (selectedMac == null || currentDud) {
                selectPeer(device.address, persist = true)
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun startScan(): Boolean {
        val adapter = getSystemService(BluetoothManager::class.java)?.adapter ?: return false
        if (!adapter.isEnabled) return false
        if (Build.VERSION.SDK_INT >= 31 &&
            checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) != PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        if (Build.VERSION.SDK_INT <= 30 &&
            checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        try {
            if (adapter.isDiscovering) adapter.cancelDiscovery()
        } catch (_: Exception) {
        }
        nearbyDevices.clear()
        discovering = adapter.startDiscovery()
        return discovering
    }

    @SuppressLint("MissingPermission")
    private fun bondAndSelect(device: BluetoothDevice) {
        bondingMac = device.address
        try {
            if (!device.createBond()) {
                bondingMac = null
                Toast.makeText(this, "Couldn't start pairing", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(
                    this, "Pairing with ${device.name ?: device.address}…",
                    Toast.LENGTH_SHORT
                ).show()
            }
        } catch (_: Exception) {
            bondingMac = null
        }
    }

    @SuppressLint("MissingPermission")
    private fun launchVpnService() {
        val device = pairedDevices.firstOrNull {
            it.address.equals(selectedMac, ignoreCase = true)
        }
        if (device != null) EasyPanPrefs.setLastMac(this, device.address)
        val intent = Intent(this, EasyPanVpnService::class.java).apply {
            action = EasyPanVpnService.ACTION_START
            putExtra(EasyPanVpnService.EXTRA_HOST_MAC, device?.address ?: EasyPanProtocol.DEFAULT_HOST_MAC)
            putExtra(EasyPanVpnService.EXTRA_HOST_NAME, device?.name ?: "laptop")
        }
        startForegroundService(intent)
    }

    private fun onToggleClick(running: Boolean) {
        if (running) {
            startService(Intent(this, EasyPanVpnService::class.java).apply {
                action = EasyPanVpnService.ACTION_STOP
            })
            return
        }
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnLauncher.launch(prep)
        } else {
            launchVpnService()
        }
    }

    @Composable
    private fun TetherScreen(onOpenSettings: () -> Unit) {
        val s by EasyPanState.stats.collectAsStateWithLifecycle()
        var showFullLog by remember { mutableStateOf(false) }
        var peerMenuOpen by remember { mutableStateOf(false) }
        val selected = pairedDevices.firstOrNull {
            it.address.equals(selectedMac, ignoreCase = true)
        }
        // While the tunnel runs the peer is fixed, so selectedMac is the live one.
        val peerName = when {
            s.running && s.hostName.isNotEmpty() -> s.hostName
            selected != null -> selected.name ?: selected.address
            else -> "No peer selected"
        }
        val peerMac = selectedMac ?: EasyPanProtocol.DEFAULT_HOST_MAC

        Column(
            Modifier
                .fillMaxSize()
                .background(Linen.colors.ground)
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(start = ScreenMargin, end = ScreenMargin, top = 12.dp, bottom = 16.dp),
        ) {
            val c = Linen.colors
            val connectingTop = s.running && !s.connected
            val liveTop = if (c.isDark) EasyPanLiveDark else EasyPanLiveLight
            val (statusColorTop, statusWordTop) = when {
                s.connected -> liveTop to "Connected"
                connectingTop -> c.inkMuted to "Connecting"
                else -> c.inkSubtle to "Disconnected"
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                AnimatedLogoTile(connected = s.connected, connecting = connectingTop)
                Spacer(Modifier.width(12.dp))
                Text(statusWordTop, style = Linen.type.label, color = statusColorTop, maxLines = 1)
                Spacer(Modifier.weight(1f))
                RoundIconButton(
                    icon = Icons.Filled.Settings,
                    contentDescription = "Settings",
                    onClick = onOpenSettings,
                    size = 40.dp,
                )
            }
            Spacer(Modifier.height(12.dp))
            StatusHeader(
                stats = s,
                peerName = peerName,
                peerMac = peerMac,
                peerMenuOpen = peerMenuOpen,
                onPeerMenuChange = { peerMenuOpen = it },
            )
            Spacer(Modifier.height(16.dp))
            TelemetryCard(s)
            Spacer(Modifier.height(16.dp))
            LogPanel(
                logs = s.logs,
                onCopy = { copyLogToClipboard(s.logs) },
                onExpand = { showFullLog = true },
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.height(12.dp))
            BottomActionButton(running = s.running, onClick = { onToggleClick(s.running) })
        }
        if (showFullLog) {
            FullLogDialog(
                logs = s.logs,
                onCopy = { copyLogToClipboard(s.logs) },
                onDismiss = { showFullLog = false },
            )
        }
    }

    /**
     * Alive logo: chevrons stay put, arrow green iff connected. While
     * connecting, the red arrow pulses in and out of existence.
     */
    @Composable
    private fun AnimatedLogoTile(connected: Boolean, connecting: Boolean) {
        val c = Linen.colors
        val live = if (c.isDark) EasyPanLiveDark else EasyPanLiveLight
        val arrow = if (connected) live else c.danger
        val pulse = rememberInfiniteTransition(label = "arrowPulse")
        val alpha by pulse.animateFloat(
            0f, 1f,
            infiniteRepeatable(tween(700), RepeatMode.Reverse),
            label = "alpha",
        )
        val chevrons = remember(c.ink) { logoVector(listOf(LOGO_CHEVRON_1, LOGO_CHEVRON_2), c.ink) }
        val arrowVec = remember(arrow) { logoVector(listOf(LOGO_ARROW_1, LOGO_ARROW_2), arrow) }
        Box(Modifier.size(56.dp)) {
            Image(chevrons, contentDescription = "EasyPan", modifier = Modifier.matchParentSize())
            Image(
                arrowVec,
                contentDescription = null,
                modifier = Modifier
                    .matchParentSize()
                    .graphicsLayer { this.alpha = if (connecting) alpha else 1f },
            )
        }
    }

    private fun logoVector(pathData: List<String>, fill: Color): ImageVector =
        ImageVector.Builder(
            name = "easypan",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            pathData.forEach { d ->
                addPath(PathParser().parsePathString(d).toNodes(), fill = SolidColor(fill))
            }
        }.build()

    /** Open header: peer name, metadata sub-row. No box. */
    @Composable
    private fun StatusHeader(
        stats: EasyPanStats,
        peerName: String,
        peerMac: String,
        peerMenuOpen: Boolean,
        onPeerMenuChange: (Boolean) -> Unit,
    ) {
        val c = Linen.colors
        Column(Modifier.fillMaxWidth()) {
            Text(
                peerName,
                style = Linen.type.title,
                color = c.ink,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                if (stats.running) "$peerMac · ${EasyPanVpnService.VPN_CLIENT_IP}" else peerMac,
                style = Linen.type.monoTiny,
                color = c.inkMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (stats.running && !stats.connected) {
                Spacer(Modifier.height(6.dp))
                Text(
                    stats.statusText,
                    style = Linen.type.bodySecondary,
                    color = c.inkMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (!stats.running) {
                Spacer(Modifier.height(10.dp))
                Box {
                    MiniChip(
                        if (pairedDevices.isEmpty() && nearbyDevices.isEmpty()) "Find peer"
                        else "Change peer",
                        onClick = {
                            refreshPairedDevices()
                            if (pairedDevices.isEmpty()) startScan()
                            onPeerMenuChange(true)
                        },
                    )
                    DropdownMenu(
                        expanded = peerMenuOpen,
                        onDismissRequest = { onPeerMenuChange(false) },
                    ) {
                        if (pairedDevices.isEmpty() && nearbyDevices.isEmpty() && !discovering) {
                            PeerMenuHint("No peers yet. Tap Rescan with the computer nearby.")
                        }
                        val (capable, plain) = pairedDevices.partition {
                            capableMacs.contains(it.address.uppercase())
                        }
                        if (capable.isNotEmpty()) {
                            PeerMenuHeader("EasyPan peers")
                            capable.forEach { device ->
                                PeerMenuDevice(device, badge = "EasyPan") {
                                    selectPeer(device.address, persist = true)
                                    onPeerMenuChange(false)
                                }
                            }
                        }
                        if (plain.isNotEmpty()) {
                            PeerMenuHeader("Paired devices")
                            plain.forEach { device ->
                                PeerMenuDevice(device, badge = null) {
                                    selectPeer(device.address, persist = true)
                                    onPeerMenuChange(false)
                                }
                            }
                        }
                        if (nearbyDevices.isNotEmpty()) {
                            PeerMenuHeader("Nearby")
                            nearbyDevices.forEach { device ->
                                PeerMenuDevice(
                                    device,
                                    badge = if (device.address == bondingMac) "Pairing…"
                                    else "Tap to pair",
                                ) {
                                    onPeerMenuChange(false)
                                    bondAndSelect(device)
                                }
                            }
                        }
                        PeerMenuHeader(if (discovering) "Scanning…" else "Nearby scan")
                        DropdownMenuItem(
                            text = {
                                Text(
                                    if (discovering) "Scanning for peers…" else "Rescan",
                                    style = Linen.type.body,
                                )
                            },
                            enabled = !discovering,
                            onClick = { startScan() },
                        )
                    }
                }
            }
        }
    }

    @Composable
    private fun PeerMenuHeader(text: String) {
        Text(
            text,
            style = Linen.type.overline,
            color = Linen.colors.inkSubtle,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
        )
    }

    @Composable
    private fun PeerMenuHint(text: String) {
        Text(
            text,
            style = Linen.type.caption,
            color = Linen.colors.inkMuted,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
        )
    }

    @Composable
    private fun PeerMenuDevice(
        device: BluetoothDevice,
        badge: String?,
        onPick: () -> Unit,
    ) {
        val c = Linen.colors
        DropdownMenuItem(
            text = {
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            device.name ?: device.address,
                            style = Linen.type.body,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (badge != null) {
                            Spacer(Modifier.width(8.dp))
                            Text(badge, style = Linen.type.monoTiny, color = c.accent)
                        }
                    }
                    Text(device.address, style = Linen.type.monoTiny, color = c.inkSubtle)
                }
            },
            onClick = onPick,
        )
    }

    /** One tonal surface, 2x2 cells split by hairlines. No per-stat boxes. */
    @Composable
    private fun TelemetryCard(s: EasyPanStats) {
        val c = Linen.colors
        Column(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(EasyPanMetrics.cardRadius))
                .background(c.surface),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(IntrinsicSize.Min),
            ) {
                MetricCell(
                    label = "BT RTT",
                    number = if (s.rttMs >= 0) "${s.rttMs}" else "—",
                    unit = if (s.rttMs >= 0) "ms" else "",
                    modifier = Modifier.weight(1f),
                )
                VDivider()
                MetricCell(
                    label = "TCP streams",
                    number = "${s.activeStreams}",
                    unit = "",
                    modifier = Modifier.weight(1f),
                )
            }
            HDivider()
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(IntrinsicSize.Min),
            ) {
                MetricCell(
                    label = "DNS cache",
                    number = "${s.dnsHits}",
                    unit = "hits",
                    modifier = Modifier.weight(1f),
                )
                VDivider()
                TransferCell(s.txBytes, s.rxBytes, Modifier.weight(1f))
            }
        }
    }

    @Composable
    private fun RowScope.VDivider() {
        Box(
            Modifier
                .width(1.dp)
                .fillMaxHeight()
                .background(Linen.colors.hairline),
        )
    }

    @Composable
    private fun HDivider() {
        Box(
            Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(Linen.colors.hairline),
        )
    }

    @Composable
    private fun MetricCell(label: String, number: String, unit: String, modifier: Modifier = Modifier) {
        Column(modifier.padding(14.dp)) {
            Text(label, style = Linen.type.overline, color = Linen.colors.inkSubtle, maxLines = 1)
            Spacer(Modifier.height(6.dp))
            MetricValue(number, unit, Linen.type.monoDock)
        }
    }

    @Composable
    private fun TransferCell(txBytes: Long, rxBytes: Long, modifier: Modifier = Modifier) {
        val (txNum, txUnit) = formatBytesSplit(txBytes)
        val (rxNum, rxUnit) = formatBytesSplit(rxBytes)
        Column(modifier.padding(14.dp)) {
            Text("Transfer", style = Linen.type.overline, color = Linen.colors.inkSubtle, maxLines = 1)
            Spacer(Modifier.height(6.dp))
            Row {
                Text("↑ ", style = Linen.type.monoSmall, color = Linen.colors.inkSubtle)
                MetricValue(txNum, txUnit, Linen.type.monoSmall)
            }
            Spacer(Modifier.height(2.dp))
            Row {
                Text("↓ ", style = Linen.type.monoSmall, color = Linen.colors.inkSubtle)
                MetricValue(rxNum, rxUnit, Linen.type.monoSmall)
            }
        }
    }

    /** Bright number, quiet unit on the same baseline. */
    @Composable
    private fun MetricValue(number: String, unit: String, style: androidx.compose.ui.text.TextStyle) {
        Row {
            Text(
                number,
                style = style,
                color = Linen.colors.ink,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (unit.isNotEmpty()) {
                Text(
                    unit,
                    style = Linen.type.monoTiny,
                    color = Linen.colors.inkSubtle,
                    maxLines = 1,
                    modifier = Modifier
                        .alignByBaseline()
                        .padding(start = 5.dp),
                )
            }
        }
    }

    /** Log well: fills leftover space so the button sits at the bottom without a gap. */
    @Composable
    private fun LogPanel(
        logs: List<String>,
        onCopy: () -> Unit,
        onExpand: () -> Unit,
        modifier: Modifier = Modifier,
    ) {
        val c = Linen.colors
        val listState = rememberLazyListState()
        LaunchedEffect(logs.size) {
            val lastIndex = logs.size - 1
            if (lastIndex < 0) return@LaunchedEffect
            val lastVisible = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index
            if (lastVisible == null || lastIndex - lastVisible <= 2) {
                listState.scrollToItem(lastIndex)
            }
        }
        Column(modifier) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    "Live log",
                    style = Linen.type.overline,
                    color = c.inkSubtle,
                    modifier = Modifier.weight(1f),
                )
                MiniChip("Copy", onClick = onCopy)
                MiniChip("Expand", onClick = onExpand)
            }
            Spacer(Modifier.height(6.dp))
            val shape = RoundedCornerShape(EasyPanMetrics.cardRadius)
            Box(
                Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .clip(shape)
                    .background(c.surface)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
            ) {
                if (logs.isEmpty()) {
                    Text(
                        "Ready. Tap Connect to start the tunnel.",
                        style = Linen.type.caption,
                        color = c.inkMuted,
                    )
                } else {
                    LazyColumn(
                        state = listState,
                        verticalArrangement = Arrangement.spacedBy(3.dp),
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        items(logs.size) { i -> LogLine(logs[i]) }
                    }
                }
            }
        }
    }

    /**
     * Two-column log row: every HH:mm:ss stamp is already identical width in
     * monospace, so no fixed gutter — it would break under font scaling.
     */
    @Composable
    private fun LogLine(line: String) {
        val (timestamp, message) = splitLogLine(line)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                timestamp ?: "",
                style = Linen.type.monoDense,
                color = Linen.colors.inkSubtle,
                maxLines = 1,
                softWrap = false,
            )
            Text(
                message,
                style = Linen.type.monoDense,
                color = logTint(message),
                modifier = Modifier.weight(1f),
            )
        }
    }

    /** Green for connects, coral for drops and errors, gray for everything else. */
    @Composable
    private fun logTint(message: String): androidx.compose.ui.graphics.Color {
        val c = Linen.colors
        val m = message.lowercase(Locale.US)
        return when {
            m.contains("disconnect") || m.contains("failed") || m.contains("error") ||
                m.contains("reset") || m.contains("watchdog") -> c.danger
            m.contains("connect") -> if (c.isDark) EasyPanLiveDark else EasyPanLiveLight
            else -> c.inkMuted
        }
    }

    @Composable
    private fun FullLogDialog(logs: List<String>, onCopy: () -> Unit, onDismiss: () -> Unit) {
        val c = Linen.colors
        val listState = rememberLazyListState()
        LaunchedEffect(logs.size) {
            val lastIndex = logs.size - 1
            if (lastIndex < 0) return@LaunchedEffect
            // Follow the tail only when the user is already near it (or the
            // list hasn't laid out yet, i.e. just opened) — never yank them
            // away from a line they're reading mid-scroll.
            val visible = listState.layoutInfo.visibleItemsInfo
            val lastVisible = visible.lastOrNull()?.index
            if (lastVisible == null || lastIndex - lastVisible <= 2) {
                listState.scrollToItem(lastIndex)
            }
        }
        Dialog(
            onDismissRequest = onDismiss,
            properties = DialogProperties(usePlatformDefaultWidth = false),
        ) {
            val shape = RoundedCornerShape(EasyPanMetrics.cardRadius)
            Box(
                Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp)
                    .clip(shape)
                    .background(c.surface)
                    .padding(16.dp),
            ) {
                Column {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            "Tunnel log",
                            style = Linen.type.title,
                            color = c.ink,
                            modifier = Modifier.weight(1f),
                        )
                        MiniChip("Copy", onClick = onCopy)
                        MiniChip("Close", onClick = onDismiss)
                    }
                    Spacer(Modifier.height(8.dp))
                    LazyColumn(
                        state = listState,
                        verticalArrangement = Arrangement.spacedBy(3.dp),
                        modifier = Modifier.heightIn(max = 400.dp),
                    ) {
                        items(logs.size) { i -> LogLine(logs[i]) }
                    }
                }
            }
        }
    }

    /** Small tonal chip for header actions. Tactile, no floating text links. */
    @Composable
    private fun MiniChip(label: String, onClick: () -> Unit) {
        val c = Linen.colors
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(EasyPanMetrics.pillRadius))
                .background(c.accentContainer)
                .clickable(role = Role.Button, onClick = onClick)
                .padding(horizontal = 12.dp, vertical = 7.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(label, style = Linen.type.label, color = c.accent, maxLines = 1)
        }
    }

    /**
     * Bottom-anchored action: solid sage for Connect, solid tonal red for
     * Disconnect. Native pill, no outline.
     */
    @Composable
    private fun BottomActionButton(running: Boolean, onClick: () -> Unit) {
        val c = Linen.colors
        Button(
            onClick = onClick,
            shape = RoundedCornerShape(EasyPanMetrics.buttonRadius),
            colors = ButtonDefaults.buttonColors(
                containerColor = if (running) EasyPanDangerSoft else c.accent,
                contentColor = if (running) c.danger else c.onAccent,
            ),
            contentPadding = PaddingValues(horizontal = 18.dp),
            modifier = Modifier
                .fillMaxWidth()
                .height(EasyPanMetrics.buttonHeight),
        ) {
            Text(
                if (running) "Disconnect" else "Connect",
                style = Linen.type.label,
                maxLines = 1,
            )
        }
    }

    private fun copyLogToClipboard(logs: List<String>) {
        val cm = getSystemService(ClipboardManager::class.java)
        cm.setPrimaryClip(ClipData.newPlainText("easypan log", logs.joinToString("\n")))
        Toast.makeText(this, "Log copied", Toast.LENGTH_SHORT).show()
    }

    private fun splitLogLine(line: String): Pair<String?, String> {
        if (line.startsWith("[")) {
            val end = line.indexOf(']')
            if (end in 1..16) {
                return line.substring(1, end) to line.substring(end + 1).trimStart()
            }
        }
        return null to line
    }

    private fun formatBytesSplit(b: Long): Pair<String, String> = when {
        b >= 1_048_576 -> String.format(Locale.US, "%.1f", b / 1_048_576.0) to "MB"
        b >= 1024 -> String.format(Locale.US, "%.1f", b / 1024.0) to "KB"
        else -> "$b" to "B"
    }
}
