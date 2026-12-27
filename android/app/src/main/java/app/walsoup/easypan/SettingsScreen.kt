package app.walsoup.easypan

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.walsoup.linen.GroupLabel
import com.walsoup.linen.Linen
import com.walsoup.linen.Pill
import com.walsoup.linen.PillStyle
import com.walsoup.linen.ScreenMargin
import com.walsoup.linen.SettingLine
import com.walsoup.linen.SwitchLine

/**
 * Advanced settings + about screen. Everything here is wired: theme applies
 * instantly, tunnel switches are honored by the service, diagnostics act on
 * the live log.
 */
@Composable
fun SettingsScreen(
    theme: String,
    onThemeChange: (String) -> Unit,
    autoReconnect: Boolean,
    onAutoReconnectChange: (Boolean) -> Unit,
    avoidQuic: Boolean,
    onAvoidQuicChange: (Boolean) -> Unit,
    appSaver: Boolean,
    onAppSaverChange: (Boolean) -> Unit,
    detailedNotification: Boolean,
    onDetailedNotificationChange: (Boolean) -> Unit,
    appVersion: String,
    onCopyLog: () -> Unit,
    onClearLog: () -> Unit,
    onOpenUrl: (String) -> Unit,
    onBack: () -> Unit,
) {
    var doc by remember { mutableStateOf<Doc?>(null) }

    Column(
        Modifier
            .fillMaxSize()
            .background(Linen.colors.ground)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(start = ScreenMargin, end = ScreenMargin, top = 12.dp, bottom = 16.dp)
            .verticalScroll(rememberScrollState()),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.AutoMirrored.Filled.ArrowBack,
                contentDescription = "Back",
                tint = Linen.colors.ink,
                modifier = Modifier
                    .clip(RoundedCornerShape(EasyPanMetrics.pillRadius))
                    .clickable(role = Role.Button, onClick = onBack)
                    .padding(8.dp)
                    .size(22.dp),
            )
            Spacer(Modifier.width(12.dp))
            Text("Settings", style = Linen.type.title, color = Linen.colors.ink)
        }

        GroupLabel("Appearance")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ThemePill("System", EasyPanPrefs.THEME_SYSTEM, theme, onThemeChange, Modifier.weight(1f))
            ThemePill("Light", EasyPanPrefs.THEME_LIGHT, theme, onThemeChange, Modifier.weight(1f))
            ThemePill("Dark", EasyPanPrefs.THEME_DARK, theme, onThemeChange, Modifier.weight(1f))
        }

        GroupLabel("Tunnel")
        SwitchLine(
            label = "Auto-reconnect",
            subtitle = "Keep retrying the Bluetooth link when it drops",
            checked = autoReconnect,
            onCheckedChange = onAutoReconnectChange,
        )
        SwitchLine(
            label = "Avoid QUIC",
            subtitle = "Faster over Bluetooth. Turn off if an app needs UDP port 443",
            checked = avoidQuic,
            onCheckedChange = onAvoidQuicChange,
        )
        SwitchLine(
            label = "App saver",
            subtitle = "Holds YouTube, X and Instagram video back so the rest stays quick. Lower video quality",
            checked = appSaver,
            onCheckedChange = onAppSaverChange,
        )
        SwitchLine(
            label = "Detailed notification",
            subtitle = "Show RTT and stream count in the status notification",
            checked = detailedNotification,
            onCheckedChange = onDetailedNotificationChange,
        )
        SettingLine(
            "MTU",
            value = "${EasyPanVpnService.VPN_MTU}",
            showChevron = false,
            showHairline = false,
        )

        GroupLabel("Diagnostics")
        SettingLine("Copy log", onClick = onCopyLog)
        SettingLine("Clear log", warning = true, showHairline = false, onClick = onClearLog)

        GroupLabel("About")
        SettingLine("Version", value = appVersion, showChevron = false)
        SettingLine(
            "GitHub",
            value = "walsoup/easypan",
            onClick = { onOpenUrl("https://github.com/walsoup/easypan") },
        )
        SettingLine("License", value = "MIT", onClick = { doc = Doc.License })
        SettingLine("Terms of service", showHairline = false, onClick = { doc = Doc.Terms })
        Spacer(Modifier.height(8.dp))
        Text(
            "Made for one laptop and one phone.",
            style = Linen.type.caption,
            color = Linen.colors.inkSubtle,
        )
    }

    doc?.let { DocDialog(it, onDismiss = { doc = null }) }
}

@Composable
private fun ThemePill(
    label: String,
    value: String,
    current: String,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    Pill(
        text = label,
        selected = current == value,
        onClick = { onSelect(value) },
        modifier = modifier,
        style = PillStyle.Tinted,
        showCheck = true,
    )
}

private enum class Doc { License, Terms }

@Composable
private fun DocDialog(doc: Doc, onDismiss: () -> Unit) {
    val c = Linen.colors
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
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (doc == Doc.License) "License" else "Terms of service",
                        style = Linen.type.title,
                        color = c.ink,
                        modifier = Modifier.weight(1f),
                    )
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(EasyPanMetrics.pillRadius))
                            .background(c.accentContainer)
                            .clickable(role = Role.Button, onClick = onDismiss)
                            .padding(horizontal = 12.dp, vertical = 7.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("Close", style = Linen.type.label, color = c.accent)
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    if (doc == Doc.License) MIT_TEXT else TERMS_TEXT,
                    style = Linen.type.bodySecondary,
                    color = c.inkMuted,
                    modifier = Modifier
                        .heightIn(max = 400.dp)
                        .verticalScroll(rememberScrollState()),
                )
            }
        }
    }
}

private const val MIT_TEXT = """MIT License

Copyright (c) 2026 Walid Elonok

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."""

private const val TERMS_TEXT = """EasyPan Terms of Service

EasyPan is a personal hobby project, shared as-is. By using it you agree:

1. No warranty. The app may drop, stall, or misbehave; availability and performance are not guaranteed.
2. Your risk. You run the server on your own computer and route your phone's traffic through it. Only use it with computers you trust — everything you browse flows through that machine.
3. Your traffic stays yours. No accounts, no analytics, nothing phones home. The only network use is the tunnel you explicitly start, between your phone and your computer.
4. Fair use. Don't republish the app under another name with the author stripped out; the MIT license already tells you the rules.
5. Changes. These terms may change with new releases; continued use means acceptance.

Questions: open an issue at github.com/walsoup/easypan."""
