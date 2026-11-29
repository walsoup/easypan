package app.walsoup.easypan

import androidx.compose.ui.graphics.Color
import com.walsoup.linen.DarkLinenColors
import com.walsoup.linen.LightLinenColors
import com.walsoup.linen.LinenColors

/**
 * EasyPan's colors: true-dark obsidian canvas, tonal elevation instead of
 * outlines, one desaturated sage accent. Crisp green appears only on the live
 * "Connected" word ([EasyPanLive]); everything else stays neutral. Every
 * text/background pair clears WCAG AA. Linen still supplies the type scale,
 * spacing and component shapes — only the palette is the app's own.
 *
 * [EasyPanBlue] survives only outside Compose (notification, logo).
 */
val EasyPanBlue = Color(0xFF0082FC)

/** Live-status green. Dark/light variants picked per theme at the call site. */
val EasyPanLiveDark = Color(0xFF34D399)
val EasyPanLiveLight = Color(0xFF1E7A4C)

/** Logo tile inverts against the theme; the arrow is green iff connected. */
val EasyPanTileGround = Color(0xFF16181C)
val EasyPanGlyphLight = Color(0xFFF0F4F8)
val EasyPanArrowLiveOnLight = Color(0xFF0B7A55)
val EasyPanArrowLiveOnDark = Color(0xFF34D399)
val EasyPanArrowIdleOnLight = Color(0xFFB3261E)
val EasyPanArrowIdleOnDark = Color(0xFFF87171)

val EasyPanLightColors: LinenColors = LightLinenColors.copy(
    bg = Color(0xFFF2F3F5),
    surface = Color.White,
    container = Color(0xFFE4E9EE),
    containerLow = Color(0xFFEDF0F4),
    hairline = Color(0xFFDDE1E6),
    text = Color(0xFF14181D),
    textSecondary = Color(0xFF4B5866),
    muted = Color(0xFF68727D),
    primary = Color(0xFF2E7D5F),
    onPrimary = Color.White,
    rec = Color(0xFFB3261E),
    recSoft = Color(0xFFF7E4E2),
    inactive = Color(0xFFCBD5DF),
)

val EasyPanDarkColors: LinenColors = DarkLinenColors.copy(
    bg = Color(0xFF0E0F12),
    surface = Color(0xFF16181C),
    container = Color(0xFF1E2228),
    containerLow = Color(0xFF1B1E23),
    hairline = Color(0xFF23262C),
    text = Color(0xFFECEFF1),
    textSecondary = Color(0xFF9AA3AD),
    muted = Color(0xFF6E7680),
    primary = Color(0xFF93C5AC),
    onPrimary = Color(0xFF10151A),
    rec = Color(0xFFF0A8B0),
    recSoft = Color(0xFF402024),
    inactive = Color(0xFF2A2E34),
)
