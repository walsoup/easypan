package app.walsoup.easypan

import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.walsoup.linen.Linen
import com.walsoup.linen.LinenColorScheme
import com.walsoup.linen.LinenDialect
import com.walsoup.linen.LinenShapes
import com.walsoup.linen.LinenTypography

/**
 * EasyPan's obsidian instrument palette. The hex values are the ones the screens
 * already used. Live green and the crossed-arrow colors stay separate so the logo
 * does not follow the button accent.
 */
val EasyPanBlue = Color(0xFF0082FC)

val EasyPanLiveDark = Color(0xFF34D399)
val EasyPanLiveLight = Color(0xFF1E7A4C)

val EasyPanTileGround = Color(0xFF16181C)
val EasyPanGlyphLight = Color(0xFFF0F4F8)
val EasyPanArrowLiveOnLight = Color(0xFF0B7A55)
val EasyPanArrowLiveOnDark = Color(0xFF34D399)
val EasyPanArrowIdleOnLight = Color(0xFFB3261E)
val EasyPanArrowIdleOnDark = Color(0xFFF87171)

/** Previous `recSoft`. Opaque wash behind Disconnect, not `danger` with an alpha. */
val EasyPanDangerSoftLight = Color(0xFFF7E4E2)
val EasyPanDangerSoftDark = Color(0xFF402024)

val EasyPanDangerSoft: Color
    @Composable get() = if (Linen.colors.isDark) EasyPanDangerSoftDark else EasyPanDangerSoftLight

/** Radii and the button height this app already drew. v2 renamed or resized the tokens. */
object EasyPanMetrics {
    val cardRadius = 14.dp
    val pillRadius = 10.dp
    val buttonRadius = 23.dp
    val buttonHeight = 46.dp
}

val EasyPanDialect = LinenDialect(
    lightColors = scheme(
        ground = 0xFFF2F3F5, surface = 0xFFFFFFFF, surfaceMuted = 0xFFEDF0F4, hairline = 0xFFDDE1E6,
        ink = 0xFF14181D, inkMuted = 0xFF4B5866, inkSubtle = 0xFF68727D,
        accent = 0xFF2E7D5F, onAccent = 0xFFFFFFFF, accentMuted = 0xFF2E7D5F, accentContainer = 0xFFE4E9EE,
        danger = 0xFFB3261E, onDanger = 0xFFFFFFFF, positive = 0xFF1E7A4C, onPositive = 0xFFFFFFFF,
        scrim = 0x611F2421, dark = false,
    ),
    darkColors = scheme(
        ground = 0xFF0E0F12, surface = 0xFF16181C, surfaceMuted = 0xFF1B1E23, hairline = 0xFF23262C,
        ink = 0xFFECEFF1, inkMuted = 0xFF9AA3AD, inkSubtle = 0xFF6E7680,
        accent = 0xFF93C5AC, onAccent = 0xFF10151A, accentMuted = 0xFF93C5AC, accentContainer = 0xFF1E2228,
        danger = 0xFFF0A8B0, onDanger = 0xFF10151A, positive = 0xFF34D399, onPositive = 0xFF0E0F12,
        scrim = 0x80000000, dark = true,
    ),
    typography = easypanType(),
    shapes = LinenShapes(small = 7.dp, medium = 14.dp, large = 24.dp, pill = 10.dp),
)

private fun scheme(
    ground: Long, surface: Long, surfaceMuted: Long, hairline: Long,
    ink: Long, inkMuted: Long, inkSubtle: Long,
    accent: Long, onAccent: Long, accentMuted: Long, accentContainer: Long,
    danger: Long, onDanger: Long, positive: Long, onPositive: Long,
    scrim: Long, dark: Boolean,
) = LinenColorScheme(
    ground = Color(ground), surface = Color(surface), surfaceMuted = Color(surfaceMuted), hairline = Color(hairline),
    ink = Color(ink), inkMuted = Color(inkMuted), inkSubtle = Color(inkSubtle),
    accent = Color(accent), onAccent = Color(onAccent), accentMuted = Color(accentMuted), accentContainer = Color(accentContainer),
    danger = Color(danger), onDanger = Color(onDanger), positive = Color(positive), onPositive = Color(onPositive),
    scrim = Color(scrim), isDark = dark,
)

private fun easypanType(): LinenTypography {
    val sans = FontFamily.Default
    val mono = FontFamily.Monospace
    return LinenTypography(
        displayFamily = sans,
        bodyFamily = sans,
        monoFamily = mono,
        display = TextStyle(fontFamily = sans, fontWeight = FontWeight.SemiBold, fontSize = 44.sp, lineHeight = 46.sp, letterSpacing = (-2).sp),
        headline = TextStyle(fontFamily = sans, fontWeight = FontWeight.SemiBold, fontSize = 34.sp, lineHeight = 38.sp, letterSpacing = (-1.2).sp),
        title = TextStyle(fontFamily = sans, fontWeight = FontWeight.SemiBold, fontSize = 19.sp, lineHeight = 24.sp, letterSpacing = (-0.4).sp),
        body = TextStyle(fontFamily = sans, fontWeight = FontWeight.Normal, fontSize = 15.sp, lineHeight = 21.sp),
        bodySecondary = TextStyle(fontFamily = sans, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp),
        caption = TextStyle(fontFamily = sans, fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 16.sp),
        overline = TextStyle(fontFamily = sans, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.5.sp),
        label = TextStyle(fontFamily = sans, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 18.sp),
        monoHero = TextStyle(fontFamily = mono, fontWeight = FontWeight.SemiBold, fontSize = 54.sp, lineHeight = 60.sp, letterSpacing = (-1).sp),
        monoDock = TextStyle(fontFamily = mono, fontWeight = FontWeight.SemiBold, fontSize = 17.sp, lineHeight = 22.sp),
        monoSmall = TextStyle(fontFamily = mono, fontWeight = FontWeight.Medium, fontSize = 13.sp, lineHeight = 18.sp),
        monoTiny = TextStyle(fontFamily = mono, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp),
        monoDense = TextStyle(fontFamily = mono, fontWeight = FontWeight.Medium, fontSize = 11.sp, lineHeight = 14.sp),
    )
}
