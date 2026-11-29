package app.walsoup.easypan

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.hypot
import kotlin.math.sin

private const val TWO_PI = (2.0 * PI).toFloat()

/**
 * Looping connecting mark on the exact 24x24 logo grid.
 * Static host arrow stays anchored while the tunnel arrow bends
 * and stretches along a spinning rounded-square track, weaving dynamically
 * over the host arrow wherever they cross.
 */
@Composable
fun ConnectingIcon(
    modifier: Modifier = Modifier,
    size: Dp = 24.dp,
    hostColor: Color = Color(0xFFF0F4F8),
    tunnelColor: Color = Color(0xFF34D399),
    cycleDurationMs: Int = 1450,
) {
    val transition = rememberInfiniteTransition(label = "connecting")
    // Read .value inside Canvas only so this triggers zero recompositions per frame.
    val progressState = transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = cycleDurationMs, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "orbit",
    )

    // Continuous uncut host arrow; BlendMode.Clear carves live overpass gaps dynamically.
    val hostPath = remember {
        Path().apply {
            moveTo(5.94f, 6.18f)
            lineTo(18.70f, 15.75f)
            lineTo(18.70f, 17.25f)
            lineTo(14.82f, 20.16f)
            lineTo(16.24f, 20.72f)
            lineTo(12.20f, 21.00f)
            lineTo(13.60f, 17.20f)
            lineTo(13.74f, 18.72f)
            lineTo(16.70f, 16.50f)
            lineTo(4.86f, 7.62f)
            lineTo(6.28f, 7.56f)
            close()
        }
    }

    // Closed CW rounded square (5.8..18.2, r = 3.4) starting at top-center (12, 5.8).
    // Max radial extent + arrowhead barb stays inside [2.49, 21.51] at every rotation angle.
    val trackMeasure = remember {
        val track = Path().apply {
            moveTo(12f, 5.8f)
            lineTo(14.8f, 5.8f)
            arcTo(Rect(11.4f, 5.8f, 18.2f, 12.6f), -90f, 90f, false)
            lineTo(18.2f, 14.8f)
            arcTo(Rect(11.4f, 11.4f, 18.2f, 18.2f), 0f, 90f, false)
            lineTo(9.2f, 18.2f)
            arcTo(Rect(5.8f, 11.4f, 12.6f, 18.2f), 90f, 90f, false)
            lineTo(5.8f, 9.2f)
            arcTo(Rect(5.8f, 5.8f, 12.6f, 12.6f), 180f, 90f, false)
            lineTo(12f, 5.8f)
            close()
        }
        PathMeasure().apply { setPath(track, forceClosed = true) }
    }

    // Reusable scratch paths and strokes (zero allocations per frame).
    val ribbonPath = remember { Path() }
    val headPath = remember { Path() }
    val shaftStroke = remember {
        Stroke(width = 1.8f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    }
    val haloShaftStroke = remember {
        Stroke(width = 3.6f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    }
    val haloHeadStroke = remember {
        Stroke(width = 1.8f, join = StrokeJoin.Round)
    }

    Canvas(
        modifier = modifier
            .size(size)
            .graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen),
    ) {
        val p = progressState.value
        val total = trackMeasure.length
        if (total <= 0f) return@Canvas

        // Mirrored timeline: verified on-device that the as-written math renders
        // counterclockwise + tail-first, so play it backward. Seamlessness is
        // preserved (same 4-fold symmetry argument, mirrored).
        val q = 1f - p

        // Seamless 4-fold symmetry: +90deg square spin + 0.75 perimeter lap = 1 full world orbit.
        val trackAngle = q * 90f
        val headU = 0.75f * q + 0.06f * sin(TWO_PI * q)
        val lenU = 0.23f + 0.07f * sin(TWO_PI * q - 0.9f)
        val tailU = headU - lenU

        val headDist = headU * total
        val shaftEndDist = headDist - 1.25f
        val tailDist = tailU * total
        val beadDist = wrapDist(tailDist - 3.0f, total)

        ribbonPath.reset()
        trackMeasure.addWrappedSegment(tailDist, shaftEndDist, ribbonPath)

        val headWrapped = wrapDist(headDist, total)
        val headPos = trackMeasure.getPosition(headWrapped)
        val rawTan = trackMeasure.getTangent(headWrapped)
        val tanLen = if (rawTan != Offset.Unspecified) hypot(rawTan.x, rawTan.y) else 0f
        val tx = if (tanLen > 1e-4f) rawTan.x / tanLen else 1f
        val ty = if (tanLen > 1e-4f) rawTan.y / tanLen else 0f
        val nx = -ty
        val ny = tx

        // Swept-back stealth chevron matching the logo barbs.
        headPath.reset()
        headPath.moveTo(headPos.x + tx * 1.15f, headPos.y + ty * 1.15f)
        headPath.lineTo(headPos.x - tx * 2.35f + nx * 2.15f, headPos.y - ty * 2.35f + ny * 2.15f)
        headPath.lineTo(headPos.x - tx * 1.45f, headPos.y - ty * 1.45f)
        headPath.lineTo(headPos.x - tx * 2.35f - nx * 2.15f, headPos.y - ty * 2.35f - ny * 2.15f)
        headPath.close()

        val beadPos = trackMeasure.getPosition(beadDist)

        val side = this.size.minDimension
        val dx = (this.size.width - side) * 0.5f
        val dy = (this.size.height - side) * 0.5f

        translate(left = dx, top = dy) {
            scale(scale = side / 24f, pivot = Offset.Zero) {
                // 1. Anchored host arrow
                drawPath(path = hostPath, color = hostColor)

                // 2. Spinning rounded-square orbit for the tunnel arrow
                rotate(degrees = trackAngle, pivot = Offset(12f, 12f)) {
                    // Live 0.9-unit overpass cutout wherever green crosses the host arrow
                    drawPath(ribbonPath, Color.Black, style = haloShaftStroke, blendMode = BlendMode.Clear)
                    drawPath(headPath, Color.Black, style = Fill, blendMode = BlendMode.Clear)
                    drawPath(headPath, Color.Black, style = haloHeadStroke, blendMode = BlendMode.Clear)
                    drawCircle(Color.Black, radius = 1.8f, center = beadPos, blendMode = BlendMode.Clear)

                    // Tunnel ribbon, steered arrowhead, and chasing packet bead
                    drawPath(ribbonPath, tunnelColor, style = shaftStroke)
                    drawPath(headPath, tunnelColor, style = Fill)
                    drawCircle(tunnelColor, radius = 0.9f, center = beadPos)
                }
            }
        }
    }
}

private fun wrapDist(dist: Float, total: Float): Float {
    val m = dist % total
    return if (m < 0f) m + total else m
}

private fun PathMeasure.addWrappedSegment(start: Float, end: Float, dest: Path) {
    val total = length
    if (total <= 0f) return
    val span = (end - start).coerceIn(0f, total)
    if (span <= 1e-3f) return
    val s = wrapDist(start, total)
    if (s >= total - 1e-3f) {
        getSegment(0f, span, dest, startWithMoveTo = true)
        return
    }
    val e = s + span
    if (e <= total) {
        getSegment(s, e, dest, startWithMoveTo = true)
    } else {
        getSegment(s, total, dest, startWithMoveTo = true)
        val rem = e - total
        if (rem > 1e-3f) {
            getSegment(0f, rem, dest, startWithMoveTo = false)
        }
    }
}
