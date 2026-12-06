package com.claudewatch.wear

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

enum class LogoMotionState {
    IDLE,       // Static resting emblem (0% animation battery drain)
    CONV_LIVE,  // Hands-Free Live mode standby: calm 2400ms terracotta breathing halo
    LISTENING,  // Mic active: expanding coral ripples + voice-reactive petals
    THINKING,   // Claude reasoning/working: smooth petal wave + chronograph bezel arc
    SPEAKING,   // Claude speaking on speaker: rhythmic TTS-envelope petal bloom + warm aura
}

private data class StarPetal(
    val angleDeg: Float,
    val outerRadius: Float,
    val tipHalfWidth: Float,
    val baseHalfWidth: Float,
)

private val CLAUDE_WATCH_PETALS = listOf(
    StarPetal(0f,   20.2f, 2.05f, 0.92f),
    StarPetal(32f,  17.4f, 1.80f, 0.85f),
    StarPetal(65f,  19.6f, 2.00f, 0.90f),
    StarPetal(99f,  17.8f, 1.85f, 0.85f),
    StarPetal(131f, 20.0f, 2.05f, 0.92f),
    StarPetal(165f, 17.2f, 1.80f, 0.85f),
    StarPetal(198f, 19.8f, 2.00f, 0.90f),
    StarPetal(231f, 17.6f, 1.82f, 0.85f),
    StarPetal(264f, 19.9f, 2.02f, 0.90f),
    StarPetal(297f, 17.3f, 1.80f, 0.85f),
    StarPetal(329f, 19.3f, 1.95f, 0.88f),
)

private val BEZEL_ARCS = listOf(-79f to 63f, 16f to 63f, 101f to 68f, 191f to 68f)

/**
 * Draw-phase-only, zero-allocation flagship Wear OS Claude Watch hero medallion (v0.3.3).
 *
 * - Reads `audioLevelProvider()` and animated State<Float> values strictly inside Canvas draw phase
 *   (zero recompositions per 20ms audio frame!).
 * - Reuses a single `Path()` with `rewind()` across all 11 petals (zero GC churn on watch CPU).
 * - Adds tactile `graphicsLayer` press scale, `CONV_LIVE` calm breathing halo, and `armingProgress`
 *   380ms clockwise re-arming ring for Hands-Free Conversation Mode.
 */
@Composable
fun ClaudeWatchLogoButton(
    motionState: LogoMotionState,
    audioLevelProvider: () -> Float,
    connected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    size: Dp = 74.dp,
    armingProgress: Float = 0f,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val pressScale by animateFloatAsState(
        targetValue = if (pressed) 0.93f else 1f,
        animationSpec = spring(dampingRatio = 0.6f, stiffness = 520f),
        label = "logoPressScale",
    )

    val petalPath = remember { Path() }

    // Only run InfiniteTransition when non-IDLE (0% battery drain while resting!)
    val spinState = if (motionState != LogoMotionState.IDLE) {
        val infinite = rememberInfiniteTransition(label = "claudeWatchLogoMotion")
        val spin = infinite.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = when (motionState) {
                        LogoMotionState.THINKING -> 2600
                        LogoMotionState.SPEAKING -> 7200
                        LogoMotionState.CONV_LIVE -> 14000
                        else -> 8800
                    },
                    easing = LinearEasing,
                ),
                repeatMode = RepeatMode.Restart,
            ),
            label = "spin",
        )
        val wave = infinite.animateFloat(
            initialValue = 0f,
            targetValue = (2.0 * PI).toFloat(),
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = if (motionState == LogoMotionState.CONV_LIVE) 2400 else 1500, easing = LinearEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "wave",
        )
        val ripple = infinite.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1550, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "ripple",
        )
        val pulse = infinite.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = if (motionState == LogoMotionState.CONV_LIVE) 2400 else 900, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "pulse",
        )
        QuadStates(spin, wave, ripple, pulse)
    } else null

    val desc = when (motionState) {
        LogoMotionState.LISTENING -> "Listening, tap to send"
        LogoMotionState.THINKING -> "Claude is working"
        LogoMotionState.SPEAKING -> "Claude is speaking, tap to interrupt"
        LogoMotionState.CONV_LIVE -> "Live conversation active, tap to speak"
        LogoMotionState.IDLE -> "Tap to speak to Claude"
    }

    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .size(size)
            .graphicsLayer {
                scaleX = pressScale
                scaleY = pressScale
            }
            .semantics { contentDescription = desc }
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            ),
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val spinDeg = spinState?.spin?.value ?: 0f
            val wavePhase = spinState?.wave?.value ?: 0f
            val ripplePhase = spinState?.ripple?.value ?: 0f
            val pulseFactor = spinState?.pulse?.value ?: 0f
            val audio = if (motionState == LogoMotionState.LISTENING || motionState == LogoMotionState.SPEAKING) {
                audioLevelProvider().coerceIn(0f, 1f)
            } else 0f

            val canvasMin = this.size.minDimension
            val center = Offset(this.size.width / 2f, this.size.height / 2f)
            val diskRadius = canvasMin * 0.39f
            val unit = diskRadius / 36f

            // 1. Ambient outer halo / acoustic ripples
            when (motionState) {
                LogoMotionState.LISTENING -> {
                    for (ringIdx in 0..1) {
                        val p = (ripplePhase + ringIdx * 0.5f) % 1f
                        val r = (diskRadius * (1.03f + p * (0.21f + audio * 0.05f))).coerceAtMost(canvasMin * 0.495f)
                        val alpha = (1f - p) * (0.48f + audio * 0.36f)
                        drawCircle(
                            color = Color(0xFFEF5B44).copy(alpha = alpha.coerceIn(0f, 0.88f)),
                            radius = r,
                            center = center,
                            style = Stroke(width = (2.1f * unit).coerceAtLeast(1.5f)),
                        )
                    }
                }
                LogoMotionState.SPEAKING -> {
                    val auraR = (diskRadius * (1.13f + pulseFactor * 0.05f + audio * 0.09f)).coerceAtMost(canvasMin * 0.495f)
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(
                                Color(0xFFE89272).copy(alpha = 0.40f + audio * 0.28f),
                                Color(0xFFD97757).copy(alpha = 0.14f + audio * 0.12f),
                                Color.Transparent,
                            ),
                            center = center,
                            radius = auraR,
                        ),
                        radius = auraR,
                        center = center,
                    )
                }
                LogoMotionState.THINKING -> {
                    drawCircle(
                        color = Color(0xFFE6B86A).copy(alpha = 0.20f + pulseFactor * 0.14f),
                        radius = diskRadius * (1.08f + pulseFactor * 0.04f),
                        center = center,
                        style = Stroke(width = 1.6f * unit),
                    )
                }
                LogoMotionState.CONV_LIVE -> {
                    val haloR = (diskRadius * (1.10f + pulseFactor * 0.08f)).coerceAtMost(canvasMin * 0.49f)
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(
                                Color(0xFFE89272).copy(alpha = 0.14f + pulseFactor * 0.14f),
                                Color(0xFFD97757).copy(alpha = 0.06f + pulseFactor * 0.06f),
                                Color.Transparent,
                            ),
                            center = center,
                            radius = haloR,
                        ),
                        radius = haloR,
                        center = center,
                    )
                    drawCircle(
                        color = Color(0xFFE89272).copy(alpha = 0.30f + pulseFactor * 0.22f),
                        radius = diskRadius * 1.07f,
                        center = center,
                        style = Stroke(width = (1.3f * unit).coerceAtLeast(1.2f)),
                    )
                }
                LogoMotionState.IDLE -> Unit
            }

            // 1b. Post-TTS 380ms clockwise re-arming arc in Live Conversation Mode
            if (armingProgress > 0.01f) {
                val ringR = diskRadius * 1.13f
                drawArc(
                    color = Color(0xFFE89272).copy(alpha = 0.90f),
                    startAngle = -90f,
                    sweepAngle = 360f * armingProgress.coerceIn(0f, 1f),
                    useCenter = false,
                    topLeft = Offset(center.x - ringR, center.y - ringR),
                    size = Size(ringR * 2f, ringR * 2f),
                    style = Stroke(width = (2.1f * unit).coerceAtLeast(2f), cap = StrokeCap.Round),
                )
            }

            // 2. Warm Obsidian & Terracotta watch dial medallion
            val topColor = when {
                motionState == LogoMotionState.LISTENING -> Color(0xFFF2785E)
                !connected -> Color(0xFF8C5B4B)
                else -> Color(0xFFE89272)
            }
            val midColor = when {
                motionState == LogoMotionState.LISTENING -> Color(0xFFEF5B44)
                !connected -> Color(0xFF6B4337)
                else -> Color(0xFFD97757)
            }
            val bottomColor = when {
                motionState == LogoMotionState.LISTENING -> Color(0xFFB53624)
                !connected -> Color(0xFF472C24)
                else -> Color(0xFFB35334)
            }
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(topColor, midColor, bottomColor),
                    center = Offset(center.x - 4f * unit, center.y - 12f * unit),
                    radius = diskRadius * 1.75f,
                ),
                radius = diskRadius,
                center = center,
            )

            // 3. Segmented chronograph bezel arcs
            val bezelRadius = 26.8f * unit
            val bezelTopLeft = Offset(center.x - bezelRadius, center.y - bezelRadius)
            val bezelSize = Size(bezelRadius * 2f, bezelRadius * 2f)
            val bezelStroke = Stroke(width = 1.9f * unit, cap = StrokeCap.Round)
            val bezelAlpha = if (motionState == LogoMotionState.IDLE) 0.40f else 0.32f
            for ((startDeg, sweepDeg) in BEZEL_ARCS) {
                drawArc(
                    color = Color(0xFFFAF6F0).copy(alpha = bezelAlpha),
                    startAngle = startDeg,
                    sweepAngle = sweepDeg,
                    useCenter = false,
                    topLeft = bezelTopLeft,
                    size = bezelSize,
                    style = bezelStroke,
                )
            }

            if (motionState == LogoMotionState.THINKING) {
                drawArc(
                    color = Color(0xFFFAF6F0).copy(alpha = 0.94f),
                    startAngle = spinDeg - 90f,
                    sweepAngle = 72f,
                    useCenter = false,
                    topLeft = bezelTopLeft,
                    size = bezelSize,
                    style = Stroke(width = 2.4f * unit, cap = StrokeCap.Round),
                )
            } else if (motionState == LogoMotionState.SPEAKING) {
                val sweep = 42f + audio * 78f + pulseFactor * 16f
                drawArc(
                    color = Color(0xFFFAF6F0).copy(alpha = 0.84f),
                    startAngle = spinDeg - 90f - sweep / 2f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = bezelTopLeft,
                    size = bezelSize,
                    style = Stroke(width = 2.2f * unit, cap = StrokeCap.Round),
                )
            }

            // 4. Cardinal 12 / 6 / 9 watch markers + 3 o'clock tactile crown
            val tickColor = Color(0xFFFAF6F0).copy(alpha = 0.90f)
            val tickStroke = 2.2f * unit
            drawLine(tickColor, Offset(center.x, center.y - 29.6f * unit), Offset(center.x, center.y - 25.2f * unit), tickStroke, StrokeCap.Round)
            drawLine(tickColor, Offset(center.x, center.y + 25.2f * unit), Offset(center.x, center.y + 29.6f * unit), tickStroke, StrokeCap.Round)
            drawLine(tickColor, Offset(center.x - 29.6f * unit, center.y), Offset(center.x - 25.2f * unit, center.y), tickStroke, StrokeCap.Round)

            val crownW = 4.3f * unit
            val crownH = (10.4f + if (motionState == LogoMotionState.LISTENING) pulseFactor * 1.4f else 0f) * unit
            val crownColor = if (motionState == LogoMotionState.LISTENING) Color(0xFFFFE4DB) else Color(0xFFFAF6F0).copy(alpha = 0.95f)
            drawRoundRect(
                color = crownColor,
                topLeft = Offset(center.x + 26.2f * unit, center.y - crownH / 2f),
                size = Size(crownW, crownH),
                cornerRadius = CornerRadius(2.0f * unit, 2.0f * unit),
            )

            // 5. 11 tapered starburst petals reusing `petalPath` (0 allocations per frame!)
            val rotationOffset = when (motionState) {
                LogoMotionState.THINKING -> spinDeg * 0.5f
                LogoMotionState.SPEAKING -> sin(wavePhase.toDouble()).toFloat() * 5.5f
                LogoMotionState.LISTENING -> sin(wavePhase.toDouble()).toFloat() * 2.5f
                LogoMotionState.CONV_LIVE -> sin(wavePhase.toDouble()).toFloat() * 1.6f
                LogoMotionState.IDLE -> 0f
            }

            CLAUDE_WATCH_PETALS.forEachIndexed { idx, petal ->
                val phaseOffset = idx * (2.0 * PI / CLAUDE_WATCH_PETALS.size)
                val waveVal = sin(wavePhase.toDouble() - phaseOffset).toFloat()
                val harmonicVal = sin(wavePhase.toDouble() * 1.7 + phaseOffset * 2.0).toFloat()

                val radialStretch = when (motionState) {
                    LogoMotionState.IDLE -> 1f
                    LogoMotionState.CONV_LIVE -> 0.98f + 0.04f * ((waveVal + 1f) * 0.5f)
                    LogoMotionState.LISTENING -> 0.94f + 0.14f * audio + (0.06f + 0.12f * audio) * ((waveVal + 1f) * 0.5f)
                    LogoMotionState.THINKING -> 0.89f + 0.14f * ((waveVal + 1f) * 0.5f)
                    LogoMotionState.SPEAKING -> 0.90f + 0.16f * audio + (0.08f + 0.12f * audio) * ((harmonicVal + 1f) * 0.5f)
                }

                val petalAlpha = when (motionState) {
                    LogoMotionState.THINKING -> 0.78f + 0.22f * ((waveVal + 1f) * 0.5f)
                    else -> 0.98f
                }

                val rInner = (4.4f * if (motionState == LogoMotionState.SPEAKING) (1f - audio * 0.10f) else 1f) * unit
                val rOuter = (petal.outerRadius * radialStretch).coerceAtMost(22.6f) * unit
                val wBase = petal.baseHalfWidth * unit
                val wTip = petal.tipHalfWidth * (if (motionState == LogoMotionState.SPEAKING) 1f + audio * 0.08f else 1f) * unit

                drawTaperedPetalReusing(
                    path = petalPath,
                    center = center,
                    angleDeg = petal.angleDeg + rotationOffset,
                    rInner = rInner,
                    rOuter = rOuter,
                    wBase = wBase,
                    wTip = wTip,
                    color = Color(0xFFFAF6F0).copy(alpha = petalAlpha),
                )
            }
        }
    }
}

private class QuadStates(
    val spin: androidx.compose.runtime.State<Float>,
    val wave: androidx.compose.runtime.State<Float>,
    val ripple: androidx.compose.runtime.State<Float>,
    val pulse: androidx.compose.runtime.State<Float>,
)

private fun DrawScope.drawTaperedPetalReusing(
    path: Path,
    center: Offset,
    angleDeg: Float,
    rInner: Float,
    rOuter: Float,
    wBase: Float,
    wTip: Float,
    color: Color,
) {
    val rad = Math.toRadians((angleDeg - 90f).toDouble())
    val ux = cos(rad).toFloat()
    val uy = sin(rad).toFloat()
    val px = -uy
    val py = ux

    val rCap = (rOuter - wTip).coerceAtLeast(rInner + 1f)
    val bx1 = center.x + ux * rInner + px * wBase
    val by1 = center.y + uy * rInner + py * wBase
    val bx2 = center.x + ux * rInner - px * wBase
    val by2 = center.y + uy * rInner - py * wBase
    val tx1 = center.x + ux * rCap + px * wTip
    val ty1 = center.y + uy * rCap + py * wTip
    val tx2 = center.x + ux * rCap - px * wTip
    val ty2 = center.y + uy * rCap - py * wTip

    path.rewind()
    path.moveTo(bx1, by1)
    path.lineTo(tx1, ty1)
    path.quadraticTo(
        center.x + ux * (rOuter + wTip * 0.35f),
        center.y + uy * (rOuter + wTip * 0.35f),
        tx2,
        ty2,
    )
    path.lineTo(bx2, by2)
    path.quadraticTo(
        center.x + ux * (rInner - wBase * 0.35f),
        center.y + uy * (rInner - wBase * 0.35f),
        bx1,
        by1,
    )
    path.close()
    drawPath(path = path, color = color)
}
