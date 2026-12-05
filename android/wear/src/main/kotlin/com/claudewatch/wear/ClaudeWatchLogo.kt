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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

enum class LogoMotionState {
    IDLE,       // Static resting emblem (zero continuous animation -> saves Watch battery!)
    LISTENING,  // Mic active: expanding acoustic ripples + coral-red crown + voice-reactive petals
    THINKING,   // Claude reasoning/working: organic petal wave + smooth rotation + sweeping bezel arc
    SPEAKING,   // Claude speaking on speaker: rhythmic TTS-envelope petal bloom + warm pulsing aura
}

private data class StarPetal(
    val angleDeg: Float,
    val outerRadius: Float,
    val tipHalfWidth: Float,
    val baseHalfWidth: Float,
)

// Exact match to ic_launcher_foreground.xml (viewport coordinates normalized against radius 36f)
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

/**
 * Interactive, battery-smart animated Claude Watch logo for Wear OS.
 *
 * - In IDLE, no infinite transitions run (0% animation battery cost).
 * - When a conversation is active (LISTENING / THINKING / SPEAKING), drives smooth 60fps
 *   hardware-accelerated Compose Canvas motion paired with real-time mic/speaker RMS levels.
 */
@Composable
fun ClaudeWatchLogoButton(
    motionState: LogoMotionState,
    audioLevel: Float,
    connected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    size: Dp = 94.dp,
) {
    val smoothAudio by animateFloatAsState(
        targetValue = if (motionState == LogoMotionState.LISTENING || motionState == LogoMotionState.SPEAKING) {
            audioLevel.coerceIn(0f, 1f)
        } else 0f,
        animationSpec = spring(dampingRatio = 0.65f, stiffness = 420f),
        label = "logoAudioLevel",
    )

    // Only run InfiniteTransition when a conversation is actively on (battery-friendly!)
    val spinDeg: Float
    val wavePhase: Float
    val ripplePhase: Float
    val pulseFactor: Float
    if (motionState != LogoMotionState.IDLE) {
        val infinite = rememberInfiniteTransition(label = "claudeWatchLogoMotion")
        val spin by infinite.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = when (motionState) {
                        LogoMotionState.THINKING -> 2800
                        LogoMotionState.SPEAKING -> 7500
                        else -> 9000
                    },
                    easing = LinearEasing,
                ),
                repeatMode = RepeatMode.Restart,
            ),
            label = "spin",
        )
        val wave by infinite.animateFloat(
            initialValue = 0f,
            targetValue = (2.0 * PI).toFloat(),
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1500, easing = LinearEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "wave",
        )
        val ripple by infinite.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1600, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "ripple",
        )
        val pulse by infinite.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 900, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "pulse",
        )
        spinDeg = spin
        wavePhase = wave
        ripplePhase = ripple
        pulseFactor = pulse
    } else {
        spinDeg = 0f
        wavePhase = 0f
        ripplePhase = 0f
        pulseFactor = 0f
    }

    val desc = when (motionState) {
        LogoMotionState.LISTENING -> "Listening, tap to send"
        LogoMotionState.THINKING -> "Claude is thinking"
        LogoMotionState.SPEAKING -> "Claude is speaking, tap to interrupt"
        LogoMotionState.IDLE -> "Tap to speak to Claude"
    }

    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .size(size)
            .semantics { contentDescription = desc }
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                role = Role.Button,
                onClick = onClick,
            ),
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val canvasMin = this.size.minDimension
            val center = Offset(this.size.width / 2f, this.size.height / 2f)
            // Leave outer ring headroom for acoustic ripples / speaking aura
            val diskRadius = canvasMin * 0.395f
            val unit = diskRadius / 36f // Maps 36-unit Wear OS icon radius cleanly to pixels

            // 1. Outer ambient aura / acoustic ripples (only while conversation is active)
            when (motionState) {
                LogoMotionState.LISTENING -> {
                    for (ringIdx in 0..1) {
                        val p = (ripplePhase + ringIdx * 0.5f) % 1f
                        val r = (diskRadius * (1.02f + p * (0.20f + smoothAudio * 0.05f))).coerceAtMost(canvasMin * 0.49f)
                        val alpha = (1f - p) * (0.45f + smoothAudio * 0.35f)
                        drawCircle(
                            color = Color(0xFFFF6E54).copy(alpha = alpha.coerceIn(0f, 0.85f)),
                            radius = r,
                            center = center,
                            style = Stroke(width = (2.1f * unit).coerceAtLeast(1.5f)),
                        )
                    }
                }
                LogoMotionState.SPEAKING -> {
                    val auraR = (diskRadius * (1.12f + pulseFactor * 0.06f + smoothAudio * 0.09f)).coerceAtMost(canvasMin * 0.495f)
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(
                                Color(0xFFE88B68).copy(alpha = 0.42f + smoothAudio * 0.28f),
                                Color(0xFFD97757).copy(alpha = 0.14f + smoothAudio * 0.12f),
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
                        color = Color(0xFFE08362).copy(alpha = 0.18f + pulseFactor * 0.12f),
                        radius = diskRadius * (1.07f + pulseFactor * 0.04f),
                        center = center,
                        style = Stroke(width = 1.6f * unit),
                    )
                }
                LogoMotionState.IDLE -> Unit
            }

            // 2. Main terracotta watch dial medallion
            val topColor = when {
                motionState == LogoMotionState.LISTENING -> Color(0xFFEA765A)
                !connected -> Color(0xFFA96A55)
                else -> Color(0xFFE48866)
            }
            val midColor = when {
                motionState == LogoMotionState.LISTENING -> Color(0xFFD6543E)
                !connected -> Color(0xFF8C5340)
                else -> Color(0xFFD97757)
            }
            val bottomColor = when {
                motionState == LogoMotionState.LISTENING -> Color(0xFFB33827)
                !connected -> Color(0xFF6B3D2E)
                else -> Color(0xFFBC593A)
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

            // 3. Segmented watch bezel arcs (matching ic_launcher_foreground.xml)
            val bezelRadius = 26.8f * unit
            val bezelTopLeft = Offset(center.x - bezelRadius, center.y - bezelRadius)
            val bezelSize = Size(bezelRadius * 2f, bezelRadius * 2f)
            val bezelStroke = Stroke(width = 1.9f * unit, cap = StrokeCap.Round)
            val bezelAlpha = if (motionState == LogoMotionState.IDLE) 0.42f else 0.34f
            for ((startDeg, sweepDeg) in listOf(-79f to 63f, 16f to 63f, 101f to 68f, 191f to 68f)) {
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

            // Active chronograph sweep arc on watch bezel when Thinking or Speaking
            if (motionState == LogoMotionState.THINKING) {
                drawArc(
                    color = Color(0xFFFAF6F0).copy(alpha = 0.92f),
                    startAngle = spinDeg - 90f,
                    sweepAngle = 72f,
                    useCenter = false,
                    topLeft = bezelTopLeft,
                    size = bezelSize,
                    style = Stroke(width = 2.4f * unit, cap = StrokeCap.Round),
                )
            } else if (motionState == LogoMotionState.SPEAKING) {
                val sweep = 42f + smoothAudio * 78f + pulseFactor * 16f
                drawArc(
                    color = Color(0xFFFAF6F0).copy(alpha = 0.80f),
                    startAngle = spinDeg - 90f - sweep / 2f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = bezelTopLeft,
                    size = bezelSize,
                    style = Stroke(width = 2.2f * unit, cap = StrokeCap.Round),
                )
            }

            // 4. Crisp 12, 6, and 9 o'clock cardinal watch markers
            val tickColor = Color(0xFFFAF6F0).copy(alpha = 0.92f)
            val tickStroke = 2.3f * unit
            // 12 o'clock
            drawLine(
                color = tickColor,
                start = Offset(center.x, center.y - 29.6f * unit),
                end = Offset(center.x, center.y - 25.2f * unit),
                strokeWidth = tickStroke,
                cap = StrokeCap.Round,
            )
            // 6 o'clock
            drawLine(
                color = tickColor,
                start = Offset(center.x, center.y + 25.2f * unit),
                end = Offset(center.x, center.y + 29.6f * unit),
                strokeWidth = tickStroke,
                cap = StrokeCap.Round,
            )
            // 9 o'clock
            drawLine(
                color = tickColor,
                start = Offset(center.x - 29.6f * unit, center.y),
                end = Offset(center.x - 25.2f * unit, center.y),
                strokeWidth = tickStroke,
                cap = StrokeCap.Round,
            )

            // 5. 3 o'clock tactile PTT watch crown (glows bright coral/cream when Listening)
            val crownW = 4.4f * unit
            val crownH = (10.4f + if (motionState == LogoMotionState.LISTENING) pulseFactor * 1.4f else 0f) * unit
            val crownColor = when (motionState) {
                LogoMotionState.LISTENING -> Color(0xFFFFE0D6)
                else -> Color(0xFFFAF6F0).copy(alpha = 0.96f)
            }
            drawRoundRect(
                color = crownColor,
                topLeft = Offset(center.x + 26.2f * unit, center.y - crownH / 2f),
                size = Size(crownW, crownH),
                cornerRadius = CornerRadius(2.0f * unit, 2.0f * unit),
            )

            // 6. 11 tapered organic Claude-inspired starburst petals with state-specific motion!
            val rotationOffset = when (motionState) {
                LogoMotionState.THINKING -> spinDeg * 0.5f // Graceful continuous spark rotation
                LogoMotionState.SPEAKING -> sin(wavePhase.toDouble()).toFloat() * 5.5f
                LogoMotionState.LISTENING -> sin(wavePhase.toDouble()).toFloat() * 2.5f
                LogoMotionState.IDLE -> 0f
            }

            CLAUDE_WATCH_PETALS.forEachIndexed { idx, petal ->
                val phaseOffset = idx * (2.0 * PI / CLAUDE_WATCH_PETALS.size)
                val waveVal = sin(wavePhase.toDouble() - phaseOffset).toFloat()
                val harmonicVal = sin(wavePhase.toDouble() * 1.7 + phaseOffset * 2.0).toFloat()

                val radialStretch = when (motionState) {
                    LogoMotionState.IDLE -> 1f
                    LogoMotionState.LISTENING -> 0.94f + 0.14f * smoothAudio + (0.06f + 0.12f * smoothAudio) * ((waveVal + 1f) * 0.5f)
                    LogoMotionState.THINKING -> 0.89f + 0.14f * ((waveVal + 1f) * 0.5f)
                    LogoMotionState.SPEAKING -> 0.90f + 0.16f * smoothAudio + (0.08f + 0.12f * smoothAudio) * ((harmonicVal + 1f) * 0.5f)
                }

                val petalAlpha = when (motionState) {
                    LogoMotionState.THINKING -> 0.78f + 0.22f * ((waveVal + 1f) * 0.5f)
                    else -> 0.98f
                }

                val rInner = (4.4f * if (motionState == LogoMotionState.SPEAKING) (1f - smoothAudio * 0.10f) else 1f) * unit
                val rOuter = (petal.outerRadius * radialStretch).coerceAtMost(22.6f) * unit
                val wBase = petal.baseHalfWidth * unit
                val wTip = petal.tipHalfWidth * (if (motionState == LogoMotionState.SPEAKING) 1f + smoothAudio * 0.08f else 1f) * unit

                drawTaperedPetal(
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

private fun DrawScope.drawTaperedPetal(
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

    val path = Path().apply {
        moveTo(bx1, by1)
        lineTo(tx1, ty1)
        // Smooth rounded tip cap
        quadraticTo(
            center.x + ux * (rOuter + wTip * 0.35f),
            center.y + uy * (rOuter + wTip * 0.35f),
            tx2,
            ty2,
        )
        lineTo(bx2, by2)
        // Smooth rounded inner base
        quadraticTo(
            center.x + ux * (rInner - wBase * 0.35f),
            center.y + uy * (rInner - wBase * 0.35f),
            bx1,
            by1,
        )
        close()
    }
    drawPath(path = path, color = color)
}
