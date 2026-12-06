package com.claudewatch.wear

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Zero-dependency crisp Compose Canvas icons tailored for round Wear OS OLED displays.
 */
@Composable
fun WaveformIcon(
    color: Color,
    modifier: Modifier = Modifier,
    size: Dp = 13.dp,
) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = (w * 0.14f).coerceAtLeast(1.6f)
        val heights = floatArrayOf(0.42f, 0.84f, 0.56f)
        val xs = floatArrayOf(0.22f, 0.50f, 0.78f)
        for (i in 0..2) {
            val halfH = (h * heights[i]) / 2f
            val x = w * xs[i]
            drawLine(
                color = color,
                start = Offset(x, h / 2f - halfH),
                end = Offset(x, h / 2f + halfH),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
        }
    }
}

@Composable
fun GearIcon(
    color: Color,
    modifier: Modifier = Modifier,
    size: Dp = 13.dp,
) {
    Canvas(modifier = modifier.size(size)) {
        val c = Offset(this.size.width / 2f, this.size.height / 2f)
        val rOuter = this.size.minDimension * 0.42f
        val rInner = this.size.minDimension * 0.27f
        val stroke = (this.size.minDimension * 0.11f).coerceAtLeast(1.4f)
        drawCircle(color = color, radius = rInner, center = c, style = Stroke(width = stroke))
        for (i in 0 until 6) {
            val rad = (i * 60.0) * PI / 180.0
            val ux = cos(rad).toFloat()
            val uy = sin(rad).toFloat()
            drawLine(
                color = color,
                start = Offset(c.x + ux * (rInner + stroke * 0.35f), c.y + uy * (rInner + stroke * 0.35f)),
                end = Offset(c.x + ux * rOuter, c.y + uy * rOuter),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
        }
    }
}

@Composable
fun ChevronDownIcon(
    color: Color,
    modifier: Modifier = Modifier,
    size: Dp = 9.dp,
) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = (w * 0.16f).coerceAtLeast(1.3f)
        val path = Path().apply {
            moveTo(w * 0.18f, h * 0.32f)
            lineTo(w * 0.50f, h * 0.68f)
            lineTo(w * 0.82f, h * 0.32f)
        }
        drawPath(path, color = color, style = Stroke(width = stroke, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
fun ChevronRightIcon(
    color: Color,
    modifier: Modifier = Modifier,
    size: Dp = 10.dp,
) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = (w * 0.15f).coerceAtLeast(1.3f)
        val path = Path().apply {
            moveTo(w * 0.34f, h * 0.20f)
            lineTo(w * 0.68f, h * 0.50f)
            lineTo(w * 0.34f, h * 0.80f)
        }
        drawPath(path, color = color, style = Stroke(width = stroke, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
fun SpeakerMutedIcon(
    color: Color,
    modifier: Modifier = Modifier,
    size: Dp = 10.dp,
) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = (w * 0.13f).coerceAtLeast(1.3f)
        val body = Path().apply {
            moveTo(w * 0.14f, h * 0.38f)
            lineTo(w * 0.34f, h * 0.38f)
            lineTo(w * 0.56f, h * 0.20f)
            lineTo(w * 0.56f, h * 0.80f)
            lineTo(w * 0.34f, h * 0.62f)
            lineTo(w * 0.14f, h * 0.62f)
            close()
        }
        drawPath(body, color = color)
        drawLine(color = color, start = Offset(w * 0.68f, h * 0.34f), end = Offset(w * 0.90f, h * 0.66f), strokeWidth = stroke, cap = StrokeCap.Round)
        drawLine(color = color, start = Offset(w * 0.90f, h * 0.34f), end = Offset(w * 0.68f, h * 0.66f), strokeWidth = stroke, cap = StrokeCap.Round)
    }
}

@Composable
fun PlayIcon(
    color: Color,
    modifier: Modifier = Modifier,
    size: Dp = 11.dp,
) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val p = Path().apply {
            moveTo(w * 0.24f, h * 0.16f)
            lineTo(w * 0.84f, h * 0.50f)
            lineTo(w * 0.24f, h * 0.84f)
            close()
        }
        drawPath(p, color = color)
    }
}

@Composable
fun MicIcon(
    color: Color,
    modifier: Modifier = Modifier,
    size: Dp = 12.dp,
) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = (w * 0.12f).coerceAtLeast(1.3f)
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.34f, h * 0.12f),
            size = Size(w * 0.32f, h * 0.48f),
            cornerRadius = CornerRadius(w * 0.16f, w * 0.16f),
        )
        drawArc(
            color = color,
            startAngle = 0f,
            sweepAngle = 180f,
            useCenter = false,
            topLeft = Offset(w * 0.22f, h * 0.32f),
            size = Size(w * 0.56f, h * 0.42f),
            style = Stroke(width = stroke, cap = StrokeCap.Round),
        )
        drawLine(
            color = color,
            start = Offset(w * 0.50f, h * 0.74f),
            end = Offset(w * 0.50f, h * 0.90f),
            strokeWidth = stroke,
            cap = StrokeCap.Round,
        )
    }
}

/**
 * Draw-phase-only 5-bar voice level equalizer for the Response Text Card while listening.
 */
@Composable
fun LiveMicWaveformBars(
    levelProvider: () -> Float,
    color: Color,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(width = 28.dp, height = 14.dp)) {
        val lvl = levelProvider().coerceIn(0.08f, 1f)
        val w = this.size.width
        val h = this.size.height
        val weights = floatArrayOf(0.45f, 0.78f, 1.0f, 0.72f, 0.48f)
        val barW = (w / 9f).coerceAtLeast(2f)
        val gap = (w - barW * weights.size) / (weights.size - 1)
        for (i in weights.indices) {
            val barH = (h * (0.24f + 0.76f * lvl * weights[i])).coerceIn(3f, h)
            val x = i * (barW + gap) + barW / 2f
            drawLine(
                color = color,
                start = Offset(x, (h - barH) / 2f),
                end = Offset(x, (h + barH) / 2f),
                strokeWidth = barW,
                cap = StrokeCap.Round,
            )
        }
    }
}
