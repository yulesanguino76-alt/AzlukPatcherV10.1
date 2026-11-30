package com.azluk.patcher.ui.screens

import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.draw.*
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.*
import com.azluk.patcher.R
import com.azluk.patcher.ui.theme.*
import com.azluk.patcher.viewmodel.PerformanceTier
import com.azluk.patcher.viewmodel.SystemProfile
import kotlinx.coroutines.delay

@Composable
fun SplashScreen(profile: SystemProfile, onComplete: () -> Unit) {

    val inf = rememberInfiniteTransition(label = "splash")
    val pulse    by inf.animateFloat(0.3f, 1f,
        infiniteRepeatable(tween(1200, easing = FastOutSlowInEasing), RepeatMode.Reverse), "pulse")
    val ring1    by inf.animateFloat(0f, 1f,
        infiniteRepeatable(tween(2200, easing = LinearEasing), RepeatMode.Restart), "ring1")
    val ring2    by inf.animateFloat(0f, 1f,
        infiniteRepeatable(tween(3100, easing = LinearEasing), RepeatMode.Restart), "ring2")
    val scanline by inf.animateFloat(0f, 1f,
        infiniteRepeatable(tween(2500, easing = LinearEasing), RepeatMode.Restart), "scan")
    // Orbit ring rotation
    val orbit    by inf.animateFloat(0f, 360f,
        infiniteRepeatable(tween(6000, easing = LinearEasing), RepeatMode.Restart), "orbit")

    LaunchedEffect(profile.isReady) {
        if (profile.isReady) { delay(900); onComplete() }
    }

    Box(
        Modifier
            .fillMaxSize()
            .background(VoidBlack)
            .drawBehind {
                // Global ambient glow — matches logo aura
                drawCircle(
                    brush  = Brush.radialGradient(
                        listOf(NeonBlue.copy(pulse * 0.12f), Color.Transparent),
                        radius = size.minDimension * 0.65f,
                        center = Offset(size.width * 0.5f, size.height * 0.28f)
                    ),
                    radius = size.minDimension * 0.65f,
                    center = Offset(size.width * 0.5f, size.height * 0.28f)
                )
                // Scanlines
                val lh = 3.dp.toPx(); val gap = 7.dp.toPx()
                val off = (scanline * (lh + gap)) % (lh + gap)
                var y = -off
                while (y < size.height) {
                    drawRect(NeonBlueMid.copy(0.015f), Offset(0f, y), Size(size.width, lh))
                    y += lh + gap
                }
            },
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(0.dp)
        ) {

            // ── Logo section ──────────────────────────────────────────────────
            Box(Modifier.size(200.dp), contentAlignment = Alignment.Center) {

                // Ring 1 — expanding neon blue
                Box(
                    Modifier
                        .size((130 + ring1 * 70).dp)
                        .alpha((1f - ring1) * 0.6f)
                        .drawBehind {
                            drawCircle(
                                color = NeonBlueMid,
                                style = Stroke(1.5.dp.toPx()),
                                radius = size.minDimension / 2f
                            )
                        }
                )

                // Ring 2 — expanding cyan, offset phase
                Box(
                    Modifier
                        .size((110 + ring2 * 90).dp)
                        .alpha((1f - ring2) * 0.4f)
                        .drawBehind {
                            drawCircle(
                                color = NeonCyan,
                                style = Stroke(1.dp.toPx()),
                                radius = size.minDimension / 2f
                            )
                        }
                )

                // Orbit ellipse — rotates around logo
                Box(
                    Modifier
                        .size(160.dp)
                        .rotate(orbit)
                        .drawBehind {
                            drawOval(
                                color  = NeonBlueMid.copy(pulse * 0.5f),
                                style  = Stroke(1.dp.toPx()),
                                size   = Size(size.width, size.height * 0.35f),
                                topLeft = Offset(0f, size.height * 0.325f)
                            )
                        }
                )

                // Core glow behind logo
                Box(
                    Modifier
                        .size(130.dp)
                        .drawBehind {
                            drawCircle(
                                brush  = Brush.radialGradient(
                                    listOf(NeonBlueMid.copy(pulse * 0.45f), NeonBlue.copy(pulse * 0.1f), Color.Transparent)
                                ),
                                radius = size.minDimension
                            )
                        }
                )

                // ── TRANSPARENT LOGO — static, no rotation ────────────────
                Image(
                    painter            = painterResource(R.drawable.azluk_logo_transparent),
                    contentDescription = "AzlukPatcher",
                    modifier           = Modifier.size(120.dp)
                )

                // Crown sparkles (small diamond shapes at corners)
                val sparkleAlpha by inf.animateFloat(0f, 1f,
                    infiniteRepeatable(tween(800, easing = FastOutSlowInEasing), RepeatMode.Reverse), "sp")

                listOf(
                    Offset(-55f, -60f), Offset(60f, -55f),
                    Offset(65f, 20f),   Offset(-60f, 25f)
                ).forEachIndexed { idx, off ->
                    Box(
                        Modifier
                            .offset(off.x.dp, off.y.dp)
                            .size(6.dp)
                            .alpha(if (idx % 2 == 0) sparkleAlpha * 0.8f else (1f - sparkleAlpha) * 0.8f)
                            .drawBehind {
                                // Diamond sparkle
                                val cx = size.width / 2f; val cy = size.height / 2f
                                val r  = size.minDimension / 2f
                                val path = Path().apply {
                                    moveTo(cx, cy - r)
                                    lineTo(cx + r * 0.4f, cy)
                                    lineTo(cx, cy + r)
                                    lineTo(cx - r * 0.4f, cy)
                                    close()
                                }
                                drawPath(path, NeonWhite)
                            }
                    )
                }
            }

            Spacer(Modifier.height(16.dp))

            // App name
            Text(
                "AzlukPatcher",
                color         = NeonWhite,
                fontSize      = 32.sp,
                fontWeight    = FontWeight.Black,
                letterSpacing = (-1).sp
            )

            Spacer(Modifier.height(6.dp))

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment     = Alignment.CenterVertically
            ) {
                Box(
                    Modifier
                        .background(
                            Brush.horizontalGradient(listOf(NeonBlue, NeonBlueBright)),
                            RoundedCornerShape(5.dp)
                        )
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text("V10", color = VoidBlack, fontSize = 11.sp, fontWeight = FontWeight.Black)
                }
                Text("by Azluk", color = TextDim, fontSize = 11.sp)
            }

            Spacer(Modifier.height(44.dp))

            // ── System check card ─────────────────────────────────────────────
            Box(
                Modifier
                    .width(310.dp)
                    .drawBehind {
                        drawRoundRect(DeepNavy, cornerRadius = androidx.compose.ui.geometry.CornerRadius(20.dp.toPx()))
                        drawRoundRect(
                            Brush.horizontalGradient(
                                listOf(NeonBlue.copy(0.3f), NeonBlueBright.copy(pulse * 0.6f), NeonBlue.copy(0.3f))
                            ),
                            cornerRadius = androidx.compose.ui.geometry.CornerRadius(20.dp.toPx()),
                            style = Stroke(1.dp.toPx())
                        )
                    }
                    .padding(18.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(11.dp)) {
                    NeonCheckRow("System",      profile.androidApi > 0,
                        if (profile.androidApi > 0) "Android API ${profile.androidApi}" else "…")
                    NeonCheckRow("CPU",         profile.cpuCores > 0,
                        if (profile.cpuCores > 0) "${profile.cpuCores} cores · ${profile.arch}" else "…")
                    NeonCheckRow("RAM",         profile.ramTotalMb > 0,
                        if (profile.ramTotalMb > 0) "${profile.ramFreeMb}/${profile.ramTotalMb} MB" else "…")
                    NeonCheckRow("Storage",     profile.storageFreeGb > 0,
                        if (profile.storageFreeGb > 0) "${"%.1f".format(profile.storageFreeGb)} GB free" else "…")
                    NeonCheckRow("Root",        profile.isReady,
                        if (!profile.isReady) "…"
                        else if (profile.hasRoot) "✓ ${profile.rootMethod}" else "Not rooted")
                    NeonCheckRow("Engine",      profile.isReady,
                        if (!profile.isReady) "…"
                        else when (profile.performanceTier) {
                            PerformanceTier.HIGH   -> "HIGH — 4 parallel workers"
                            PerformanceTier.MEDIUM -> "MEDIUM — 2 workers"
                            PerformanceTier.LOW    -> "LOW — sequential"
                        })
                }
            }

            // Warnings
            profile.warnings.forEach { w ->
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Warning, null, tint = NeonOrange, modifier = Modifier.size(13.dp))
                    Text(w, color = NeonOrange, fontSize = 11.sp)
                }
            }

            Spacer(Modifier.height(28.dp))

            // Progress / ready
            if (!profile.isReady) {
                Box(
                    Modifier
                        .width(220.dp)
                        .height(2.dp)
                        .drawBehind {
                            drawRect(DeepNavy2)
                            // Animated fill
                            drawRect(
                                brush = Brush.horizontalGradient(
                                    listOf(Color.Transparent, NeonBlueBright, NeonCyan, Color.Transparent),
                                    startX = size.width * (pulse - 0.3f).coerceAtLeast(0f),
                                    endX   = size.width * (pulse + 0.1f).coerceAtMost(1f)
                                )
                            )
                        }
                )
                Spacer(Modifier.height(10.dp))
                Text("Initializing…", color = TextDim, fontSize = 11.sp)
            } else {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment     = Alignment.CenterVertically
                ) {
                    Icon(Icons.Default.CheckCircle, null, tint = NeonGreen, modifier = Modifier.size(16.dp))
                    Text(
                        "READY",
                        color         = NeonGreen,
                        fontSize      = 13.sp,
                        fontWeight    = FontWeight.Black,
                        letterSpacing = 2.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun NeonCheckRow(label: String, done: Boolean, value: String) {
    val alpha by animateFloatAsState(if (done) 1f else 0.4f, tween(400), label = "row_$label")
    Row(
        Modifier.fillMaxWidth().alpha(alpha),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment     = Alignment.CenterVertically
    ) {
        Text(label, color = TextDim, fontSize = 12.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                value,
                color      = if (done) NeonWhite else TextDim,
                fontSize   = 12.sp,
                fontWeight = if (done) FontWeight.SemiBold else FontWeight.Normal
            )
            if (done) {
                Icon(Icons.Default.CheckCircle, null, tint = NeonGreen, modifier = Modifier.size(13.dp))
            } else {
                CircularProgressIndicator(Modifier.size(11.dp), color = NeonBlueMid, strokeWidth = 1.5.dp)
            }
        }
    }
}
