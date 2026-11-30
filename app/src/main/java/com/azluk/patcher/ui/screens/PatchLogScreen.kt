package com.azluk.patcher.ui.screens

import android.app.PendingIntent
import android.content.*
import android.content.pm.PackageInstaller
import android.os.Build
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.draw.*
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.*
import androidx.compose.ui.unit.*
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavController
import com.azluk.patcher.core.*
import com.azluk.patcher.service.PatchService
import com.azluk.patcher.ui.theme.*
import com.azluk.patcher.viewmodel.PatchViewModel
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.util.zip.ZipInputStream

// ── Install helpers (single source of truth — do NOT duplicate in other files) ─

/**
 * Install a .apks/.xapk/.apkm container using MULTI_PACKAGE sessions (Android 7+).
 *
 * Root cause of the original bug: MODE_FULL_INSTALL with multiple APKs in one
 * session fails with INSTALL_FAILED_INVALID_APK on Android 10+. The correct API
 * is a parent session in MODE_MULTI_PACKAGE with one child session per APK.
 *
 * MODE_MULTI_PACKAGE = PackageInstaller.SessionParams.MODE_MULTI_PACKAGE = 2
 * Defined in API 29 (Android 10). On API 26-28 we fall back to MODE_FULL_INSTALL
 * with all APKs written into a single session, which works for base+density splits
 * but may fail for base+abi splits on some OEMs.
 */
fun doInstallContainerFixed(
    ctx:   Context,
    file:  File,
    vm:    PatchViewModel,
    onLog: (String) -> Unit
) {
    Thread {
        val pi = ctx.packageManager.packageInstaller

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // ── Android 10+ : MULTI_PACKAGE session ──────────────────────────
            val parentParams = PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_MULTI_PACKAGE
            )
            val parentId = pi.createSession(parentParams)
            val parent   = pi.openSession(parentId)
            val childIds = mutableListOf<Int>()
            var committed = false

            try {
                onLog("🔧 Multi-package session #$parentId")
                var apkCount = 0

                ZipInputStream(BufferedInputStream(FileInputStream(file), 256 * 1024)).use { zip ->
                    while (true) {
                        val entry = zip.nextEntry ?: break
                        if (entry.isDirectory || !entry.name.endsWith(".apk", true)) {
                            zip.closeEntry(); continue
                        }

                        val childParams = PackageInstaller.SessionParams(
                            PackageInstaller.SessionParams.MODE_FULL_INSTALL
                        )
                        val childId = pi.createSession(childParams)
                        val child   = pi.openSession(childId)

                        try {
                            child.openWrite(
                                "split_$apkCount.apk", 0,
                                if (entry.size > 0) entry.size else -1L
                            ).use { os ->
                                zip.copyTo(os, 65536)
                                child.fsync(os)
                            }
                            child.close()
                            parent.addChildSessionId(childId)
                            childIds.add(childId)
                            apkCount++
                            onLog("  ✅ ${entry.name} → child #$childId")
                        } catch (e: Exception) {
                            runCatching { child.abandon() }
                            throw e
                        }
                        zip.closeEntry()
                    }
                }

                if (apkCount == 0) throw IllegalStateException("No APK files in container")
                onLog("📦 $apkCount APKs staged")

                val ri    = Intent("com.azluk.patcher.INSTALL_RESULT").apply { setPackage(ctx.packageName) }
                val flags = pendingFlags()
                parent.commit(PendingIntent.getBroadcast(ctx, parentId, ri, flags).intentSender)
                parent.close()
                committed = true
                onLog("⏳ Waiting for installer…")

            } catch (e: Exception) {
                onLog("❌ ${e.message}")
                if (!committed) {
                    runCatching { parent.abandon() }
                    childIds.forEach { id -> runCatching { pi.openSession(id).abandon() } }
                }
                android.os.Handler(ctx.mainLooper).post { vm.onInstallResult(-1, e.message) }
            }

        } else {
            // ── Android 7-9 : single session, write all APKs ─────────────────
            val params    = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            val sessionId = pi.createSession(params)
            val session   = pi.openSession(sessionId)
            var committed = false

            try {
                onLog("🔧 Full-install session #$sessionId (API < 29 fallback)")
                var apkCount = 0

                ZipInputStream(BufferedInputStream(FileInputStream(file), 256 * 1024)).use { zip ->
                    while (true) {
                        val entry = zip.nextEntry ?: break
                        if (!entry.isDirectory && entry.name.endsWith(".apk", true)) {
                            session.openWrite(
                                "split_$apkCount.apk", 0,
                                if (entry.size > 0) entry.size else -1L
                            ).use { os ->
                                zip.copyTo(os, 65536)
                                session.fsync(os)
                            }
                            apkCount++
                            onLog("  ✅ ${entry.name}")
                        }
                        zip.closeEntry()
                    }
                }

                if (apkCount == 0) throw IllegalStateException("No APK files in container")
                onLog("📦 $apkCount APKs staged")

                val ri    = Intent("com.azluk.patcher.INSTALL_RESULT").apply { setPackage(ctx.packageName) }
                val flags = pendingFlags()
                session.commit(PendingIntent.getBroadcast(ctx, sessionId, ri, flags).intentSender)
                session.close()
                committed = true
                onLog("⏳ Waiting for installer…")

            } catch (e: Exception) {
                onLog("❌ ${e.message}")
                if (!committed) runCatching { session.abandon() }
                android.os.Handler(ctx.mainLooper).post { vm.onInstallResult(-1, e.message) }
            }
        }
    }.start()
}

fun installFileAuto(ctx: Context, file: File, vm: PatchViewModel) {
    if (!file.exists()) { Toast.makeText(ctx, "File not found", Toast.LENGTH_SHORT).show(); return }
    when (file.extension.lowercase()) {
        "xapk", "apkm", "apks" -> doInstallContainerFixed(ctx, file, vm, onLog = {})
        else                    -> doInstall(ctx, file, vm)
    }
}

fun doInstall(ctx: Context, file: File, vm: PatchViewModel) {
    if (!file.exists()) { Toast.makeText(ctx, "APK not found", Toast.LENGTH_SHORT).show(); return }
    try {
        val pi     = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        val sid    = pi.createSession(params)
        val s      = pi.openSession(sid)
        FileInputStream(file).use { fis ->
            s.openWrite("base.apk", 0, file.length()).use { os -> fis.copyTo(os, 65536); s.fsync(os) }
        }
        val ri = Intent("com.azluk.patcher.INSTALL_RESULT").apply { setPackage(ctx.packageName) }
        s.commit(PendingIntent.getBroadcast(ctx, sid, ri, pendingFlags()).intentSender)
        s.close()
    } catch (e: Exception) {
        Toast.makeText(ctx, "Install error: ${e.message}", Toast.LENGTH_LONG).show()
    }
}

fun systemInstall(ctx: Context, file: File) {
    if (!file.exists()) { Toast.makeText(ctx, "APK not found", Toast.LENGTH_SHORT).show(); return }
    try {
        val uri = androidx.core.content.FileProvider.getUriForFile(ctx, "${ctx.packageName}.provider", file)
        ctx.startActivity(Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        })
    } catch (e: Exception) {
        Toast.makeText(ctx, "Error: ${e.message}", Toast.LENGTH_LONG).show()
    }
}

private fun pendingFlags() =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
    else PendingIntent.FLAG_UPDATE_CURRENT

// ── PatchLogScreen ────────────────────────────────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PatchLogScreen(
    pkg: String,
    navController: NavController,
    vm: PatchViewModel = viewModel(LocalContext.current as ComponentActivity)
) {
    val ctx     = LocalContext.current
    val state   by vm.state.collectAsStateWithLifecycle()
    val logState = rememberLazyListState()

    // Start foreground Service — survives Activity death
    LaunchedEffect(pkg) {
        val patches = state.selectedPatches.toList()
        if (patches.isEmpty()) return@LaunchedEffect
        val intent = PatchService.buildIntent(ctx, pkg, patches, state.scannedFile?.absolutePath)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
            ctx.startForegroundService(intent)
        else
            ctx.startService(intent)
        vm.patchActiveSource(pkg)
    }

    val logLines = when (val ps = state.patchState) {
        is PatchState.Running -> ps.log
        is PatchState.Success -> ps.log
        is PatchState.Failure -> ps.log
        else                  -> emptyList()
    }
    val isRunning = state.patchState is PatchState.Running
    val isSuccess = state.patchState is PatchState.Success
    val isFailure = state.patchState is PatchState.Failure

    LaunchedEffect(logLines.size) {
        if (logLines.isNotEmpty()) logState.animateScrollToItem(logLines.size - 1)
    }

    val inf = rememberInfiniteTransition(label = "log_inf")
    val pulse by inf.animateFloat(
        0.4f, 1f,
        infiniteRepeatable(tween(1400, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "pulse"
    )

    DisposableEffect(Unit) {
        val filter   = IntentFilter("com.azluk.patcher.INSTALL_RESULT_LOCAL")
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, -999)
                val msg    = i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                    val confirm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
                        i.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                    else @Suppress("DEPRECATION") i.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                    confirm?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    confirm?.let { ctx.startActivity(it) }
                } else vm.onInstallResult(status, msg)
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
            ctx.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else ctx.registerReceiver(receiver, filter)
        onDispose { ctx.unregisterReceiver(receiver) }
    }

    fun copyLog() {
        if (logLines.isEmpty()) return
        val cb = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        cb.setPrimaryClip(android.content.ClipData.newPlainText("AzlukPatcher Log", logLines.joinToString("\n")))
        Toast.makeText(ctx, "Log copied! ✓", Toast.LENGTH_SHORT).show()
    }

    val bannerColor = when { isSuccess -> NeonGreen; isFailure -> NeonRed; else -> NeonBlueBright }
    val statusText  = when { isSuccess -> "PATCH COMPLETE"; isFailure -> "PATCH FAILED"; else -> "PATCHING…" }

    Scaffold(
        containerColor = VoidBlack,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(statusText, color = bannerColor, fontWeight = FontWeight.Black,
                            fontSize = 15.sp, letterSpacing = 1.sp)
                        Text(pkg, color = TextDim, fontSize = 10.sp, maxLines = 1)
                    }
                },
                navigationIcon = {
                    IconButton(onClick = {
                        if (isRunning) Toast.makeText(ctx, "Patch continues in background ✓", Toast.LENGTH_SHORT).show()
                        vm.resetPatch()
                        navController.popBackStack()
                    }) {
                        Icon(Icons.Default.ArrowBack, null,
                            tint = if (isRunning) NeonOrange else NeonBlueMid)
                    }
                },
                actions = {
                    if (isRunning) {
                        Box(
                            Modifier.padding(end = 4.dp)
                                .drawBehind {
                                    drawRoundRect(NeonOrange.copy(0.15f),
                                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(8.dp.toPx()))
                                    drawRoundRect(NeonOrange.copy(0.4f),
                                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(8.dp.toPx()),
                                        style = Stroke(0.5.dp.toPx()))
                                }
                                .padding(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Text("BG", color = NeonOrange, fontSize = 10.sp, fontWeight = FontWeight.Black)
                        }
                    }
                    if (logLines.isNotEmpty()) {
                        IconButton(onClick = ::copyLog) {
                            Icon(Icons.Default.ContentCopy, null, tint = NeonBlueMid)
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = DeepNavy)
            )
        }
    ) { padding ->
        Column(
            Modifier.fillMaxSize().background(VoidBlack).padding(padding).padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {

            // Status banner
            Box(
                Modifier.fillMaxWidth().drawBehind {
                    drawRoundRect(bannerColor.copy(0.08f),
                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()))
                    drawRoundRect(
                        bannerColor.copy(if (isRunning) pulse * 0.7f else 0.5f),
                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()),
                        style = Stroke(1.5.dp.toPx()))
                }.padding(14.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    when {
                        isRunning -> CircularProgressIndicator(Modifier.size(20.dp), color = bannerColor, strokeWidth = 2.dp)
                        isSuccess -> Icon(Icons.Default.CheckCircle, null, tint = NeonGreen, modifier = Modifier.size(20.dp))
                        isFailure -> Icon(Icons.Default.Error, null, tint = NeonRed, modifier = Modifier.size(20.dp))
                        else      -> Icon(Icons.Default.HourglassEmpty, null, tint = NeonBlueMid, modifier = Modifier.size(20.dp))
                    }
                    Column {
                        Text(statusText, color = bannerColor, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        if (isRunning) Text("Background service active — safe to leave ✓",
                            color = NeonOrange, fontSize = 11.sp)
                    }
                }
            }

            // Terminal log
            Box(
                Modifier.weight(1f).fillMaxWidth().drawBehind {
                    drawRoundRect(DeepNavy,
                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()))
                    drawRoundRect(
                        Brush.horizontalGradient(listOf(
                            NeonBlue.copy(0.3f), NeonBlueBright.copy(0.5f), NeonBlue.copy(0.3f)
                        )),
                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()),
                        style = Stroke(1.dp.toPx()))
                }.padding(12.dp)
            ) {
                Column {
                    Row(
                        Modifier.fillMaxWidth().padding(bottom = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(Modifier.size(8.dp).background(NeonRed, RoundedCornerShape(4.dp)))
                        Box(Modifier.size(8.dp).background(NeonOrange, RoundedCornerShape(4.dp)))
                        Box(Modifier.size(8.dp).background(NeonGreen, RoundedCornerShape(4.dp)))
                        Spacer(Modifier.width(4.dp))
                        Icon(Icons.Default.Terminal, null, tint = NeonBlueMid, modifier = Modifier.size(12.dp))
                        Text("azluk-engine", color = TextDim, fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                        if (logLines.isNotEmpty()) {
                            Text("${logLines.size}L", color = TextDim.copy(0.5f), fontSize = 9.sp)
                            Spacer(Modifier.width(4.dp))
                            Box(
                                Modifier.drawBehind {
                                    drawRoundRect(NeonBlueMid.copy(0.12f),
                                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(6.dp.toPx()))
                                    drawRoundRect(NeonBlueMid.copy(0.3f),
                                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(6.dp.toPx()),
                                        style = Stroke(0.5.dp.toPx()))
                                }.clickable { copyLog() }.padding(horizontal = 7.dp, vertical = 3.dp)
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(3.dp),
                                    verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.ContentCopy, null, tint = NeonBlueMid,
                                        modifier = Modifier.size(9.dp))
                                    Text("COPY", color = NeonBlueMid, fontSize = 9.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }

                    Box(Modifier.fillMaxWidth().height(0.5.dp).background(
                        Brush.horizontalGradient(listOf(Color.Transparent, NeonBlue.copy(0.4f), Color.Transparent))
                    ))
                    Spacer(Modifier.height(8.dp))

                    if (logLines.isEmpty() && isRunning) {
                        Row(verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CircularProgressIndicator(Modifier.size(11.dp), color = NeonBlueBright, strokeWidth = 1.5.dp)
                            Text("Starting engine…", color = TextDim, fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace)
                        }
                    } else {
                        LazyColumn(state = logState) {
                            items(logLines) { line ->
                                val lineColor = when {
                                    line.contains("[SUCCESS]") || line.contains("[OK]") -> NeonGreen
                                    line.contains("[ERROR]")  || line.startsWith("Error") -> NeonRed
                                    line.contains("Phase")    || line.contains("DEX")     -> NeonBlueBright
                                    line.contains("patched")  || line.contains("stub")    -> NeonCyan
                                    line.contains("nop")      || line.contains("skip")    -> NeonOrange
                                    else -> TextSecondary
                                }
                                Text("› $line", color = lineColor, fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace, lineHeight = 15.sp)
                            }
                        }
                    }
                }
            }

            // Install controls (success)
            if (isSuccess) {
                val outputPath = (state.patchState as PatchState.Success).outputPath

                Box(Modifier.fillMaxWidth().drawBehind {
                    drawRoundRect(DeepNavy2, cornerRadius = androidx.compose.ui.geometry.CornerRadius(12.dp.toPx()))
                    drawRoundRect(NeonGreen.copy(0.3f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(12.dp.toPx()),
                        style = Stroke(0.5.dp.toPx()))
                }.padding(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.InsertDriveFile, null, tint = NeonGreen, modifier = Modifier.size(14.dp))
                        Text(File(outputPath).name, color = NeonGreen, fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f), maxLines = 1)
                    }
                }

                // INSTALL
                Box(
                    Modifier.fillMaxWidth().height(50.dp).drawBehind {
                        drawRoundRect(Brush.horizontalGradient(listOf(NeonBlue, NeonBlueMid, NeonBlueBright)),
                            cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()))
                        drawRoundRect(NeonBlueBright.copy(pulse * 0.4f),
                            cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()),
                            style = Stroke(2.dp.toPx()))
                    }.clickable {
                        val f = File(outputPath)
                        when (f.extension.lowercase()) {
                            "xapk","apkm","apks" -> doInstallContainerFixed(ctx, f, vm, onLog = {})
                            else                 -> doInstall(ctx, f, vm)
                        }
                    },
                    contentAlignment = Alignment.Center
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.InstallMobile, null, tint = VoidBlack, modifier = Modifier.size(18.dp))
                        Text("INSTALL", color = VoidBlack, fontWeight = FontWeight.Black,
                            fontSize = 15.sp, letterSpacing = 2.sp)
                    }
                }

                // System installer
                Box(
                    Modifier.fillMaxWidth().height(42.dp).drawBehind {
                        drawRoundRect(DeepNavy2, cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()))
                        drawRoundRect(NeonBlue.copy(0.3f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()),
                            style = Stroke(0.5.dp.toPx()))
                    }.clickable { systemInstall(ctx, File(outputPath)) },
                    contentAlignment = Alignment.Center
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.OpenInNew, null, tint = TextSecondary, modifier = Modifier.size(14.dp))
                        Text("System Installer", color = TextSecondary, fontSize = 13.sp)
                    }
                }

                // Install result
                when (val ist = state.installState) {
                    is InstallState.Success -> {
                        Box(Modifier.fillMaxWidth().drawBehind {
                            drawRoundRect(NeonGreen.copy(0.08f),
                                cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()))
                            drawRoundRect(NeonGreen.copy(0.4f),
                                cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()),
                                style = Stroke(1.dp.toPx()))
                        }.padding(14.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp),
                                verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.CheckCircle, null, tint = NeonGreen, modifier = Modifier.size(20.dp))
                                Text("Installed successfully!", color = NeonGreen, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                    is InstallState.Failure -> {
                        Box(Modifier.fillMaxWidth().drawBehind {
                            drawRoundRect(NeonRed.copy(0.08f),
                                cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()))
                            drawRoundRect(NeonRed.copy(0.35f),
                                cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()),
                                style = Stroke(1.dp.toPx()))
                        }.padding(14.dp)) {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.Error, null, tint = NeonRed, modifier = Modifier.size(16.dp))
                                    Text(ist.code, color = NeonRed, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                }
                                Text(ist.message, color = NeonWhite, fontSize = 12.sp)
                                Text(ist.description, color = TextSecondary, fontSize = 11.sp)
                                val ai = state.aiDiagnosis
                                if (ai.loading) {
                                    Row(verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        CircularProgressIndicator(Modifier.size(11.dp), color = NeonBlueBright, strokeWidth = 1.5.dp)
                                        Text("Analyzing…", color = TextDim, fontSize = 11.sp)
                                    }
                                } else if (ai.suggestion.isNotEmpty()) {
                                    Box(Modifier.fillMaxWidth().height(0.5.dp).background(NeonRed.copy(0.3f)))
                                    Text(ai.suggestion, color = NeonWhite, fontSize = 11.sp, lineHeight = 17.sp)
                                }
                                if (ist.canRetry) {
                                    Box(
                                        Modifier.fillMaxWidth().height(40.dp).drawBehind {
                                            drawRoundRect(
                                                Brush.horizontalGradient(listOf(NeonBlue, NeonBlueBright)),
                                                cornerRadius = androidx.compose.ui.geometry.CornerRadius(10.dp.toPx()))
                                        }.clickable {
                                            val f = File(outputPath)
                                            when (f.extension.lowercase()) {
                                                "xapk","apkm","apks" -> doInstallContainerFixed(ctx, f, vm, onLog = {})
                                                else                 -> doInstall(ctx, f, vm)
                                            }
                                        },
                                        contentAlignment = Alignment.Center
                                    ) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            verticalAlignment = Alignment.CenterVertically) {
                                            Icon(Icons.Default.Refresh, null, tint = VoidBlack, modifier = Modifier.size(14.dp))
                                            Text("Retry Install", color = VoidBlack, fontWeight = FontWeight.Bold)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    else -> {}
                }
            }

            if (isFailure) {
                Box(
                    Modifier.fillMaxWidth().height(46.dp).drawBehind {
                        drawRoundRect(Brush.horizontalGradient(listOf(NeonBlue, NeonBlueBright)),
                            cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()))
                    }.clickable { vm.resetPatch(); navController.popBackStack() },
                    contentAlignment = Alignment.Center
                ) {
                    Text("Try Again", color = VoidBlack, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
            }
        }
    }
}
