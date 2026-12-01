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
import com.azluk.patcher.ui.theme.*
import com.azluk.patcher.viewmodel.PatchViewModel
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.util.zip.ZipInputStream

// ─────────────────────────────────────────────────────────────────────────────
// Install helpers — SINGLE SOURCE OF TRUTH
// PatchedFilesScreen uses these same functions — do NOT redeclare elsewhere.
// ─────────────────────────────────────────────────────────────────────────────

private fun pendingIntentFlags() =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
    else PendingIntent.FLAG_UPDATE_CURRENT

/**
 * Container install (.apks / .xapk / .apkm).
 *
 * API 29+ — MULTI_PACKAGE (int value=2). We use the raw literal 2 instead of
 * the named constant SessionParams.MODE_MULTI_PACKAGE to avoid "Unresolved
 * reference" on minSdk 26 where the constant is not visible at compile time
 * but the value IS accepted by the runtime on API 29+ devices.
 *
 * API 26-28 — single MODE_FULL_INSTALL session, all APKs as named streams.
 */
fun doInstallContainerFixed(
    ctx:   Context,
    file:  File,
    vm:    PatchViewModel,
    onLog: (String) -> Unit = {}
) {
    Thread {
        val pi = ctx.packageManager.packageInstaller

        if (Build.VERSION.SDK_INT >= 29) {
            @Suppress("DEPRECATION")
            val parentParams = PackageInstaller.SessionParams(2 /* MODE_MULTI_PACKAGE */)
            val parentId     = pi.createSession(parentParams)
            val parent       = pi.openSession(parentId)
            val childIds     = mutableListOf<Int>()
            var committed    = false

            try {
                onLog("🔧 Multi-package session #$parentId")
                var n = 0
                ZipInputStream(BufferedInputStream(FileInputStream(file), 256 * 1024)).use { zip ->
                    while (true) {
                        val e = zip.nextEntry ?: break
                        if (e.isDirectory || !e.name.endsWith(".apk", true)) { zip.closeEntry(); continue }
                        val childParams = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                        val childId = pi.createSession(childParams)
                        val child   = pi.openSession(childId)
                        try {
                            child.openWrite("split_$n.apk", 0, if (e.size > 0) e.size else -1L)
                                .use { os -> zip.copyTo(os, 65536); child.fsync(os) }
                            child.close()
                            parent.addChildSessionId(childId)
                            childIds.add(childId); n++
                            onLog("  ✅ ${e.name}")
                        } catch (ex: Exception) { runCatching { child.abandon() }; throw ex }
                        zip.closeEntry()
                    }
                }
                if (n == 0) throw IllegalStateException("No APKs in container")
                onLog("📦 $n APKs staged")
                val ri = Intent("com.azluk.patcher.INSTALL_RESULT").apply { setPackage(ctx.packageName) }
                parent.commit(PendingIntent.getBroadcast(ctx, parentId, ri, pendingIntentFlags()).intentSender)
                parent.close(); committed = true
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
            val params    = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            val sessionId = pi.createSession(params)
            val session   = pi.openSession(sessionId)
            var committed = false
            try {
                onLog("🔧 Full-install session #$sessionId (API<29)")
                var n = 0
                ZipInputStream(BufferedInputStream(FileInputStream(file), 256 * 1024)).use { zip ->
                    while (true) {
                        val e = zip.nextEntry ?: break
                        if (!e.isDirectory && e.name.endsWith(".apk", true)) {
                            session.openWrite("split_$n.apk", 0, if (e.size > 0) e.size else -1L)
                                .use { os -> zip.copyTo(os, 65536); session.fsync(os) }
                            n++; onLog("  ✅ ${e.name}")
                        }
                        zip.closeEntry()
                    }
                }
                if (n == 0) throw IllegalStateException("No APKs in container")
                onLog("📦 $n APKs staged")
                val ri = Intent("com.azluk.patcher.INSTALL_RESULT").apply { setPackage(ctx.packageName) }
                session.commit(PendingIntent.getBroadcast(ctx, sessionId, ri, pendingIntentFlags()).intentSender)
                session.close(); committed = true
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
        "xapk","apkm","apks" -> doInstallContainerFixed(ctx, file, vm)
        else                 -> doInstall(ctx, file, vm)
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
        s.commit(PendingIntent.getBroadcast(ctx, sid, ri, pendingIntentFlags()).intentSender)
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

// ─────────────────────────────────────────────────────────────────────────────
// PatchLogScreen
// ─────────────────────────────────────────────────────────────────────────────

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

    LaunchedEffect(pkg) { vm.patchActiveSource(pkg) }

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
                        Text(statusText, color = bannerColor, fontWeight = FontWeight.Black, fontSize = 15.sp, letterSpacing = 1.sp)
                        Text(pkg, color = TextDim, fontSize = 10.sp, maxLines = 1)
                    }
                },
                navigationIcon = {
                    IconButton(onClick = {
                        if (isRunning) Toast.makeText(ctx, "Patch continues in background ✓", Toast.LENGTH_SHORT).show()
                        vm.resetPatch(); navController.popBackStack()
                    }) {
                        Icon(Icons.Default.ArrowBack, null, tint = if (isRunning) NeonOrange else NeonBlueMid)
                    }
                },
                actions = {
                    if (isRunning) {
                        Box(Modifier.padding(end = 4.dp).drawBehind {
                            drawRoundRect(NeonOrange.copy(0.15f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(8.dp.toPx()))
                            drawRoundRect(NeonOrange.copy(0.4f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(8.dp.toPx()), style = Stroke(0.5.dp.toPx()))
                        }.padding(horizontal = 8.dp, vertical = 4.dp)) {
                            Text("BG", color = NeonOrange, fontSize = 10.sp, fontWeight = FontWeight.Black)
                        }
                    }
                    if (logLines.isNotEmpty()) {
                        IconButton(onClick = ::copyLog) { Icon(Icons.Default.ContentCopy, null, tint = NeonBlueMid) }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = DeepNavy)
            )
        }
    ) { padding ->
        Column(Modifier.fillMaxSize().background(VoidBlack).padding(padding).padding(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {

            // Status banner
            Box(Modifier.fillMaxWidth().drawBehind {
                drawRoundRect(bannerColor.copy(0.08f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()))
                drawRoundRect(bannerColor.copy(if (isRunning) pulse * 0.7f else 0.5f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()), style = Stroke(1.5.dp.toPx()))
            }.padding(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    when {
                        isRunning -> CircularProgressIndicator(Modifier.size(20.dp), color = bannerColor, strokeWidth = 2.dp)
                        isSuccess -> Icon(Icons.Default.CheckCircle, null, tint = NeonGreen, modifier = Modifier.size(20.dp))
                        isFailure -> Icon(Icons.Default.Error, null, tint = NeonRed, modifier = Modifier.size(20.dp))
                        else      -> Icon(Icons.Default.HourglassEmpty, null, tint = NeonBlueMid, modifier = Modifier.size(20.dp))
                    }
                    Column {
                        Text(statusText, color = bannerColor, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        if (isRunning) Text("Running in background — safe to leave ✓", color = NeonOrange, fontSize = 11.sp)
                    }
                }
            }

            // Terminal log
            Box(Modifier.weight(1f).fillMaxWidth().drawBehind {
                drawRoundRect(DeepNavy, cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()))
                drawRoundRect(Brush.horizontalGradient(listOf(NeonBlue.copy(0.3f), NeonBlueBright.copy(0.5f), NeonBlue.copy(0.3f))), cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()), style = Stroke(1.dp.toPx()))
            }.padding(12.dp)) {
                Column {
                    Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Box(Modifier.size(8.dp).background(NeonRed, RoundedCornerShape(4.dp)))
                        Box(Modifier.size(8.dp).background(NeonOrange, RoundedCornerShape(4.dp)))
                        Box(Modifier.size(8.dp).background(NeonGreen, RoundedCornerShape(4.dp)))
                        Spacer(Modifier.width(4.dp))
                        Icon(Icons.Default.Terminal, null, tint = NeonBlueMid, modifier = Modifier.size(12.dp))
                        Text("azluk-engine", color = TextDim, fontSize = 10.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                        if (logLines.isNotEmpty()) {
                            Text("${logLines.size}L", color = TextDim.copy(0.5f), fontSize = 9.sp)
                            Spacer(Modifier.width(6.dp))
                            Box(Modifier.drawBehind {
                                drawRoundRect(NeonBlueMid.copy(0.12f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(6.dp.toPx()))
                                drawRoundRect(NeonBlueMid.copy(0.3f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(6.dp.toPx()), style = Stroke(0.5.dp.toPx()))
                            }.clickable { copyLog() }.padding(horizontal = 7.dp, vertical = 3.dp)) {
                                Row(horizontalArrangement = Arrangement.spacedBy(3.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.ContentCopy, null, tint = NeonBlueMid, modifier = Modifier.size(9.dp))
                                    Text("COPY", color = NeonBlueMid, fontSize = 9.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }
                    Box(Modifier.fillMaxWidth().height(0.5.dp).background(Brush.horizontalGradient(listOf(Color.Transparent, NeonBlue.copy(0.4f), Color.Transparent))))
                    Spacer(Modifier.height(8.dp))
                    if (logLines.isEmpty() && isRunning) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CircularProgressIndicator(Modifier.size(11.dp), color = NeonBlueBright, strokeWidth = 1.5.dp)
                            Text("Starting engine…", color = TextDim, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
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
                                Text("› $line", color = lineColor, fontSize = 10.sp, fontFamily = FontFamily.Monospace, lineHeight = 15.sp)
                            }
                        }
                    }
                }
            }

            if (isSuccess) {
                val outputPath = (state.patchState as PatchState.Success).outputPath
                Box(Modifier.fillMaxWidth().drawBehind {
                    drawRoundRect(DeepNavy2, cornerRadius = androidx.compose.ui.geometry.CornerRadius(12.dp.toPx()))
                    drawRoundRect(NeonGreen.copy(0.3f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(12.dp.toPx()), style = Stroke(0.5.dp.toPx()))
                }.padding(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.InsertDriveFile, null, tint = NeonGreen, modifier = Modifier.size(14.dp))
                        Text(File(outputPath).name, color = NeonGreen, fontSize = 10.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f), maxLines = 1)
                    }
                }
                Box(Modifier.fillMaxWidth().height(50.dp).drawBehind {
                    drawRoundRect(Brush.horizontalGradient(listOf(NeonBlue, NeonBlueMid, NeonBlueBright)), cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()))
                    drawRoundRect(NeonBlueBright.copy(pulse * 0.4f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(16.dp.toPx()), style = Stroke(2.dp.toPx()))
                }.clickable {
                    val f = File(outputPath)
                    when (f.extension.lowercase()) {
                        "xapk","apkm","apks" -> doInstallContainerFixed(ctx, f, vm)
                        else -> doInstall(ctx, f, vm)
                    }
                }, contentAlignment = Alignment.Center) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.InstallMobile, null, tint = VoidBlack, modifier = Modifier.size(18.dp))
                        Text("INSTALL", color = VoidBlack, fontWeight = FontWeight.Black, fontSize = 15.sp, letterSpacing = 2.sp)
                    }
                }
                Box(Modifier.fillMaxWidth().height(42.dp).drawBehind {
                    drawRoundRect(DeepNavy2, cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()))
                    drawRoundRect(NeonBlue.copy(0.3f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()), style = Stroke(0.5.dp.toPx()))
                }.clickable { systemInstall(ctx, File(outputPath)) }, contentAlignment = Alignment.Center) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.OpenInNew, null, tint = TextSecondary, modifier = Modifier.size(14.dp))
                        Text("System Installer", color = TextSecondary, fontSize = 13.sp)
                    }
                }
                when (val ist = state.installState) {
                    is InstallState.Success -> {
                        Box(Modifier.fillMaxWidth().drawBehind {
                            drawRoundRect(NeonGreen.copy(0.08f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()))
                            drawRoundRect(NeonGreen.copy(0.4f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()), style = Stroke(1.dp.toPx()))
                        }.padding(14.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.CheckCircle, null, tint = NeonGreen, modifier = Modifier.size(20.dp))
                                Text("Installed successfully!", color = NeonGreen, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                    is InstallState.Failure -> {
                        Box(Modifier.fillMaxWidth().drawBehind {
                            drawRoundRect(NeonRed.copy(0.08f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()))
                            drawRoundRect(NeonRed.copy(0.35f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()), style = Stroke(1.dp.toPx()))
                        }.padding(14.dp)) {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.Error, null, tint = NeonRed, modifier = Modifier.size(16.dp))
                                    Text(ist.code, color = NeonRed, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                }
                                Text(ist.message, color = NeonWhite, fontSize = 12.sp)
                                Text(ist.description, color = TextSecondary, fontSize = 11.sp)
                                val ai = state.aiDiagnosis
                                if (ai.loading) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        CircularProgressIndicator(Modifier.size(11.dp), color = NeonBlueBright, strokeWidth = 1.5.dp)
                                        Text("Analyzing…", color = TextDim, fontSize = 11.sp)
                                    }
                                } else if (ai.suggestion.isNotEmpty()) {
                                    Box(Modifier.fillMaxWidth().height(0.5.dp).background(NeonRed.copy(0.3f)))
                                    Text(ai.suggestion, color = NeonWhite, fontSize = 11.sp, lineHeight = 17.sp)
                                }
                                if (ist.canRetry) {
                                    Box(Modifier.fillMaxWidth().height(40.dp).drawBehind {
                                        drawRoundRect(Brush.horizontalGradient(listOf(NeonBlue, NeonBlueBright)), cornerRadius = androidx.compose.ui.geometry.CornerRadius(10.dp.toPx()))
                                    }.clickable {
                                        val f = File(outputPath)
                                        when (f.extension.lowercase()) {
                                            "xapk","apkm","apks" -> doInstallContainerFixed(ctx, f, vm)
                                            else -> doInstall(ctx, f, vm)
                                        }
                                    }, contentAlignment = Alignment.Center) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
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
                Box(Modifier.fillMaxWidth().height(46.dp).drawBehind {
                    drawRoundRect(Brush.horizontalGradient(listOf(NeonBlue, NeonBlueBright)), cornerRadius = androidx.compose.ui.geometry.CornerRadius(14.dp.toPx()))
                }.clickable { vm.resetPatch(); navController.popBackStack() }, contentAlignment = Alignment.Center) {
                    Text("Try Again", color = VoidBlack, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
            }
        }
    }
}
