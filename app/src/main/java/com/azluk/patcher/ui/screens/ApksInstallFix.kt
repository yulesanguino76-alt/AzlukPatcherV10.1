/**
 * AzlukPatcher V10.2 — APKS Install Fix
 *
 * THE BUG: Android's PackageInstaller requires MULTI_PACKAGE mode
 * for installing split APK sets (.apks containers). Using MODE_FULL_INSTALL
 * with multiple APKs in one session fails with INSTALL_FAILED_INVALID_APK
 * on Android 10+ because the installer expects a single APK per session
 * when using that mode.
 *
 * THE FIX: Create a parent session in MODE_MULTI_PACKAGE, then create
 * a child session per APK and add each child to the parent. Commit the
 * parent session. This is the CORRECT Android API for split APK installs.
 *
 * Place these functions in PatchLogScreen.kt and PatchedFilesScreen.kt
 * replacing the old doInstallContainer implementation.
 *
 * Also add to AndroidManifest.xml inside <application>:
 *   <service
 *       android:name=".service.PatchService"
 *       android:exported="false"
 *       android:foregroundServiceType="dataSync" />
 *
 * And add permission:
 *   <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
 *   <uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" />
 */

package com.azluk.patcher.ui.screens

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import android.widget.Toast
import com.azluk.patcher.viewmodel.PatchViewModel
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.util.zip.ZipInputStream

/**
 * Install a .apks / .xapk / .apkm container using MULTI_PACKAGE sessions.
 *
 * Flow:
 *   1. Open parent session in MODE_MULTI_PACKAGE
 *   2. For each APK in the zip, create a child session in MODE_FULL_INSTALL
 *      and write the APK data into it
 *   3. Add each child session ID to the parent
 *   4. Commit the parent session with a PendingIntent
 *
 * This is the only correct way on Android 10+ to install split APKs
 * programmatically without root.
 */
fun doInstallContainerMultiPackage(
    ctx:      Context,
    file:     File,
    vm:       PatchViewModel,
    onLog:    (String) -> Unit,
    onDone:   () -> Unit
) {
    Thread {
        val pi = ctx.packageManager.packageInstaller

        // Parent session — MODE_MULTI_PACKAGE
        val parentParams = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_MULTI_PACKAGE
        )
        val parentId = pi.createSession(parentParams)
        val parent   = pi.openSession(parentId)

        val childIds = mutableListOf<Int>()
        var success  = false

        try {
            onLog("🔧 Multi-package session #$parentId created")

            var apkCount = 0
            ZipInputStream(BufferedInputStream(FileInputStream(file), 256 * 1024)).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    if (entry.isDirectory || !entry.name.endsWith(".apk", true)) {
                        zip.closeEntry(); continue
                    }

                    // Child session per APK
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

            if (apkCount == 0) throw IllegalStateException("No APK files found in container")

            onLog("📦 $apkCount APKs staged in $apkCount child sessions")

            val ri = Intent("com.azluk.patcher.INSTALL_RESULT").apply {
                setPackage(ctx.packageName)
            }
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            else PendingIntent.FLAG_UPDATE_CURRENT

            parent.commit(
                PendingIntent.getBroadcast(ctx, parentId, ri, flags).intentSender
            )
            parent.close()
            success = true
            onLog("⏳ Waiting for Android installer…")

        } catch (e: Exception) {
            onLog("❌ ${e.message}")
            // Abandon all sessions on failure
            if (!success) {
                runCatching { parent.abandon() }
                childIds.forEach { id -> runCatching { pi.openSession(id).abandon() } }
            }
            android.os.Handler(ctx.mainLooper).post {
                vm.onInstallResult(-1, e.message)
                onDone()
            }
        }
    }.start()
}

/**
 * Smart dispatcher: single APK → MODE_FULL_INSTALL session,
 * container (apks/xapk/apkm) → MULTI_PACKAGE sessions.
 */
fun installFileAuto(ctx: Context, file: File, vm: PatchViewModel) {
    if (!file.exists()) {
        Toast.makeText(ctx, "File not found", Toast.LENGTH_SHORT).show()
        return
    }
    when (file.extension.lowercase()) {
        "xapk", "apkm", "apks" -> doInstallContainerMultiPackage(
            ctx, file, vm,
            onLog  = { /* caller handles logging */ },
            onDone = { }
        )
        else -> doInstall(ctx, file, vm)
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
            s.openWrite("base.apk", 0, file.length()).use { os ->
                fis.copyTo(os, 65536); s.fsync(os)
            }
        }
        val intent = Intent("com.azluk.patcher.INSTALL_RESULT").apply { setPackage(ctx.packageName) }
        val flags  = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        else PendingIntent.FLAG_UPDATE_CURRENT
        s.commit(PendingIntent.getBroadcast(ctx, sid, intent, flags).intentSender)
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
