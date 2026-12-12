package com.azluk.patcher.core

import android.content.Context
import android.content.pm.PackageManager
import java.io.File
import java.util.Arrays // <--- IMPORTACIÓN AGREGADA

class AppScanner {
    data class ScanResult(val appName: String, val packageName: String, val packagePath: String)

    fun scanInternalStorage(context: Context): List<ScanResult> {
        val results = mutableListOf<ScanResult>()
        
        // Lista de directorios comunes donde se guardan APKs
        val dirs = arrayOf("/data/app", "/sdcard/Download", "/storage/emulated/0/Download")
        
        for (dir in dirs) {
            val dirFile = File(dir)
            if (dirFile.exists() && dirFile.isDirectory) {
                val files = dirFile.listFiles { _, name -> name.endsWith(".apk") } ?: continue
                
                for (file in files) {
                    val pkgName = extractPackageName(file.absolutePath)
                    if (pkgName != null) {
                        results.add(ScanResult(pkgName, pkgName, file.absolutePath))
                    }
                }
            }
        }
        return results
    }

    private fun extractPackageName(apkPath: String): String? {
        // Implementación simple usando PackageManager para obtener el nombre real
        return try {
            val pm = MainApplication.appContext?.packageManager // Asegúrate de tener un context global o pásalo desde Activity
            val info = pm?.getPackageArchiveInfo(apkPath, PackageManager.GET_ACTIVITIES)
            info?.packageName
        } catch (e: Exception) {
            apkPath.substringAfterLast("/")
        }
    }
}
