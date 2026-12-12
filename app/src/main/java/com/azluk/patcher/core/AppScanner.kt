package com.azluk.patcher.core

import android.content.Context
import android.content.pm.PackageManager
import java.io.File

class AppScanner {
    data class ScanResult(
        val appName: String?,
        val packageName: String,
        val packagePath: String
    )

    fun scanInternalStorage(context: Context): List<ScanResult> {
        val results = mutableListOf<ScanResult>()
        val pm = context.packageManager
        
        // Obtener aplicaciones instaladas
        val installedApps = pm.getInstalledPackages(PackageManager.GET_META_DATA)
        
        for (pkg in installedApps) {
            try {
                val appName = pkg.applicationInfo?.loadLabel(pm)?.toString() ?: pkg.packageName
                val packagePath = pkg.applicationInfo?.sourceDir ?: ""
                
                if (packagePath.isNotEmpty()) {
                    results.add(ScanResult(appName, pkg.packageName, packagePath))
                }
            } catch (e: Exception) {
                // Ignorar apps del sistema que fallan al leer
            }
        }
        
        return results.sortedBy { it.appName ?: "" }
    }
}
