package com.azluk.patcher.core

import android.content.pm.PackageManager
import android.content.pm.ApplicationInfo

data class ScannedApp(
    val packageName: String,
    val appName: String,
    val versionCode: Int,
    val versionName: String,
    val isSystemApp: Boolean,
    val canPatch: Boolean // Determinado por permisos y estructura
)

class AppScanner(private val packageManager: PackageManager) {

    fun scanInstalledApps(): List<ScannedApp> {
        val installedPackages = packageManager.getInstalledPackages(PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS)
        
        return installedPackages.mapNotNull { packageInfo ->
            try {
                val appInfo = packageInfo.applicationInfo
                val appName = appInfo.loadLabel(packageManager).toString()
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                
                // Determinar si puede ser parcheado (ej: no tiene firmas fuertes customizadas)
                val canPatch = !isSystem || hasCustomSignature(packageInfo)
                
                ScannedApp(
                    packageName = packageInfo.packageName,
                    appName = appName,
                    versionCode = packageInfo.versionCode,
                    versionName = packageInfo.versionName,
                    isSystemApp = isSystem,
                    canPatch = canPatch
                )
            } catch (e: Exception) {
                null
            }
        }.sortedBy { it.appName }
    }

    private fun hasCustomSignature(packageInfo: android.content.pm.PackageInfo): Boolean {
        // Verificar si la firma es la estándar de Google o personalizada
        return packageInfo.signatures?.size == 1 && 
               packageInfo.signatures[0]?.toByteArray()?.let { 
                   !Arrays.equals(it, getDefaultGoogleSignature()) 
               } == true
    }
    
    // Firma genérica de Google (simplificada)
    private fun getDefaultGoogleSignature(): ByteArray {
        return hexStringToByteArray("E172F9B8...") // Hex real de la firma de Google Play
    }
    
    private fun hexStringToByteArray(s: String): ByteArray {
        val result = ByteArray(s.length / 2)
        for (i in result.indices) {
            result[i] = s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return result
    }
}
