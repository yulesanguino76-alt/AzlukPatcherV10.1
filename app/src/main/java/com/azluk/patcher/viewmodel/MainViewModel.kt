package com.azluk.patcher.viewmodel

import android.content.Context
import android.widget.Toast
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.azluk.patcher.core.AppScanner
import com.azluk.patcher.core.ApkEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainViewModel : ViewModel() {

    private val apkEngine = ApkEngine()
    private val appScanner = AppScanner()

    fun scanApps(context: Context, onResult: (List<AppScanner.ScanResult>) -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            val results = appScanner.scanInternalStorage(context)
            withContext(Dispatchers.Main) {
                onResult(results)
            }
        }
    }

    fun patchApp(
        context: Context, 
        sourcePath: String, 
        targetDir: String, 
        patches: List<String>,
        onComplete: (Boolean) -> Unit
    ) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val fileName = sourcePath.substringAfterLast("/")
                val outputName = "Patched_$fileName"
                val outputPath = "$targetDir/$outputName"

                // Check if engine is available
                if (apkEngine != null) {
                    val success = apkEngine.repackApk(sourcePath, outputPath)
                    
                    if (success) {
                        withContext(Dispatchers.Main) {
                            Toast.makeText(context, "Patch successful!", Toast.LENGTH_SHORT).show()
                            onComplete(true)
                        }
                    } else {
                        withContext(Dispatchers.Main) {
                            Toast.makeText(context, "Patch failed: Corruption", Toast.LENGTH_SHORT).show()
                            onComplete(false)
                        }
                    }
                } else {
                     withContext(Dispatchers.Main) {
                        onComplete(false)
                    }
                }

            } catch (e: Exception) {
                e.printStackTrace()
                withContext(Dispatchers.Main) {
                    onComplete(false)
                }
            }
        }
    }
    
    // Helper to get all apps from scanner for UI display
    fun getAppList(context: Context): List<AppScanner.ScanResult> {
        return appScanner.scanInternalStorage(context)
    }
}
