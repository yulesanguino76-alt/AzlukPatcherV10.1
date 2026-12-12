package com.azluk.patcher.viewmodel

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.azluk.patcher.core.ApkEngine
import com.azluk.patcher.core.AppScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class PatchResult(val success: Boolean, val message: String)

class MainViewModel : ViewModel() {

    private val _uiState = MutableStateFlow<PatchResult?>(null)
    val uiState: StateFlow<PatchResult?> = _uiState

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
        patches: List<String>
    ) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val fileName = sourcePath.substringAfterLast("/")
                val outputName = "Patched_$fileName"
                val outputPath = "$targetDir/$outputName"

                // Llamada segura al motor
                val success = apkEngine.repackApk(sourcePath, outputPath)
                
                if (success) {
                    _uiState.value = PatchResult(true, "Patch successful!")
                } else {
                    _uiState.value = PatchResult(false, "Error: APK corrupt after patch")
                }
            } catch (e: Exception) {
                e.printStackTrace()
                _uiState.value = PatchResult(false, "Exception: ${e.message}")
            }
        }
    }
}
