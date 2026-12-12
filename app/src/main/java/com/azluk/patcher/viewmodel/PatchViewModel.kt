package com.azluk.patcher.viewmodel

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.azluk.patcher.core.ApkEngine
import com.azluk.patcher.core.AppScanner
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import java.io.File

// Definimos un estado simple para evitar errores de tipo complejos
data class PatchState(
    val isPatching: Boolean = false,
    val progress: Int = 0,
    val message: String? = null
)

class MainViewModel : ViewModel() {

    private val _uiState = MutableStateFlow(PatchState())
    val uiState: StateFlow<PatchState> = _uiState

    private val apkEngine = ApkEngine()
    private val appScanner = AppScanner()

    // Función de escaneo corregida
    fun scanApps(context: Context, callback: (List<AppScanner.ScanResult>) -> Unit) {
        viewModelScope.launch {
            // Asegúrate de que scanInternalStorage devuelva algo
            val results = appScanner.scanInternalStorage(context)
            callback(results)
        }
    }

    // Función de parcheo corregida
    fun patchApp(
        context: Context,
        sourcePath: String,
        targetDir: String,
        patches: List<String> = emptyList()
    ) {
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isPatching = true, message = "Patching...")
            
            try {
                val fileName = File(sourcePath).name
                val outputName = "Patched_$fileName"
                val outputPath = "$targetDir/$outputName"

                // Llamamos a la función correcta de ApkEngine
                val resultFile = apkEngine.patchAndSave(sourcePath, outputPath)

                if (resultFile != null && resultFile.exists()) {
                    _uiState.value = _uiState.value.copy(
                        isPatching = false,
                        message = "Success: ${resultFile.absolutePath}"
                    )
                } else {
                    _uiState.value = _uiState.value.copy(
                        isPatching = false,
                        message = "Error: APK corrupt or missing"
                    )
                }
            } catch (e: Exception) {
                _uiState.value = _uiState.value.copy(
                    isPatching = false,
                    message = "Exception: ${e.message}"
                )
            }
        }
    }
}
