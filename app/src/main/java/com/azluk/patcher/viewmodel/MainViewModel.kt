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

    fun scanApps(context: Context, callback: (List<AppScanner.ScanResult>) -> Unit) {
        viewModelScope.launch {
            // Asegúrate de que AppScanner tenga este método implementado
            val results = appScanner.scanInternalStorage(context)
            callback(results)
        }
    }

    fun patchApp(
        context: Context,
        sourcePath: String,
        targetDir: String,
        patches: List<String> = emptyList()
    ) {
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isPatching = true, message = "Iniciando parcheo...")
            
            try {
                val fileName = File(sourcePath).name
                val outputName = "Patched_$fileName"
                val outputPath = "$targetDir/$outputName"

                val success = apkEngine.patchAndRepack(sourcePath, outputPath)

                if (success) {
                    _uiState.value = _uiState.value.copy(
                        isPatching = false,
                        message = "Éxito: $outputPath"
                    )
                } else {
                    _uiState.value = _uiState.value.copy(
                        isPatching = false,
                        message = "Error: Fallo al repackear el APK"
                    )
                }
            } catch (e: Exception) {
                _uiState.value = _uiState.value.copy(
                    isPatching = false,
                    message = "Excepción: ${e.message}"
                )
            }
        }
    }
}
