package com.azluk.patcher.viewmodel

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.azluk.patcher.core.ApkEngine
import com.azazluk.patcher.core.AppScanner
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

    // Logs globales del sistema
    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs

    private val apkEngine = ApkEngine()
    private val appScanner = AppScanner()

    fun addLog(message: String) {
        val currentLogs = _logs.value.toMutableList()
        currentLogs.add(0, message) // Añadir al principio
        _logs.value = currentLogs
    }

    fun scanApps(context: Context, callback: (List<AppScanner.ScanResult>) -> Unit) {
        viewModelScope.launch {
            try {
                val results = appScanner.scanInternalStorage(context)
                addLog("Escaneado completado: ${results.size} apps encontradas")
                callback(results)
            } catch (e: Exception) {
                addLog("Error al escanear: ${e.message}")
            }
        }
    }

    fun patchApp(
        context: Context,
        sourcePath: String,
        targetDir: String,
        patches: List<String> = emptyList()
    ) {
        viewModelScope.launch {
            _uiState.value = _uiState.copy(isPatching = true, message = "Iniciando...")
            
            try {
                val fileName = File(sourcePath).name
                val outputName = "Patched_$fileName"
                val outputPath = "$targetDir/$outputName"

                // Llamamos al motor corregido
                val success = apkEngine.patchAndRepack(sourcePath, outputPath)

                if (success) {
                    _uiState.value = _uiState.value.copy(
                        isPatching = false,
                        message = "Éxito: $outputPath"
                    )
                    addLog("Parcheado con éxito: $fileName")
                } else {
                    _uiState.value = _uiState.value.copy(
                        isPatching = false,
                        message = "Error: Fallo al repackear"
                    )
                    addLog("Fallo al repackear: $fileName")
                }
            } catch (e: Exception) {
                _uiState.value = _uiState.value.copy(
                    isPatching = false,
                    message = "Excepción: ${e.message}"
                )
                addLog("Excepción crítica: ${e.message}")
            }
        }
    }
    
    fun clearLogs() {
        _logs.value = emptyList()
    }
}
