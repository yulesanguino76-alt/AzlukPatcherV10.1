package com.azluk.patcher.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.azluk.patcher.viewmodel.MainViewModel
import java.io.File

@Composable
fun PatchScreen(
    appPackage: String,
    viewModel: MainViewModel,
    onBack: () -> Unit,
    context: android.content.Context
) {
    val uiState by viewModel.uiState.collectAsState()
    var selectedTarget by remember { mutableStateOf("/sdcard/AzlukPatches/") }

    Column(modifier = Modifier.padding(16.dp)) {
        Text(text = "Patching: $appPackage", style = MaterialTheme.typography.headlineSmall)
        
        Spacer(modifier = Modifier.height(16.dp))

        Button(
            onClick = {
                viewModel.patchApp(
                    context = context,
                    sourcePath = "", // Aquí deberías pasar el path real si lo tienes disponible
                    targetDir = selectedTarget
                )
            },
            enabled = !uiState.isPatching
        ) {
            Text(if (uiState.isPatching) "Procesando..." else "Iniciar Parcheo")
        }

        if (uiState.isPatching) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
        }
        
        uiState.message?.let { msg ->
            Text(text = msg, color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 8.dp))
        }
    }
}
