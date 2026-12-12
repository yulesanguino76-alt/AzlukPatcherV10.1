package com.azluk.patcher.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.azluk.patcher.core.AppScanner
import com.azluk.patcher.viewmodel.MainViewModel
import java.io.File

@Composable
fun DetailScreen(
    app: AppScanner.ScanResult,
    viewModel: MainViewModel,
    onBack: () -> Unit,
    context: android.content.Context // Necesario para pasar al ViewModel
) {
    val uiState by viewModel.uiState.collectAsState()

    Column(modifier = Modifier.padding(16.dp)) {
        Text(text = "Details: ${app.appName}", style = MaterialTheme.typography.headlineSmall)
        Spacer(modifier = Modifier.height(8.dp))
        Text(text = "Package: ${app.packageName}")
        Text(text = "Path: ${app.packagePath}")

        Spacer(modifier = Modifier.height(16.dp))

        Button(
            onClick = {
                // Llamamos a la función única y correcta
                viewModel.patchApp(
                    context = context,
                    sourcePath = app.packagePath,
                    targetDir = "/storage/emulated/0/AzlukPatches/"
                )
            },
            enabled = !uiState.isPatching
        ) {
            Text(if (uiState.isPatching) "Processing..." else "Patch App")
        }

        if (uiState.isPatching) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
        }
        
        uiState.message?.let { msg ->
            SnackbarHost(hostState = androidx.compose.material3.SnackbarHostState()) {}
            Text(text = msg, color = MaterialTheme.colorScheme.primary)
        }
    }
}
