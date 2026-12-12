package com.azluk.patcher.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.azluk.patcher.core.ApkEngine
import com.azluk.patcher.viewmodel.MainViewModel
import com.azluk.patcher.viewmodel.PatchResult

@Composable
fun HomeScreen(
    apps: List<com.azluk.patcher.core.AppScanner.ScanResult>,
    viewModel: MainViewModel,
    context: android.content.Context
) {
    val uiState by viewModel.uiState.collectAsState()

    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Text(text = "Azluk Patcher V10.2 - Fixed", style = MaterialTheme.typography.headlineSmall)
        
        Spacer(modifier = Modifier.height(16.dp))

        // Lista de Apps
        LazyColumn {
            items(apps.size) { index ->
                val app = apps[index]
                Card(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
                ) {
                    Row(modifier = Modifier.padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(text = app.appName, modifier = Modifier.weight(1f))
                        
                        Button(
                            onClick = {
                                viewModel.patchApp(
                                    context = context,
                                    sourcePath = app.packagePath,
                                    targetDir = "/storage/emulated/0/AzlukPatched/",
                                    patches = listOf("REMOVE_ADS")
                                )
                            },
                            enabled = uiState == null // Evita doble click
                        ) {
                            Text(if (uiState != null) "Patching..." else "Patch")
                        }
                    }
                }
            }
        }

        // Estado de resultado
        uiState?.let { result ->
            SnackbarHost(hostState = androidx.compose.material3.SnackbarHostState()) {
                Snackbar(content = { Text(result.message) })
            }
        }
    }
}
