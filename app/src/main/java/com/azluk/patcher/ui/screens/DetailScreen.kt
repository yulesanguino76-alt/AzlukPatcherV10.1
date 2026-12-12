package com.azluk.patcher.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.azluk.patcher.core.ApkEngine
import com.azluk.patcher.viewmodel.MainViewModel

@Composable
fun DetailScreen(
    path: String,
    viewModel: MainViewModel,
    onBack: () -> Unit
) {
    var isPatching by remember { mutableStateOf(false) }
    var patchStatus by remember { mutableStateOf<String?>(null) }

    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Text(text = "Details for: $path", style = MaterialTheme.typography.headlineSmall)
        
        Spacer(modifier = Modifier.height(16.dp))
        
        Button(
            onClick = {
                isPatching = true
                patchStatus = null
                viewModel.patchApp(
                    context = /* Pass your context here */, 
                    sourcePath = path, 
                    targetDir = /* Your target dir */,
                    patches = listOf("REMOVE_ADS")
                ) { success ->
                    isPatching = false
                    patchStatus = if (success) "Success!" else "Failed"
                }
            },
            enabled = !isPatching
        ) {
            Text(if (isPatching) "Patching..." else "Patch App")
        }

        patchStatus?.let {
            Text(it, color = if (it == "Success!") MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
        }
    }
}
