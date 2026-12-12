package com.azluk.patcher.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.azluk.patcher.core.AppScanner
import com.azluk.patcher.viewmodel.MainViewModel

@Composable
fun HomeScreen(
    apps: List<AppScanner.ScanResult>,
    viewModel: MainViewModel,
    onAppClick: (String) -> Unit
) {
    Scaffold(
        topBar = {
            TopAppBar(title = { Text("Azluk Patcher V10.2") })
        }
    ) { paddingValues ->
        LazyColumn(modifier = Modifier.padding(paddingValues)) {
            items(apps) { app ->
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp)
                        .clickable { onAppClick(app.packageName) },
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(text = app.appName ?: "Unknown App", style = MaterialTheme.typography.titleMedium)
                        Text(text = app.packageName, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}
