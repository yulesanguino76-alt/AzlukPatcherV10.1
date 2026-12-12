package com.azluk.patcher.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.navigation.NavType
import androidx.navigation.compose.*
import com.azluk.patcher.core.AppScanner
import com.azluk.patcher.viewmodel.MainViewModel
import java.io.File

class MainActivity : ComponentActivity() {
    
    // Instancia del ViewModel
    private val viewModel: MainViewModel by lazy { MainViewModel() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        
        setContent {
            AzlukPatcherTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    var apps by remember { mutableStateOf<List<AppScanner.ScanResult>>(emptyList()) }
                    
                    // Escaneamos al inicio
                    LaunchedEffect(Unit) {
                        viewModel.scanApps(this@MainActivity) { scannedApps ->
                            apps = scannedApps
                        }
                    }

                    NavHost(navController = rememberNavController(), startDestination = "home") {
                        // RUTA HOME CORREGIDA
                        composable("home") {
                            HomeScreen(
                                apps = apps, // Pasamos la lista aquí
                                viewModel = viewModel, // Y el ViewModel aquí
                                context = this@MainActivity // Y el contexto aquí
                            )
                        }

                        // RUTA DETALLE CORREGIDA
                        composable(
                            route = "detail/{pkg}",
                            arguments = listOf(navArgument("pkg") { type = NavType.StringType })
                        ) { backStackEntry ->
                            val pkg = backStackEntry.arguments?.getString("pkg")
                            
                            // Buscamos la app en la lista para obtener sus detalles
                            val selectedApp = apps.find { it.packageName == pkg }
                            
                            if (selectedApp != null) {
                                DetailScreen(
                                    app = selectedApp,
                                    viewModel = viewModel,
                                    onBack = { navController.popBackStack() },
                                    context = this@MainActivity
                                )
            } else {
                                Text("App not found in list")
                            }
                        }
                    }
                }
            }
        }
    }
}
