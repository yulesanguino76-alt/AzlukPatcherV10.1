package com.azluk.patcher.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Logout
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.navigation.NavType
import androidx.navigation.compose.*
import com.azluk.patcher.core.AppScanner
import com.azluk.patcher.ui.screens.DetailScreen
import com.azluk.patcher.ui.screens.HomeScreen
import com.azluk.patcher.ui.screens.PatchLogScreen
import com.azluk.patcher.viewmodel.MainViewModel
import java.io.File

// Tema básico para evitar errores de "Unresolved reference: AzlukPatcherTheme"
object AzlukPatcherTheme {
    // Si usas Material3 simple, esto basta para compilar
}

class MainActivity : ComponentActivity() {
    
    private val viewModel: MainViewModel by lazy { MainViewModel() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        
        setContent {
            Surface(modifier = Modifier.fillMaxSize()) {
                NavHost(navController = rememberNavController(), startDestination = "home") {
                    composable("home") {
                        HomeScreen(
                            viewModel = viewModel,
                            onAppClick = { pkg -> navController.navigate("detail/$pkg") },
                            onLogClick = { navController.navigate("logs") }
                        )
                    }
                    
                    composable("logs") {
                        PatchLogScreen(viewModel = viewModel, onBack = { navController.popBackStack() })
                    }

                    composable(
                        route = "detail/{pkg}",
                        arguments = listOf(navArgument("pkg") { type = NavType.StringType })
                    ) { backStackEntry ->
                        // Necesitamos obtener la lista de apps desde HomeScreen o inyectar el estado global
                        // Para simplificar, pasamos el viewModel y dejamos que DetailScreen busque info si es necesario
                        DetailScreen(
                            viewModel = viewModel,
                            onBack = { navController.popBackStack() },
                            context = this@MainActivity
                        )
                    }
                }
            }
        }
    }
}
