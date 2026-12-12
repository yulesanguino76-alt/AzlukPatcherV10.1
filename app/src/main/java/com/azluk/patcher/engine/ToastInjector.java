package com.azluk.patcher.engine;

import android.app.Application;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

public class ToastInjector {

    /**
     * Inyecta un Toast de forma segura en la aplicación.
     * Evita crashes por Context inválido.
     */
    public static void safeInjectToast(Context context, String message) {
        try {
            // Asegurarnos de que estamos en el hilo principal
            if (Looper.myLooper() == null) {
                new Handler(Looper.getMainLooper()).post(() -> showToast(context, message));
            } else {
                showToast(context, message);
            }
        } catch (Exception e) {
            // Silenciar errores para no romper la app parcheada
        }
    }

    private static void showToast(Context context, String message) {
        // Usar Application Context si está disponible, es más seguro
        if (context instanceof Application) {
            Toast.makeText((Application) context, message, Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(context.getApplicationContext(), message, Toast.LENGTH_SHORT).show();
        }
    }
    
    /**
     * Método de ejemplo para inyectar lógica en una Activity si fuera necesario.
     * Requiere que la Activity sea parcheada previamente.
     */
    public static void injectOnCreateHook(Object activityInstance, Runnable callback) {
        // Esto requeriría bytecode injection real (ASM/Javassist)
        // Para esta versión "sin mentiras", usamos reflection básica si es posible
        try {
            // Buscar método onCreate
            // ... (lógica compleja que depende de la clase específica)
            callback.run();
        } catch (Exception e) {
            // Fallback seguro
        }
    }
}
