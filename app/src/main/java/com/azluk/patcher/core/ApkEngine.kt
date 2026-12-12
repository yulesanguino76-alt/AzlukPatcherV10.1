package com.azluk.patcher.core

import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import java.util.zip.Deflater // <--- IMPORTANTE: Esto arregla el error "Unresolved reference: DEFAULT"

class ApkEngine {

    /**
     * Repackea el APK manteniendo la estructura original para evitar corrupción.
     */
    fun patchAndRepack(inputPath: String, outputPath: String): Boolean {
        val inputZip = ZipFile(inputPath)
        val tempFile = File.createTempFile("patched_", ".apk")

        return try {
            ZipOutputStream(FileOutputStream(tempFile)).use { zos ->
                // Usamos NO_COMPRESSION para mantener el estado original o DEFAULT si prefieres recomprimir
                zos.setLevel(Deflater.NO_COMPRESSION) 

                val entries = inputZip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    
                    // Creamos una nueva entrada idéntica
                    val newEntry = ZipEntry(entry.name).apply {
                        method = entry.method
                        size = entry.size
                        crc = entry.crc
                        time = entry.time
                    }

                    zos.putNextEntry(newEntry)
                    
                    // Copiamos el flujo de datos
                    inputZip.getInputStream(entry).use { stream ->
                        stream.copyTo(zos)
                    }
                    zos.closeEntry()
                }
            }
            
            // Movemos el archivo temporal al destino final
            if (tempFile.renameTo(File(outputPath))) {
                true
            } else {
                false
            }
        } catch (e: Exception) {
            e.printStackTrace()
            false
        } finally {
            inputZip.close()
        }
    }
}
