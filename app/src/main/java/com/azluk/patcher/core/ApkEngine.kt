package com.azluk.patcher.core

import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import java.util.zip.Deflater // <--- ESTO ARREGLA EL ERROR "Unresolved reference: DEFAULT"

class ApkEngine {

    fun patchAndSave(inputPath: String, outputPath: String): File? {
        val inputZip = ZipFile(inputPath)
        val tempFile = File.createTempFile("patched_", ".apk")
        
        try {
            ZipOutputStream(FileOutputStream(tempFile)).use { zos ->
                // Usamos Deflater.DEFAULT correctamente ahora
                zos.setLevel(Deflater.DEFAULT) 
                
                val entries = inputZip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    
                    // Creamos la entrada manteniendo su estado original
                    val zipEntry = ZipEntry(entry.name).apply {
                        method = entry.method
                        size = entry.size
                        crc = entry.crc
                        time = entry.time
                    }

                    zos.putNextEntry(zipEntry)
                    
                    // Copiamos los datos
                    inputZip.getInputStream(entry).use { inputStream ->
                        inputStream.copyTo(zos)
                    }
                    zos.closeEntry()
                }
            }
            
            // Movemos el archivo temporal al destino final
            if (tempFile.renameTo(File(outputPath))) {
                return File(outputPath)
            } else {
                return null
            }
            
        } catch (e: Exception) {
            e.printStackTrace()
            return null
        } finally {
            inputZip.close()
        }
    }
}
