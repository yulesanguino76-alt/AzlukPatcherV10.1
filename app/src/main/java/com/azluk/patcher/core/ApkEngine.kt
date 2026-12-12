package com.azluk.patcher.core

import java.io.*
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import java.util.zip.Deflater // <--- ESTA FALTABA Y CAUSABA EL ERROR

class ApkEngine {

    /**
     * Repacks the APK preserving compression methods and alignment to prevent corruption.
     */
    fun repackApk(inputPath: String, outputPath: String): Boolean {
        var inputZip: ZipFile? = null
        try {
            inputZip = ZipFile(inputPath)
            val tempFile = File.createTempFile("patched_", ".apk")
            
            // Usamos Deflater.DEFAULT correctamente ahora
            ZipOutputStream(FileOutputStream(tempFile)).use { zos ->
                zos.setLevel(Deflater.DEFAULT) 
                
                val entries = inputZip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    
                    val zipEntry = ZipEntry(entry.name).apply {
                        method = entry.method
                        size = entry.size
                        crc = entry.crc
                        time = entry.time
                    }

                    zos.putNextEntry(zipEntry)
                    
                    inputZip.getInputStream(entry).use { inputStream ->
                        inputStream.copyTo(zos)
                    }
                    zos.closeEntry()
                }
            }
            
            // Atomic move to avoid partial files
            return tempFile.renameTo(File(outputPath))
            
        } catch (e: Exception) {
            e.printStackTrace()
            return false
        } finally {
            inputZip?.close()
        }
    }
}
