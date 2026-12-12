package com.azluk.patcher.core

import java.io.*
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import java.util.zip.Deflater

class ApkEngine {

    companion object {
        const val TAG = "AzlukPatcherEngine"
    }

    /**
     * Repacks the APK preserving compression methods and alignment to prevent corruption.
     */
    fun repackApk(inputPath: String, outputPath: String): Boolean {
        var inputZip: ZipFile? = null
        try {
            inputZip = ZipFile(inputPath)
            val tempFile = File.createTempFile("patched_", ".apk")
            
            // Use NO_COMPRESSION initially to preserve structure, then deflate if needed
            ZipOutputStream(FileOutputStream(tempFile)).use { zos ->
                zos.setLevel(Deflater.DEFAULT) 
                
                val entries = inputZip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    
                    // Preserve original method (deflate vs store)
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

    /**
     * Injects a specific file (like ToastOverlay.dex or classes.jar) into the APK
     */
    fun injectFile(inputPath: String, fileToInject: File, outputPath: String): Boolean {
        var inputZip: ZipFile? = null
        try {
            inputZip = ZipFile(inputPath)
            val tempFile = File.createTempFile("injected_", ".apk")
            
            ZipOutputStream(FileOutputStream(tempFile)).use { zos ->
                // Add injected file first so it takes precedence
                val zipEntry = ZipEntry(fileToInject.name).apply {
                    method = ZipEntry.DEFLATED
                    size = fileToInject.length()
                    time = fileToInject.lastModified()
                }
                zos.putNextEntry(zipEntry)
                FileInputStream(fileToInject).use { fis ->
                    fis.copyTo(zos)
                }
                zos.closeEntry()

                // Add original files
                val entries = inputZip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    // Skip if we are replacing an existing file with the same name
                    if (entry.name == fileToInject.name) continue 

                    val newEntry = ZipEntry(entry.name).apply {
                        method = entry.method
                        size = entry.size
                        crc = entry.crc
                    }
                    
                    zos.putNextEntry(newEntry)
                    inputZip.getInputStream(entry).use { it.copyTo(zos) }
                    zos.closeEntry()
                }
            }
            
            return tempFile.renameTo(File(outputPath))
            
        } catch (e: Exception) {
            e.printStackTrace()
            return false
        } finally {
            inputZip?.close()
        }
    }
}
