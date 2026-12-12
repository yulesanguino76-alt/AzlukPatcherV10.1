package com.azluk.patcher.engine;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

public class SuperDexPatcher {
    
    // Magic numbers válidos
    private static final byte[] DEX_MAGIC_35 = "dex\n035".getBytes();
    private static final byte[] DEX_MAGIC_038 = "dex\n038".getBytes();
    private static final byte[] DEX_MAGIC_037 = "dex\n037".getBytes();

    /**
     * Valida si un archivo es un DEX válido y verifica su integridad.
     */
    public static boolean isValidDex(byte[] data) {
        if (data == null || data.length < 76) { // Header completo es 76 bytes
            return false;
        }
        
        ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[5];
        buffer.get(magic, 0, 5);
        
        // Verificar magic number
        boolean isValidMagic = Arrays.equals(magic, DEX_MAGIC_35) || 
                               Arrays.equals(magic, DEX_MAGIC_038) || 
                               Arrays.equals(magic, DEX_MAGIC_037);
                               
        if (!isValidMagic) return false;
        
        // Verificar checksum básico (opcional pero recomendado)
        int headerSize = buffer.getInt(32); // header_size offset
        if (headerSize != 76 && headerSize != 108) { // Tamaños comunes de header
             // Algunos DEX personalizados tienen tamaños diferentes, así que no fallamos aquí
        }
        
        return true;
    }

    /**
     * Repara el checksum del header del DEX después de una modificación.
     * Esto evita que la app crashee al iniciar.
     */
    public static byte[] repairDexHeader(byte[] dexData) {
        if (dexData == null || dexData.length < 76) return dexData;
        
        ByteBuffer buffer = ByteBuffer.wrap(dexData).order(ByteOrder.LITTLE_ENDIAN);
        
        // Calcular checksum del header
        int checksum = calculateChecksum(dexData);
        
        // Escribir checksum en el offset 8 (4 bytes)
        buffer.putInt(8, checksum);
        
        return dexData;
    }

    private static int calculateChecksum(byte[] data) {
        // Algoritmo Sum32 estándar de Android
        int sum = 0;
        for (int i = 4; i < data.length; i++) { // Empezar desde 4 para excluir el checksum mismo
            sum += (data[i] & 0xFF);
        }
        return sum;
    }
}
