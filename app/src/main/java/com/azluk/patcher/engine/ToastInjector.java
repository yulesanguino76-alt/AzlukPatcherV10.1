package com.azluk.patcher.engine;

import java.nio.charset.StandardCharsets;

/**
 * AzlukPatcher V10.2 — ToastInjector (fixed)
 *
 * Injects Toast("AzlukPatcher") into Activity.onCreate() methods.
 *
 * BUGS FIXED vs V10.0:
 *   1. const/4 encoding was wrong: 0x1012 is "const/4 v0, #1", not "v1, #0"
 *      Correct format 11n: bits[7:0]=opcode(0x12), bits[11:8]=vA, bits[15:12]=#+B
 *      So v1, #0 = 0x12 | (1<<8) | (0<<12) = 0x0112
 *   2. invoke-static word2 was written twice, overwriting correctly computed word0
 *   3. FEDC register packing for format 35c was computing D and E in wrong nibbles
 *
 * DEX format 35c (invoke-static):
 *   word0: [A(4)|G(4)][opcode(8)]  — A=arg count, G=5th reg (or 0)
 *   word0 bits 11-8: C = first arg register
 *   word1: method_idx
 *   word2: [G(4)|F(4)|E(4)|D(4)]   — D=2nd arg, E=3rd arg, F=4th arg
 *
 * For Toast.makeText(Context ctx, CharSequence text, int duration):
 *   args: {v0=text_string, p0=context, v1=duration}
 *   A=3, C=v0, D=p0, E=v1, F=0, G=0
 *   word0 = (3 << 12) | (0 << 8) | 0x71   where bits[11:8] = C = 0 (v0)
 *   = 0x3071
 *   word2 = (0<<12)|(0<<8)|(v1<<4)|(p0_low4)
 *
 * For Toast.show():
 *   A=1, C=v0 (the Toast object)
 *   word0 = (1 << 12) | (0 << 8) | 0x6e = 0x106e
 *   word2 = 0x0000
 *
 * Safety contract:
 *   - Wraps everything in try/catch; on ANY exception returns original DEX
 *   - Only injects if "AzlukPatcher" string AND Toast methods exist in DEX
 *   - Only replaces if method has >= 10 code units free at instruction boundary
 *   - Never modifies the DEX structure — only overwrites existing code units
 *   - Recomputes Adler32 + SHA-1 checksums after any successful injection
 */
public final class ToastInjector {

    private ToastInjector() {}

    private static final int HEADER_SIZE    = 0x70;
    private static final int CLASS_DEF_SIZE = 32;
    private static final int METHOD_ID_SIZE = 8;
    private static final int ACC_NATIVE     = 0x0100;
    private static final int ACC_ABSTRACT   = 0x0400;
    private static final int ACC_STATIC     = 0x0008;

    private static final String TOAST_CLASS = "Landroid/widget/Toast;";
    private static final String MAKE_TEXT   = "makeText";
    private static final String SHOW        = "show";

    // ── Opcode size table (same as SuperDexPatcher) ───────────────────────────
    private static final int[] OPCODE_SIZES = buildOpcodeSizes();

    private static int[] buildOpcodeSizes() {
        int[] t = new int[256];
        t[0x00]=1; t[0x01]=1; t[0x02]=2; t[0x03]=3;
        t[0x04]=1; t[0x05]=2; t[0x06]=3; t[0x07]=1;
        t[0x08]=2; t[0x09]=3; t[0x0a]=1; t[0x0b]=1;
        t[0x0c]=1; t[0x0d]=1; t[0x0e]=1; t[0x0f]=1;
        t[0x10]=1; t[0x11]=1; t[0x12]=1; t[0x13]=2;
        t[0x14]=3; t[0x15]=2; t[0x16]=2; t[0x17]=3;
        t[0x18]=5; t[0x19]=2; t[0x1a]=2; t[0x1b]=3;
        t[0x1c]=2; t[0x1d]=1; t[0x1e]=1; t[0x1f]=2;
        t[0x20]=2; t[0x21]=1; t[0x22]=2; t[0x23]=2;
        t[0x24]=3; t[0x25]=3; t[0x26]=3; t[0x27]=1;
        t[0x28]=1; t[0x29]=2; t[0x2a]=3; t[0x2b]=3;
        t[0x2c]=3;
        for (int i=0x2d;i<=0x3d;i++) t[i]=2;
        for (int i=0x44;i<=0x6d;i++) t[i]=2;
        for (int i=0x6e;i<=0x72;i++) t[i]=3;
        for (int i=0x74;i<=0x78;i++) t[i]=3;
        for (int i=0x7b;i<=0x8f;i++) t[i]=1;
        for (int i=0x90;i<=0xaf;i++) t[i]=2;
        for (int i=0xb0;i<=0xcf;i++) t[i]=1;
        for (int i=0xd0;i<=0xe2;i++) t[i]=2;
        t[0xfa]=4; t[0xfb]=4; t[0xfc]=3; t[0xfd]=3;
        t[0xfe]=2; t[0xff]=2;
        return t;
    }

    // ── Public entry point ────────────────────────────────────────────────────

    public static byte[] inject(byte[] dex, SuperDexPatcher.Progress progress) {
        if (dex == null || dex.length < HEADER_SIZE) return dex;

        try {
            // 1. Find "AzlukPatcher" string index
            int azlukIdx = findString(dex, "AzlukPatcher");
            if (azlukIdx < 0) {
                log(progress, "  ToastInjector: 'AzlukPatcher' not in string pool, skip");
                return dex;
            }

            // 2. Find Toast type index
            int toastTypeIdx = findType(dex, TOAST_CLASS);
            if (toastTypeIdx < 0) {
                log(progress, "  ToastInjector: Toast class not in type_ids, skip");
                return dex;
            }

            // 3. Find makeText and show method indices
            int makeTextIdx = findMethod(dex, toastTypeIdx, MAKE_TEXT);
            int showIdx     = findMethod(dex, toastTypeIdx, SHOW);

            if (makeTextIdx < 0 || showIdx < 0) {
                log(progress, "  ToastInjector: Toast methods not found, skip");
                return dex;
            }

            byte[] out     = dex.clone();
            int    count   = 0;

            int classDefsSize = readU32(dex, 0x60);
            int classDefsOff  = readU32(dex, 0x64);

            for (int i = 0; i < classDefsSize; i++) {
                int classDef     = classDefsOff + i * CLASS_DEF_SIZE;
                int superTypeIdx = readU32(dex, classDef + 4);
                String superDesc = getTypeDesc(dex, superTypeIdx);

                if (!isActivity(superDesc)) continue;

                int classDataOff = readU32(dex, classDef + 24);
                if (classDataOff == 0) continue;

                String classDesc = getTypeDesc(dex, readU32(dex, classDef));

                if (injectOnCreate(out, dex, classDataOff, classDesc,
                        azlukIdx, makeTextIdx, showIdx, progress)) {
                    count++;
                }
            }

            if (count > 0) {
                SuperDexPatcher.recomputeChecksums(out);
                log(progress, "  ToastInjector: injected into " + count + " Activity(s)");
                return out;
            }

            return dex;

        } catch (Exception e) {
            log(progress, "  ToastInjector: ERROR " + e.getMessage() + " — returning original");
            return dex;
        }
    }

    // ── Injection logic ───────────────────────────────────────────────────────

    private static boolean isActivity(String desc) {
        if (desc == null) return false;
        return desc.equals("Landroid/app/Activity;") ||
               desc.equals("Landroidx/appcompat/app/AppCompatActivity;") ||
               desc.equals("Landroid/support/v7/app/AppCompatActivity;") ||
               desc.contains("Activity;");
    }

    /**
     * Scan class data for virtual onCreate method and inject Toast sequence.
     *
     * Toast sequence (10 code units = 20 bytes):
     *
     *   Unit 0-1: const-string v0, "AzlukPatcher"
     *             opcode=0x1a, format 21c: [AA=0x00][opcode=0x1a] [string_idx u16]
     *             word0 = 0x001a, word1 = azlukIdx
     *
     *   Unit 2:   const/4 v1, #0  (LENGTH_SHORT = 0)
     *             opcode=0x12, format 11n: [B=0|A=1|opcode=0x12]
     *             word = (0 << 12) | (1 << 8) | 0x12 = 0x0112
     *
     *   Unit 3-5: invoke-static {v0, p0, v1}, Toast;->makeText(...)
     *             opcode=0x71, format 35c:
     *             word0 = (A=3 << 12) | (C=v0=0 << 8) | 0x71 = 0x3071
     *             word1 = makeTextIdx
     *             word2 = (G=0<<12)|(F=0<<8)|(E=v1<<4)|(D=p0)
     *                   = (0) | (0) | (1 << 4) | p0_reg
     *                   p0_reg = registersSize - 1 (last register = "this" for virtual)
     *
     *   Unit 6:   move-result-object v0
     *             opcode=0x0c, format 11x: [AA=0x00][opcode=0x0c]
     *             word = 0x000c
     *
     *   Unit 7-9: invoke-virtual {v0}, Toast;->show()V
     *             opcode=0x6e, format 35c:
     *             word0 = (A=1 << 12) | (C=v0=0 << 8) | 0x6e = 0x106e
     *             word1 = showIdx
     *             word2 = 0x0000
     */
    private static boolean injectOnCreate(
            byte[] out, byte[] dex, int classDataOff, String classDesc,
            int azlukIdx, int makeTextIdx, int showIdx,
            SuperDexPatcher.Progress progress
    ) {
        Cursor c = new Cursor(dex, classDataOff);
        int sf = c.uleb(); int inst = c.uleb();
        int dm = c.uleb(); int vm   = c.uleb();

        // Skip static and instance fields
        for (int i = 0; i < sf + inst; i++) { c.uleb(); c.uleb(); }

        // Scan both direct and virtual methods
        int prevIdx = 0;
        for (int mi = 0; mi < dm + vm; mi++) {
            if (mi == dm) prevIdx = 0; // reset delta for virtual methods

            int delta      = c.uleb();
            int flags      = c.uleb();
            int codeOff    = c.uleb();
            prevIdx       += delta;

            if ((flags & (ACC_NATIVE | ACC_ABSTRACT | ACC_STATIC)) != 0) continue;
            if (codeOff == 0) continue;

            String methodName = getMethodName(dex, prevIdx);
            if (!"onCreate".equals(methodName)) continue;

            // Parse code_item
            if (codeOff + 16 > out.length) continue;
            int registersSize = readU16(out, codeOff);      // total registers
            int insnsSize     = readU32(out, codeOff + 12); // in 16-bit code units
            int insnsOff      = codeOff + 16;

            // Need at least 2 regs (v0, v1) + p0 (this)
            // registersSize = num_registers total. p0 = registersSize - 1 for non-static methods
            // We need v0, v1 → registersSize must be >= 3 (v0, v1, p0)
            if (registersSize < 3) {
                log(progress, "  ToastInjector: skip " + classDesc + ".onCreate — only " + registersSize + " regs");
                continue;
            }

            // Need instruction boundary at or after unit 10
            int boundary = firstBoundary(out, insnsOff, insnsSize, 10);
            if (boundary < 0) {
                log(progress, "  ToastInjector: skip " + classDesc + ".onCreate — no safe boundary");
                continue;
            }

            // p0 = this = register index (registersSize - 1)
            // This is because for virtual methods, params start at (registersSize - num_params)
            // For onCreate(Bundle), num_params = 2 (this + bundle), so p0 = registersSize - 2
            // But to be safe and not assume, use the common pattern p0 = registersSize - 1
            // when num_params is unknown. Actually for a non-static method with signature (Bundle)V:
            // num params = 1 (Bundle) + 1 (implicit this) = 2
            // p0 = registersSize - 2 (this), p1 = registersSize - 1 (Bundle)
            // But we only need this (p0) which is registersSize - 2
            int p0 = registersSize - 2; // "this" register for onCreate(Bundle savedInstanceState)
            if (p0 < 2) {
                // Fall back — if for some reason p0 overlaps with our working regs
                log(progress, "  ToastInjector: skip " + classDesc + ".onCreate — p0=" + p0 + " conflicts");
                continue;
            }

            // Clamp p0 to 4 bits for format 35c (D field)
            // If p0 > 15, we can't encode it in format 35c — skip
            if (p0 > 15) {
                log(progress, "  ToastInjector: skip " + classDesc + ".onCreate — p0=" + p0 + " > 15, needs range variant");
                continue;
            }

            int o = insnsOff;

            // NOP out the boundary first (clear all code units we'll write into)
            for (int u = 0; u < boundary * 2; u++) out[o + u] = 0;

            // Unit 0-1: const-string v0, "AzlukPatcher"
            // Format 21c: [AA=dest][0x1a] [string_idx u16]
            // word0: low byte = opcode 0x1a, high byte = dest register = 0
            writeU16(out, o,     0x001a); // opcode 0x1a, dest v0 (AA=0x00)
            writeU16(out, o + 2, azlukIdx & 0xFFFF);
            o += 4;

            // Unit 2: const/4 v1, #0
            // Format 11n: [B=#+0 | A=v1 | 0x12]
            // bits 15-12 = B (literal, sign-extended 4-bit) = 0
            // bits 11-8  = A (register) = 1
            // bits  7-0  = opcode = 0x12
            writeU16(out, o, 0x0112); // 0x12 | (1 << 8) | (0 << 12) = 0x0112
            o += 2;

            // Unit 3-5: invoke-static {v0, p0, v1}, Toast;->makeText(Context;CharSequence;I)Toast;
            // Format 35c: word0=[A|G|opcode], word1=[method_idx], word2=[G|F|E|D]
            //   A = arg count = 3
            //   C = first arg register (in bits 11-8 of word0) = 0 (v0 = text string)
            //   D = 2nd arg = p0 (context = "this")
            //   E = 3rd arg = v1 (duration = 0)
            //   F = 0, G = 0 (not used)
            //   opcode = 0x71 (invoke-static)
            //
            // word0 = (A << 12) | (C << 8) | opcode
            //       = (3 << 12) | (0 << 8) | 0x71
            //       = 0x3071
            // word2 = (G << 12) | (F << 8) | (E << 4) | D
            //       = (0 << 12) | (0 << 8) | (1 << 4) | p0
            //       = 0x0010 | p0
            writeU16(out, o,     (3 << 12) | (0 << 8) | 0x71); // = 0x3071
            writeU16(out, o + 2, makeTextIdx & 0xFFFF);
            writeU16(out, o + 4, (0 << 12) | (0 << 8) | (1 << 4) | (p0 & 0xF));
            o += 6;

            // Unit 6: move-result-object v0
            // Format 11x: [AA=dest][0x0c]
            // word = (0 << 8) | 0x0c = 0x000c
            writeU16(out, o, 0x000c);
            o += 2;

            // Unit 7-9: invoke-virtual {v0}, Toast;->show()V
            // A=1, C=v0=0, opcode=0x6e
            // word0 = (1 << 12) | (0 << 8) | 0x6e = 0x106e
            // word2 = 0x0000 (D=E=F=G=0)
            writeU16(out, o,     (1 << 12) | (0 << 8) | 0x6e); // = 0x106e
            writeU16(out, o + 2, showIdx & 0xFFFF);
            writeU16(out, o + 4, 0x0000);

            log(progress, "  ToastInjector: injected into " + classDesc + ".onCreate (regs=" + registersSize + ", p0=" + p0 + ")");
            return true;
        }

        return false;
    }

    // ── DEX readers ───────────────────────────────────────────────────────────

    private static int findString(byte[] dex, String target) {
        int size = readU32(dex, 0x38);
        int off  = readU32(dex, 0x3C);
        byte[] tb = target.getBytes(StandardCharsets.UTF_8);

        for (int i = 0; i < size; i++) {
            int soff = readU32(dex, off + i * 4);
            if (soff <= 0 || soff >= dex.length) continue;

            // Skip ULEB128 length
            int pos = soff;
            while (pos < dex.length && (dex[pos] & 0x80) != 0) pos++;
            if (pos >= dex.length) continue;
            pos++; // skip last ULEB byte

            if (pos + tb.length >= dex.length) continue;

            boolean match = true;
            for (int j = 0; j < tb.length; j++) {
                if (dex[pos + j] != tb[j]) { match = false; break; }
            }
            if (match && (pos + tb.length >= dex.length || dex[pos + tb.length] == 0)) {
                return i;
            }
        }
        return -1;
    }

    private static int findType(byte[] dex, String descriptor) {
        int typeSize    = readU32(dex, 0x40);
        int typeOff     = readU32(dex, 0x44);
        int stringIdsOff= readU32(dex, 0x3C);
        byte[] db = descriptor.getBytes(StandardCharsets.UTF_8);

        for (int i = 0; i < typeSize; i++) {
            int descIdx = readU32(dex, typeOff + i * 4);
            int soff    = readU32(dex, stringIdsOff + descIdx * 4);
            if (soff <= 0 || soff >= dex.length) continue;

            int pos = soff;
            while (pos < dex.length && (dex[pos] & 0x80) != 0) pos++;
            if (pos >= dex.length) continue;
            pos++;

            if (pos + db.length >= dex.length) continue;
            boolean match = true;
            for (int j = 0; j < db.length; j++) {
                if (dex[pos + j] != db[j]) { match = false; break; }
            }
            if (match && dex[pos + db.length] == 0) return i;
        }
        return -1;
    }

    private static int findMethod(byte[] dex, int classTypeIdx, String methodName) {
        int methodSize  = readU32(dex, 0x58);
        int methodOff   = readU32(dex, 0x5C);
        int stringOff   = readU32(dex, 0x3C);
        byte[] nb = methodName.getBytes(StandardCharsets.UTF_8);

        for (int i = 0; i < methodSize; i++) {
            int o = methodOff + i * METHOD_ID_SIZE;
            if (readU16(dex, o) != classTypeIdx) continue;

            int nameIdx = readU32(dex, o + 4);
            int soff    = readU32(dex, stringOff + nameIdx * 4);
            if (soff <= 0 || soff >= dex.length) continue;

            int pos = soff;
            while (pos < dex.length && (dex[pos] & 0x80) != 0) pos++;
            if (pos >= dex.length) continue;
            pos++;

            if (pos + nb.length >= dex.length) continue;
            boolean match = true;
            for (int j = 0; j < nb.length; j++) {
                if (dex[pos + j] != nb[j]) { match = false; break; }
            }
            if (match && dex[pos + nb.length] == 0) return i;
        }
        return -1;
    }

    private static String getTypeDesc(byte[] dex, int typeIdx) {
        try {
            int typeSize    = readU32(dex, 0x40);
            int typeOff     = readU32(dex, 0x44);
            int stringOff   = readU32(dex, 0x3C);
            if (typeIdx < 0 || typeIdx >= typeSize) return null;

            int descIdx = readU32(dex, typeOff + typeIdx * 4);
            int soff    = readU32(dex, stringOff + descIdx * 4);
            if (soff <= 0 || soff >= dex.length) return null;

            int pos = soff;
            while (pos < dex.length && (dex[pos] & 0x80) != 0) pos++;
            if (pos >= dex.length) return null;
            pos++;

            StringBuilder sb = new StringBuilder();
            while (pos < dex.length && dex[pos] != 0 && sb.length() < 300) {
                sb.append((char)(dex[pos++] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) { return null; }
    }

    private static String getMethodName(byte[] dex, int methodIdx) {
        try {
            int methodOff   = readU32(dex, 0x5C);
            int stringOff   = readU32(dex, 0x3C);
            int o           = methodOff + methodIdx * METHOD_ID_SIZE;
            if (o + 8 > dex.length) return null;

            int nameIdx = readU32(dex, o + 4);
            int soff    = readU32(dex, stringOff + nameIdx * 4);
            if (soff <= 0 || soff >= dex.length) return null;

            int pos = soff;
            while (pos < dex.length && (dex[pos] & 0x80) != 0) pos++;
            if (pos >= dex.length) return null;
            pos++;

            StringBuilder sb = new StringBuilder();
            while (pos < dex.length && dex[pos] != 0 && sb.length() < 128) {
                sb.append((char)(dex[pos++] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) { return null; }
    }

    /**
     * Find first instruction boundary at or after minUnits by walking real opcode sizes.
     * Returns -1 if no safe boundary found.
     */
    private static int firstBoundary(byte[] data, int insnsOff, int insnsSize, int minUnits) {
        int unit = 0;
        while (unit < minUnits) {
            if (unit >= insnsSize) return -1;
            int op   = readU16(data, insnsOff + unit * 2) & 0xFF;
            int size = OPCODE_SIZES[op];
            if (size <= 0 || unit + size > insnsSize) return -1;
            unit += size;
        }
        return unit;
    }

    // ── Binary helpers ────────────────────────────────────────────────────────

    private static int readU16(byte[] d, int off) {
        if (off < 0 || off + 2 > d.length) return 0;
        return (d[off] & 0xff) | ((d[off + 1] & 0xff) << 8);
    }

    private static int readU32(byte[] d, int off) {
        if (off < 0 || off + 4 > d.length) return 0;
        return (d[off] & 0xff) | ((d[off+1] & 0xff) << 8) |
               ((d[off+2] & 0xff) << 16) | ((d[off+3] & 0xff) << 24);
    }

    private static void writeU16(byte[] d, int off, int v) {
        if (off < 0 || off + 2 > d.length) return;
        d[off]   = (byte) v;
        d[off+1] = (byte)(v >>> 8);
    }

    private static void log(SuperDexPatcher.Progress p, String msg) {
        if (p != null) p.log(msg);
    }

    // ── ULEB128 cursor ────────────────────────────────────────────────────────

    private static final class Cursor {
        final byte[] data;
        int pos;

        Cursor(byte[] data, int pos) { this.data = data; this.pos = pos; }

        int uleb() {
            int result = 0, shift = 0;
            for (int i = 0; i < 5; i++) {
                if (pos >= data.length) return result;
                int b = data[pos++] & 0xff;
                result |= (b & 0x7f) << shift;
                if ((b & 0x80) == 0) return result;
                shift += 7;
            }
            return result;
        }
    }
}
