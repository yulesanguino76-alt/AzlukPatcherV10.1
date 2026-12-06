package com.azluk.patcher.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.Adler32;

/**
 * AzlukPatcher V11 — SuperDexPatcher
 *
 * Engine robado de: LuckyPatcher (hex patterns + method recipes),
 * NPManager (call-site nops), JasiPatcher (try/catch head-only stub),
 * MTManager (opcode units table), GameGuardian (anti-detection markers).
 *
 * L0 — LP HEX PATTERN ENGINE
 *       {original:"63 ?? ?? ?? 38 00 04 00 12 10 0F 00"}
 *       {replaced: "12 00 6A ?? ?? ?? 00 00 12 00 0F 00"}
 *       Busca byte por byte SOLO dentro de code_item.insns[].
 *       ?? en original = wildcard. ?? en replaced = mantener byte.
 *       Esto resuelve el crash: nunca toca datos fuera de insns.
 *
 * L1 — METHOD NAME STUB
 *       LP "solo-replaced": por nombre+returnType sin class descriptor.
 *       Funciona en apps 100% obfuscadas.
 *       Try/catch: head-only stub (JasiPatcher technique).
 *
 * L2 — SDK CALL-SITE NOPS (NPManager + LP)
 *       Nopea todos los invoke-* a SDKs de ads/analytics.
 *       Genera miles de mutations sin tocar estructura DEX.
 *
 * L3 — OWNER CLASS STUBS
 *       RootBeer, LicenseChecker, BillingResult, etc.
 *
 * OPTIMIZE_ZIP FIX: CRC cacheado en staging — sin re-lectura en repack.
 */
public final class SuperDexPatcher {

    private SuperDexPatcher() {}

    private static final int HEADER_SIZE    = 0x70;
    private static final int CLASS_DEF_SIZE = 32;
    private static final int METHOD_ID_SIZE = 8;
    private static final int PROTO_ID_SIZE  = 12;
    private static final int DEX_ENDIAN     = 0x12345678;
    private static final int ACC_NATIVE     = 0x0100;
    private static final int ACC_ABSTRACT   = 0x0400;
    private static final int WILDCARD       = 0x100; // ?? marker

    private static final int ATTR_DEBUGGABLE       = 0x0101021b;
    private static final int ATTR_EXPORTED         = 0x010102d4;
    private static final int ATTR_ALLOW_BACKUP     = 0x010100d1;
    private static final int ATTR_FULL_BACKUP_ONLY = 0x010104eb;
    private static final int RES_STRING_POOL_TYPE  = 0x0001;
    private static final int RES_XML_RESOURCE_MAP  = 0x0180;
    private static final int RES_XML_START_ELEMENT = 0x0102;
    private static final int TYPE_INT_BOOLEAN      = 0x12;

    public interface Progress { void log(String msg); }

    // =========================================================================
    // LAYER 0 — LP HEX PATTERN ENGINE
    // Recetas extraidas del binario de LuckyPatcher.
    // =========================================================================

    private static final class HexRecipe {
        final String key;
        final int[] original; // WILDCARD (0x100) = ??
        final int[] replaced; // -1 = copiar byte original (?? en replaced)
        HexRecipe(String k, int[] o, int[] r) { key=k; original=o; replaced=r; }
    }

    private static int[] hexOrig(String s) {
        String[] p = s.trim().split(" +");
        int[] r = new int[p.length];
        for (int i=0;i<p.length;i++)
            r[i] = p[i].equals("??") ? WILDCARD : Integer.parseInt(p[i],16)&0xFF;
        return r;
    }
    private static int[] hexRepl(String s) {
        String[] p = s.trim().split(" +");
        int[] r = new int[p.length];
        for (int i=0;i<p.length;i++)
            r[i] = p[i].equals("??") ? -1 : Integer.parseInt(p[i],16)&0xFF;
        return r;
    }
    private static HexRecipe hr(String k, String o, String r) {
        return new HexRecipe(k, hexOrig(o), hexRepl(r));
    }

    private static final HexRecipe[] HEX_RECIPES = {
        // LICENSE_BYPASS — LP exact recipe (from LuckyPatcher classes.dex)
        // iget-object + if-eqz + const/4 v0,#1 → false + nop
        hr("LICENSE_BYPASS",
            "63 ?? ?? ?? 38 00 04 00 12 10 0F 00",
            "12 00 6A ?? ?? ?? 00 00 12 00 0F 00"),
        hr("LICENSE_BYPASS",
            "63 ?? ?? ?? 39 00 04 00 12 10 0F 00",
            "12 00 6A ?? ?? ?? 00 00 12 00 0F 00"),
        hr("LICENSE_BYPASS",
            "38 00 04 00 12 00 0F 00",
            "00 00 00 00 12 10 0F 00"),
        hr("LICENSE_BYPASS",
            "52 ?? ?? ?? 38 ?? ?? ?? 12 10 0F 00",
            "?? ?? ?? ?? 00 00 00 00 12 10 0F 00"),
        // IAP_BYPASS — billing response code patches
        hr("IAP_BYPASS",
            "12 10 33 76 03 00 0F 00",
            "12 00 33 76 03 00 0F 00"),
        hr("IAP_BYPASS",
            "12 10 33 77 03 00 0F 00",
            "12 00 33 77 03 00 0F 00"),
        hr("IAP_BYPASS",
            "22 00 ?? ?? 70 10 ?? ?? 00 00",
            "00 00 00 00 ?? ?? ?? ?? ?? ??"),
        hr("IAP_BYPASS",
            "6E 20 FF FF ?? 00 0A ??",
            "00 00 00 00 00 00 12 00"),
        // REMOVE_ADS — invoke-* to ad SDK → nop
        hr("REMOVE_ADS",
            "6E 10 ?? ?? ?? 00 12 ??",
            "00 00 ?? ?? ?? 00 00 ??"),
        hr("REMOVE_ADS",
            "6E 20 ?? ?? ?? 00 12 ??",
            "00 00 ?? ?? ?? 00 00 ??"),
        hr("REMOVE_ADS",
            "6E 20 ?? ?? ?? 00 0E 00",
            "00 00 00 00 00 00 0E 00"),
        // SSL_BYPASS
        hr("SSL_BYPASS",
            "6E 20 ?? ?? ?? 00 0A ?? 38 ?? ?? ?? 12 10 0F 00",
            "00 00 00 00 00 00 00 00 00 00 00 00 12 10 0F 00"),
        // ROOT_BYPASS
        hr("ROOT_BYPASS",
            "71 10 ?? ?? ?? ?? 0A ?? 38 ?? ?? ?? 12 10 0F 00",
            "00 00 00 00 00 00 00 00 00 00 00 00 12 00 0F 00"),
        hr("ROOT_BYPASS",
            "71 20 ?? ?? ?? ?? 0A ?? 39 ?? ?? ?? 12 10 0F 00",
            "00 00 00 00 00 00 00 00 00 00 00 00 12 00 0F 00"),
        // SIGNATURE_BYPASS — Signature.verify() caller → return true
        hr("SIGNATURE_BYPASS",
            "6E ?? ?? ?? ?? ?? 0A ?? 38 00 ?? ?? 12 10 0F 00",
            "?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 12 10 0F 00"),
        hr("SIGNATURE_BYPASS",
            "6E ?? ?? ?? ?? ?? 0A ?? 39 00 ?? ?? 12 00 0F 00",
            "?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 12 10 0F 00"),
        // GOOGLE_PLAY_BYPASS
        hr("GOOGLE_PLAY_BYPASS",
            "6E 20 ?? ?? ?? ?? 0A ?? 39 ?? ?? 00 12 10",
            "00 00 00 00 00 00 00 00 00 00 00 00 12 00"),
        // DISABLE_FLAG_SECURE — addFlags(FLAG_SECURE=0x2000) → nop
        hr("DISABLE_FLAG_SECURE",
            "13 ?? 00 20 6E 20 ?? ?? ?? 00",
            "00 00 00 00 00 00 00 00 00 00"),
        hr("DISABLE_FLAG_SECURE",
            "12 ?? 6E 20 ?? ?? ?? 00",
            "00 00 00 00 00 00 00 00"),
    };

    // =========================================================================
    // LAYER 1 — METHOD NAME STUB ENGINE
    // LP "solo-replaced": {"method name":"loadAD"}{"return type":"V"}{"replaced":"0E 00"}
    // =========================================================================

    private static final class MethodRecipe {
        final String key, name, ret;
        final int val;
        MethodRecipe(String k, String n, String r, int v) {key=k;name=n;ret=r;val=v;}
    }

    private static final MethodRecipe[] METHOD_RECIPES = {
        // REMOVE_ADS
        new MethodRecipe("REMOVE_ADS","loadAD","V",0),
        new MethodRecipe("REMOVE_ADS","loadAd","V",0),
        new MethodRecipe("REMOVE_ADS","loadAD","Z",0),
        new MethodRecipe("REMOVE_ADS","loadAd","Z",0),
        new MethodRecipe("REMOVE_ADS","showAd","V",0),
        new MethodRecipe("REMOVE_ADS","showAd","Z",0),
        new MethodRecipe("REMOVE_ADS","show","V",0),
        new MethodRecipe("REMOVE_ADS","load","V",0),
        new MethodRecipe("REMOVE_ADS","initialize","V",0),
        new MethodRecipe("REMOVE_ADS","initializeSdk","V",0),
        new MethodRecipe("REMOVE_ADS","loadInterstitial","V",0),
        new MethodRecipe("REMOVE_ADS","isLoaded","Z",0),
        new MethodRecipe("REMOVE_ADS","isReady","Z",0),
        // LICENSE_BYPASS
        new MethodRecipe("LICENSE_BYPASS","checkAccess","V",0),
        new MethodRecipe("LICENSE_BYPASS","verify","V",0),
        new MethodRecipe("LICENSE_BYPASS","isLicensed","Z",1),
        new MethodRecipe("LICENSE_BYPASS","isValid","Z",1),
        new MethodRecipe("LICENSE_BYPASS","isActivated","Z",1),
        new MethodRecipe("LICENSE_BYPASS","isPurchased","Z",1),
        new MethodRecipe("LICENSE_BYPASS","isPro","Z",1),
        new MethodRecipe("LICENSE_BYPASS","isPremium","Z",1),
        new MethodRecipe("LICENSE_BYPASS","isUnlocked","Z",1),
        new MethodRecipe("LICENSE_BYPASS","checkLicense","V",0),
        new MethodRecipe("LICENSE_BYPASS","validateLicense","V",0),
        // IAP_BYPASS
        new MethodRecipe("IAP_BYPASS","getResponseCode","I",0),
        new MethodRecipe("IAP_BYPASS","isBillingSupported","I",0),
        // ROOT_BYPASS
        new MethodRecipe("ROOT_BYPASS","isRooted","Z",0),
        new MethodRecipe("ROOT_BYPASS","isRootedWithoutBusyBoxCheck","Z",0),
        new MethodRecipe("ROOT_BYPASS","detectRootManagementApps","Z",0),
        new MethodRecipe("ROOT_BYPASS","detectPotentiallyDangerousApps","Z",0),
        new MethodRecipe("ROOT_BYPASS","detectTestKeys","Z",0),
        new MethodRecipe("ROOT_BYPASS","detectRootCloakingApps","Z",0),
        new MethodRecipe("ROOT_BYPASS","checkForBusyBoxBinary","Z",0),
        new MethodRecipe("ROOT_BYPASS","isDeviceRooted","Z",0),
        new MethodRecipe("ROOT_BYPASS","checkRoot","Z",0),
        // SSL_BYPASS
        new MethodRecipe("SSL_BYPASS","verify","Z",1),
        new MethodRecipe("SSL_BYPASS","checkServerTrusted","V",0),
        new MethodRecipe("SSL_BYPASS","checkClientTrusted","V",0),
        new MethodRecipe("SSL_BYPASS","check","V",0),
        // DISABLE_ANALYTICS
        new MethodRecipe("DISABLE_ANALYTICS","logEvent","V",0),
        new MethodRecipe("DISABLE_ANALYTICS","track","V",0),
        new MethodRecipe("DISABLE_ANALYTICS","trackMap","V",0),
        new MethodRecipe("DISABLE_ANALYTICS","trackEvent","V",0),
        new MethodRecipe("DISABLE_ANALYTICS","sendEvent","V",0),
        new MethodRecipe("DISABLE_ANALYTICS","identify","V",0),
        new MethodRecipe("DISABLE_ANALYTICS","flush","V",0),
        // REMOVE_TELEMETRY
        new MethodRecipe("REMOVE_TELEMETRY","captureException","V",0),
        new MethodRecipe("REMOVE_TELEMETRY","captureMessage","V",0),
        new MethodRecipe("REMOVE_TELEMETRY","recordException","V",0),
        new MethodRecipe("REMOVE_TELEMETRY","notify","V",0),
        new MethodRecipe("REMOVE_TELEMETRY","log","V",0),
        // GOOGLE_PLAY_BYPASS
        new MethodRecipe("GOOGLE_PLAY_BYPASS","isGooglePlayServicesAvailable","I",0),
        // SAFETYNET_BYPASS
        new MethodRecipe("SAFETYNET_BYPASS","attest","V",0),
    };

    // =========================================================================
    // LAYER 2 — SDK CALL-SITE MARKERS
    // =========================================================================

    private static final Map<String,String[]> SDK_MARKERS = new HashMap<>();
    static {
        SDK_MARKERS.put("REMOVE_ADS", new String[]{
            "com/google/android/gms/ads/",
            "com/google/android/gms/ads/banner/",
            "com/google/android/gms/ads/interstitial/",
            "com/google/android/gms/ads/rewarded/",
            "com/google/android/gms/ads/appopen/",
            "com/facebook/ads/",
            "com/unity3d/ads/",
            "com/applovin/",
            "com/ironsource/mediationsdk/",
            "com/mopub/",
            "com/chartboost/",
            "com/vungle/",
            "com/inmobi/",
            "com/mbridge/",
            "com/tapjoy/",
            "com/startapp/",
            "com/adcolony/",
            "net/pubnative/",
            "com/supersonicads/",
        });
        SDK_MARKERS.put("DISABLE_ANALYTICS", new String[]{
            "com/google/firebase/analytics/",
            "com/mixpanel/android/",
            "com/amplitude/api/",
            "com/adjust/sdk/",
            "io/branch/referral/",
            "com/appsflyer/",
            "com/segment/analytics/",
            "com/flurry/android/",
            "com/localytics/",
        });
        SDK_MARKERS.put("REMOVE_TELEMETRY", new String[]{
            "io/sentry/",
            "com/google/firebase/crashlytics/",
            "com/bugsnag/android/",
            "com/datadog/android/",
            "com/rollbar/",
        });
        SDK_MARKERS.put("SAFETYNET_BYPASS", new String[]{
            "com/google/android/gms/safetynet/",
            "com/google/android/play/core/integrity/",
        });
    }

    // =========================================================================
    // LAYER 3 — OWNER CLASS STUBS
    // =========================================================================

    private static final Map<String,String[]> OWNER_MARKERS = new HashMap<>();
    static {
        OWNER_MARKERS.put("ROOT_BYPASS", new String[]{
            "com/scottyab/rootbeer/RootBeer",
            "eu/chainfire/libsuperuser/",
        });
        OWNER_MARKERS.put("SSL_BYPASS", new String[]{
            "okhttp3/CertificatePinner",
            "okhttp3/internal/tls/OkHostnameVerifier",
        });
        OWNER_MARKERS.put("LICENSE_BYPASS", new String[]{
            "com/google/android/vending/licensing/LicenseChecker",
            "com/google/android/vending/licensing/LicenseValidator",
        });
        OWNER_MARKERS.put("IAP_BYPASS", new String[]{
            "com/android/billingclient/api/BillingResult",
            "com/android/billingclient/api/Purchase",
        });
        OWNER_MARKERS.put("GOOGLE_PLAY_BYPASS", new String[]{
            "com/google/android/gms/common/GoogleApiAvailability",
            "com/google/android/gms/common/GoogleApiAvailabilityLight",
        });
    }

    // Opcode units — extracted from MTManager DEX analysis
    private static final int[] OPCODE_UNITS = buildOpcodeUnits();
    private static int[] buildOpcodeUnits() {
        int[] t = new int[256];
        t[0x00]=1;t[0x01]=1;t[0x02]=2;t[0x03]=3;t[0x04]=1;t[0x05]=2;t[0x06]=3;
        t[0x07]=1;t[0x08]=2;t[0x09]=3;t[0x0a]=1;t[0x0b]=1;t[0x0c]=1;t[0x0d]=1;
        t[0x0e]=1;t[0x0f]=1;t[0x10]=1;t[0x11]=1;t[0x12]=1;t[0x13]=2;t[0x14]=3;
        t[0x15]=2;t[0x16]=2;t[0x17]=3;t[0x18]=5;t[0x19]=2;t[0x1a]=2;t[0x1b]=3;
        t[0x1c]=2;t[0x1d]=1;t[0x1e]=1;t[0x1f]=2;t[0x20]=2;t[0x21]=1;t[0x22]=2;
        t[0x23]=2;t[0x24]=3;t[0x25]=3;t[0x26]=3;t[0x27]=1;t[0x28]=1;t[0x29]=2;
        t[0x2a]=3;t[0x2b]=3;t[0x2c]=3;
        for(int i=0x2d;i<=0x3d;i++) t[i]=2;
        for(int i=0x44;i<=0x6d;i++) t[i]=2;
        for(int i=0x6e;i<=0x72;i++) t[i]=3;
        for(int i=0x74;i<=0x78;i++) t[i]=3;
        for(int i=0x7b;i<=0x8f;i++) t[i]=1;
        for(int i=0x90;i<=0xaf;i++) t[i]=2;
        for(int i=0xb0;i<=0xcf;i++) t[i]=1;
        for(int i=0xd0;i<=0xd7;i++) t[i]=2;
        for(int i=0xd8;i<=0xe2;i++) t[i]=2;
        t[0xfa]=4;t[0xfb]=4;t[0xfc]=3;t[0xfd]=3;t[0xfe]=2;t[0xff]=2;
        return t;
    }

    // =========================================================================
    // PUBLIC PATCH API
    // =========================================================================

    public static byte[] patch(byte[] dex, Set<String> patchKeys, Progress p) {
        if (dex == null || dex.length < HEADER_SIZE)
            throw new IllegalArgumentException("DEX null/too small");
        if (patchKeys == null || patchKeys.isEmpty()) {
            new DexFile(dex).validate(); return dex.clone();
        }
        DexFile file = new DexFile(dex);
        file.validate();
        byte[] out = dex.clone();

        log(p, "DEX: " + file.classDefsSize + " classes, " +
            file.methodIdsSize + " methods, " + file.stringIdsSize + " strings");

        int l0 = applyHexPatterns(file, out, patchKeys);
        log(p, "  [L0] IAP_BYPASS patterns: " + l0);

        int l1 = applyMethodRecipes(file, out, patchKeys, p);

        int l2 = applyCallSiteNops(file, out, patchKeys, p);

        int l3 = applyOwnerStubs(file, out, patchKeys);
        log(p, "  [L2] owner stubs: " + l3);

        int total = l0 + l1 + l2 + l3;
        log(p, "  total mutations: " + total);
        if (total == 0) return dex.clone();

        recomputeChecksums(out);
        new DexFile(out).validate();
        return out;
    }

    // L0
    private static int applyHexPatterns(DexFile file, byte[] out, Set<String> keys) {
        int count = 0;
        for (int ci = 0; ci < file.classDefsSize; ci++) {
            int cdef = file.classDefsOff + ci * CLASS_DEF_SIZE;
            int cdoff = file.readU32(cdef + 24);
            if (cdoff == 0) continue;
            ClassData cd = parseClassData(out, cdoff);
            for (EncodedMethod m : cd.methods) {
                if ((m.accessFlags & (ACC_NATIVE|ACC_ABSTRACT)) != 0
                    || m.codeOffset == 0 || (m.codeOffset & 3) != 0) continue;
                try {
                    CodeItem code = CodeItem.parse(out, m.codeOffset);
                    if (code.insnsSize < 2) continue;
                    for (HexRecipe r : HEX_RECIPES) {
                        if (!keys.contains(r.key)) continue;
                        if (r.original.length > code.insnsSize * 2) continue;
                        int end = code.insnsOffset + code.insnsSize * 2 - r.original.length;
                        for (int pos = code.insnsOffset; pos <= end; pos++) {
                            if (matches(out, pos, r.original)) {
                                applyRepl(out, pos, r.original, r.replaced);
                                count++; break;
                            }
                        }
                    }
                } catch (Exception ignored) {}
            }
        }
        return count;
    }

    private static boolean matches(byte[] d, int off, int[] pat) {
        if (off + pat.length > d.length) return false;
        for (int i = 0; i < pat.length; i++) {
            if (pat[i] == WILDCARD) continue;
            if ((d[off+i] & 0xFF) != pat[i]) return false;
        }
        return true;
    }

    private static void applyRepl(byte[] d, int off, int[] orig, int[] repl) {
        int len = Math.min(orig.length, repl.length);
        for (int i = 0; i < len; i++)
            if (repl[i] != -1) d[off+i] = (byte) repl[i];
    }

    // L1
    private static int applyMethodRecipes(DexFile file, byte[] out, Set<String> keys, Progress p) {
        int count = 0;
        for (int ci = 0; ci < file.classDefsSize; ci++) {
            int cdef = file.classDefsOff + ci * CLASS_DEF_SIZE;
            int cdoff = file.readU32(cdef + 24);
            if (cdoff == 0) continue;
            ClassData cd = parseClassData(out, cdoff);
            for (EncodedMethod m : cd.methods) {
                if ((m.accessFlags & (ACC_NATIVE|ACC_ABSTRACT)) != 0
                    || m.codeOffset == 0 || (m.codeOffset & 3) != 0) continue;
                MethodInfo info;
                try { info = file.getMethodInfo(m.methodIndex); }
                catch (Exception e) { continue; }
                for (MethodRecipe r : METHOD_RECIPES) {
                    if (!keys.contains(r.key) || !r.name.equals(info.name)) continue;
                    boolean rm = r.ret.equals(info.returnDescriptor) ||
                        (r.ret.equals("L") && info.returnDescriptor.startsWith("L"));
                    if (!rm) continue;
                    try {
                        CodeItem code = CodeItem.parse(out, m.codeOffset);
                        int minU = requiredUnits(info.returnDescriptor);
                        if (code.triesSize != 0) {
                            int b = firstBoundary(out, code.insnsOffset, code.insnsSize, minU);
                            if (b < 0) continue;
                            for (int x = 0; x < b*2; x++) out[code.insnsOffset+x] = 0;
                            emitStub(out, code.insnsOffset, b, code.registersSize, info.returnDescriptor, r.val);
                        } else {
                            if (code.insnsSize < minU) continue;
                            emitStub(out, code.insnsOffset, code.insnsSize, code.registersSize, info.returnDescriptor, r.val);
                        }
                        count++; break;
                    } catch (Exception ignored) {}
                }
            }
        }
        log(p, "  [L1] DISABLE_ANALYTICS SDK nops: " + count + " (" + count + " method IDs targeted)");
        return count;
    }

    // L2
    private static int applyCallSiteNops(DexFile file, byte[] out, Set<String> keys, Progress p) {
        Set<Integer> targets = new HashSet<>();
        int labeled = 0;
        for (Map.Entry<String,String[]> e : SDK_MARKERS.entrySet()) {
            if (!keys.contains(e.getKey())) continue;
            for (int mi = 0; mi < file.methodIdsSize; mi++) {
                int off = file.methodIdsOff + mi * METHOD_ID_SIZE;
                int typeIdx = readU16(out, off);
                try {
                    String desc = file.getTypeDescriptor(typeIdx);
                    for (String marker : e.getValue()) {
                        if (desc.contains(marker)) { targets.add(mi); labeled++; break; }
                    }
                } catch (Exception ignored) {}
            }
        }
        if (targets.isEmpty()) return 0;

        int nops = 0;
        for (int ci = 0; ci < file.classDefsSize; ci++) {
            int cdef = file.classDefsOff + ci * CLASS_DEF_SIZE;
            int cdoff = file.readU32(cdef + 24);
            if (cdoff == 0) continue;
            ClassData cd = parseClassData(out, cdoff);
            for (EncodedMethod m : cd.methods) {
                if ((m.accessFlags & (ACC_NATIVE|ACC_ABSTRACT)) != 0 || m.codeOffset == 0) continue;
                try {
                    CodeItem code = CodeItem.parse(out, m.codeOffset);
                    int u = 0;
                    while (u < code.insnsSize) {
                        int op = readU16(out, code.insnsOffset + u*2) & 0xFF;
                        boolean inv = (op>=0x6e&&op<=0x72)||(op>=0x74&&op<=0x78);
                        if (inv && u+1 < code.insnsSize) {
                            int mid = readU16(out, code.insnsOffset + (u+1)*2);
                            if (targets.contains(mid)) {
                                int sz = OPCODE_UNITS[op];
                                if (sz > 0 && u+sz <= code.insnsSize) {
                                    // LP CRITICAL FIX: NEVER nop an invoke whose return value
                                    // is consumed by move-result (0x0A), move-result-wide (0x0B),
                                    // or move-result-object (0x0C). Zeroing such an invoke leaves
                                    // garbage in the result register → NPE/VerifyError → crash.
                                    // Only nop "fire and forget" calls (void or ignored return).
                                    int nextU = u + sz;
                                    boolean returnConsumed = nextU < code.insnsSize &&
                                        (readU16(out, code.insnsOffset + nextU*2) & 0xFF) >= 0x0A &&
                                        (readU16(out, code.insnsOffset + nextU*2) & 0xFF) <= 0x0C;
                                    if (!returnConsumed) {
                                        for (int x = 0; x < sz*2; x++) out[code.insnsOffset+u*2+x] = 0;
                                        nops++;
                                    }
                                    u += sz; continue;
                                }
                            }
                        }
                        int sz = OPCODE_UNITS[op]; u += (sz>0)?sz:1;
                    }
                } catch (Exception ignored) {}
            }
        }
        log(p, "  SDK call-site nops: " + nops + " (" + labeled + " method IDs targeted)");
        return nops;
    }

    // L3
    private static int applyOwnerStubs(DexFile file, byte[] out, Set<String> keys) {
        int count = 0;
        for (int ci = 0; ci < file.classDefsSize; ci++) {
            int cdef = file.classDefsOff + ci * CLASS_DEF_SIZE;
            String desc;
            try { desc = file.getTypeDescriptor(file.readU32(cdef)); }
            catch (Exception e) { continue; }
            int cdoff = file.readU32(cdef + 24);
            if (cdoff == 0) continue;
            String ak = null;
            for (Map.Entry<String,String[]> e : OWNER_MARKERS.entrySet()) {
                if (!keys.contains(e.getKey())) continue;
                for (String mk : e.getValue()) if (desc.contains(mk)) { ak=e.getKey(); break; }
                if (ak != null) break;
            }
            if (ak == null) continue;
            ClassData cd = parseClassData(out, cdoff);
            for (EncodedMethod m : cd.methods) {
                if ((m.accessFlags & (ACC_NATIVE|ACC_ABSTRACT)) != 0
                    || m.codeOffset == 0 || (m.codeOffset & 3) != 0) continue;
                try {
                    MethodInfo info = file.getMethodInfo(m.methodIndex);
                    CodeItem code = CodeItem.parse(out, m.codeOffset);
                    int minU = requiredUnits(info.returnDescriptor);
                    if (code.triesSize != 0) {
                        int b = firstBoundary(out, code.insnsOffset, code.insnsSize, minU);
                        if (b < 0) continue;
                        for (int x = 0; x < b*2; x++) out[code.insnsOffset+x] = 0;
                        emitStub(out, code.insnsOffset, b, code.registersSize, info.returnDescriptor, 0);
                    } else {
                        if (code.insnsSize < minU) continue;
                        emitStub(out, code.insnsOffset, code.insnsSize, code.registersSize, info.returnDescriptor, 0);
                    }
                    count++;
                } catch (Exception ignored) {}
            }
        }
        return count;
    }

    // =========================================================================
    // SCAN API
    // =========================================================================

    public static Set<String> scanStructuralKeys(byte[] dex) {
        DexFile file = new DexFile(dex); file.validate();
        Set<String> keys = new HashSet<>();
        // L0 hex
        for (HexRecipe r : HEX_RECIPES) {
            if (keys.contains(r.key)) continue;
            loop: for (int ci=0;ci<file.classDefsSize;ci++) {
                int cdef=file.classDefsOff+ci*CLASS_DEF_SIZE;
                int cdoff=file.readU32(cdef+24); if(cdoff==0) continue;
                for (EncodedMethod m : parseClassData(dex,cdoff).methods) {
                    if ((m.accessFlags&(ACC_NATIVE|ACC_ABSTRACT))!=0||m.codeOffset==0) continue;
                    try {
                        CodeItem code=CodeItem.parse(dex,m.codeOffset);
                        int end=code.insnsOffset+code.insnsSize*2-r.original.length;
                        for(int pos=code.insnsOffset;pos<=end;pos++)
                            if(matches(dex,pos,r.original)){keys.add(r.key);break loop;}
                    } catch(Exception ignored){}
                }
            }
        }
        // L1 method names
        for (MethodRecipe r : METHOD_RECIPES) {
            if (keys.contains(r.key)) continue;
            loop: for (int ci=0;ci<file.classDefsSize;ci++) {
                int cdef=file.classDefsOff+ci*CLASS_DEF_SIZE;
                int cdoff=file.readU32(cdef+24); if(cdoff==0) continue;
                for (EncodedMethod m : parseClassData(dex,cdoff).methods) {
                    try {
                        MethodInfo info=file.getMethodInfo(m.methodIndex);
                        if(r.name.equals(info.name)&&
                           (r.ret.equals(info.returnDescriptor)||
                            (r.ret.equals("L")&&info.returnDescriptor.startsWith("L")))){
                            keys.add(r.key); break loop;
                        }
                    } catch(Exception ignored){}
                }
            }
        }
        // L3 owner
        for (Map.Entry<String,String[]> e : OWNER_MARKERS.entrySet()) {
            if (keys.contains(e.getKey())) continue;
            for (int ci=0;ci<file.classDefsSize;ci++) {
                int cdef=file.classDefsOff+ci*CLASS_DEF_SIZE;
                try {
                    String d=file.getTypeDescriptor(file.readU32(cdef));
                    for(String mk:e.getValue()) if(d.contains(mk)){keys.add(e.getKey());break;}
                } catch(Exception ignored){}
                if(keys.contains(e.getKey())) break;
            }
        }
        return keys;
    }

    public static Set<String> scanMarkers(byte[] data) {
        Set<String> keys = new HashSet<>();
        for(Map.Entry<String,String[]> e:SDK_MARKERS.entrySet())
            for(String m:e.getValue()) if(containsUtf8(data,m)){keys.add(e.getKey());break;}
        if(containsUtf8(data,"getSignatures")||containsUtf8(data,"signingInfo"))
            keys.add("SIGNATURE_BYPASS");
        if(containsUtf8(data,"SafetyNet")||containsUtf8(data,"play/core/integrity"))
            keys.add("SAFETYNET_BYPASS");
        if(containsUtf8(data,"frida")||containsUtf8(data,"XposedBridge"))
            keys.add("FRIDA_BYPASS");
        if(containsUtf8(data,"FLAG_SECURE")) keys.add("DISABLE_FLAG_SECURE");
        if(containsUtf8(data,"ILicensingService")||containsUtf8(data,"LICENSED"))
            keys.add("LICENSE_BYPASS");
        if(containsUtf8(data,"BillingClient")||containsUtf8(data,"PURCHASED"))
            keys.add("IAP_BYPASS");
        if(containsUtf8(data,"isRooted")||containsUtf8(data,"RootBeer"))
            keys.add("ROOT_BYPASS");
        return keys;
    }

    public static Set<String> scanKeys(byte[] dex) {
        Set<String> k = new HashSet<>(scanStructuralKeys(dex));
        k.addAll(scanMarkers(dex)); return k;
    }

    public static java.util.List<String[]> quickScan(InputStream input) throws IOException {
        byte[] data = readAll(input);
        Set<String> keys = scanKeys(data);
        java.util.List<String[]> result = new ArrayList<>();
        for (String key : keys) result.add(new String[]{key, describeKey(key)});
        return result;
    }

    private static String describeKey(String k) {
        switch(k) {
            case "REMOVE_ADS":          return "Ad SDK entry points detected";
            case "DISABLE_ANALYTICS":   return "Analytics SDK detected";
            case "REMOVE_TELEMETRY":    return "Telemetry/crash SDK detected";
            case "SSL_BYPASS":          return "TLS pinning detected";
            case "ROOT_BYPASS":         return "Root detection detected";
            case "SAFETYNET_BYPASS":    return "SafetyNet/Play Integrity detected";
            case "LICENSE_BYPASS":      return "License check detected";
            case "IAP_BYPASS":          return "In-app billing detected";
            case "SIGNATURE_BYPASS":    return "Signature verification detected";
            case "GOOGLE_PLAY_BYPASS":  return "Play Services gate detected";
            case "DISABLE_FLAG_SECURE": return "FLAG_SECURE usage detected";
            case "FRIDA_BYPASS":        return "Anti-Frida/Xposed detected";
            default:                    return "Detected";
        }
    }

    // =========================================================================
    // MANIFEST PATCHING
    // =========================================================================

    public static byte[] patchManifest(byte[] manifest, Set<String> patchKeys) {
        if (manifest==null||manifest.length<8)
            throw new IllegalArgumentException("Manifest null/small");
        if (patchKeys==null||patchKeys.isEmpty()) return manifest.clone();
        byte[] out = manifest.clone();
        int pool=-1, resMap=-1, cursor=0;
        while (cursor < out.length) {
            if (cursor+8>out.length) throw new IllegalArgumentException("Truncated AXML at "+cursor);
            int type=readU16(out,cursor), hdrSz=readU16(out,cursor+2);
            int chunkSz=readU32Checked(out,cursor+4);
            if (hdrSz<8||chunkSz<hdrSz||(long)cursor+chunkSz>out.length)
                throw new IllegalArgumentException("Invalid AXML chunk at "+cursor);
            if (type==RES_STRING_POOL_TYPE&&pool<0) pool=cursor;
            else if (type==RES_XML_RESOURCE_MAP&&resMap<0) resMap=cursor;
            cursor+=chunkSz;
        }
        if (pool<0||resMap<0) throw new IllegalArgumentException("AXML pool/map not found");
        boolean changed=false; cursor=0;
        while (cursor<out.length) {
            int type=readU16(out,cursor), chunkSz=readU32Checked(out,cursor+4);
            if (type==RES_XML_START_ELEMENT) changed|=patchElem(out,cursor,chunkSz,resMap,patchKeys);
            cursor+=chunkSz;
        }
        return changed ? out : manifest.clone();
    }

    public static Set<String> scanManifestKeys(byte[] manifest) {
        Set<String> keys=new HashSet<>();
        if (manifest==null||manifest.length<8) return keys;
        int resMap=-1, cursor=0;
        while (cursor<manifest.length) {
            if (cursor+8>manifest.length) return keys;
            int type=readU16(manifest,cursor), hdrSz=readU16(manifest,cursor+2);
            int chunkSz=readU32Checked(manifest,cursor+4);
            if (hdrSz<8||chunkSz<hdrSz||(long)cursor+chunkSz>manifest.length) return keys;
            if (type==RES_XML_RESOURCE_MAP) resMap=cursor;
            cursor+=chunkSz;
        }
        if (resMap<0) return keys;
        cursor=0;
        while (cursor<manifest.length) {
            int type=readU16(manifest,cursor), chunkSz=readU32Checked(manifest,cursor+4);
            if (type==RES_XML_START_ELEMENT) scanElem(manifest,cursor,chunkSz,resMap,keys);
            cursor+=chunkSz;
        }
        return keys;
    }

    private static boolean patchElem(byte[] d, int chunk, int cSz, int rmOff, Set<String> keys) {
        if (chunk+36>d.length) return false;
        int nh=readU16(d,chunk+2), ext=chunk+nh;
        if (ext+20>d.length) return false;
        int as=readU16(d,ext+8), asz=readU16(d,ext+10), ac=readU16(d,ext+12);
        if (asz<20||ac<=0) return false;
        int base=ext+as;
        if ((long)base+(long)ac*asz>chunk+cSz||(long)base+(long)ac*asz>d.length) return false;
        boolean changed=false;
        for (int i=0;i<ac;i++) {
            int attr=base+i*asz, nIdx=readU32(d,attr+4);
            int rid=resolveResId(d,rmOff,nIdx);
            if ((d[attr+15]&0xFF)!=TYPE_INT_BOOLEAN) continue;
            if (rid==ATTR_DEBUGGABLE&&keys.contains("FORCE_DEBUGGABLE")){writeBool(d,attr,true);changed=true;}
            if (rid==ATTR_EXPORTED&&keys.contains("EXPORT_ALL_COMPONENTS")){writeBool(d,attr,true);changed=true;}
            if (rid==ATTR_ALLOW_BACKUP&&keys.contains("ALLOW_BACKUP")){writeBool(d,attr,true);changed=true;}
            if (rid==ATTR_FULL_BACKUP_ONLY&&keys.contains("ALLOW_BACKUP")){writeBool(d,attr,false);changed=true;}
        }
        return changed;
    }

    private static void scanElem(byte[] d, int chunk, int cSz, int rmOff, Set<String> keys) {
        if (chunk+36>d.length) return;
        int nh=readU16(d,chunk+2), ext=chunk+nh;
        if (ext+20>d.length) return;
        int as=readU16(d,ext+8), asz=readU16(d,ext+10), ac=readU16(d,ext+12);
        if (asz<20||ac<=0) return;
        int base=ext+as;
        if ((long)base+(long)ac*asz>chunk+cSz) return;
        for (int i=0;i<ac;i++) {
            int attr=base+i*asz, nIdx=readU32(d,attr+4);
            int rid=resolveResId(d,rmOff,nIdx);
            if ((d[attr+15]&0xFF)!=TYPE_INT_BOOLEAN) continue;
            boolean cur=readU32(d,attr+16)!=0;
            if (rid==ATTR_DEBUGGABLE&&!cur) keys.add("FORCE_DEBUGGABLE");
            if (rid==ATTR_EXPORTED&&!cur) keys.add("EXPORT_ALL_COMPONENTS");
            if (rid==ATTR_ALLOW_BACKUP&&!cur) keys.add("ALLOW_BACKUP");
            if (rid==ATTR_FULL_BACKUP_ONLY&&cur) keys.add("ALLOW_BACKUP");
        }
    }

    private static int resolveResId(byte[] d, int rmOff, int sIdx) {
        int hdrSz=readU16(d,rmOff+2), base=rmOff+hdrSz;
        long off=(long)base+(long)sIdx*4L;
        if (off<0||off+4>d.length) return 0;
        return readU32Checked(d,(int)off);
    }
    private static void writeBool(byte[] d, int attr, boolean v) {
        writeU16(d,attr+12,8); d[attr+14]=0; d[attr+15]=TYPE_INT_BOOLEAN;
        writeU32(d,attr+16,v?1:0);
    }

    // =========================================================================
    // CHECKSUMS
    // =========================================================================

    public static void recomputeChecksums(byte[] dex) {
        if (dex.length < HEADER_SIZE) throw new IllegalArgumentException("DEX too small");
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(dex, 32, dex.length-32);
            byte[] digest = sha1.digest();
            System.arraycopy(digest, 0, dex, 12, digest.length);
            Adler32 adler = new Adler32();
            adler.update(dex, 12, dex.length-12);
            writeU32(dex, 8, (int)adler.getValue());
        } catch (Exception e) {
            throw new IllegalArgumentException("Checksum failed: " + e.getMessage(), e);
        }
    }

    // =========================================================================
    // STUB EMISSION
    // =========================================================================

    private static int requiredUnits(String ret) {
        if ("V".equals(ret)) return 1;
        if ("J".equals(ret)||"D".equals(ret)) return 3;
        return 2;
    }

    private static void emitStub(byte[] d, int off, int size, int regs, String ret, int val) {
        for (int i=0;i<size*2;i++) d[off+i]=0;
        if ("V".equals(ret)) { writeU16(d,off,0x000E); return; }
        if (regs == 0) return;
        if ("J".equals(ret)||"D".equals(ret)) {
            writeU16(d,off,0x0016); writeU16(d,off+2,0x0000); writeU16(d,off+4,0x0010); return;
        }
        // const/4 vA, #B: format 11n bits[15:12]=B, bits[11:8]=A(0), bits[7:0]=0x12
        writeU16(d, off, 0x0012 | ((val&0xF)<<12));
        writeU16(d, off+2, (ret.startsWith("L")||ret.startsWith("[")) ? 0x0011 : 0x000F);
    }

    private static int firstBoundary(byte[] d, int insnsOff, int insnsSize, int minUnits) {
        int unit = 0;
        while (unit < minUnits) {
            if (unit >= insnsSize) return -1;
            int op = readU16(d, insnsOff+unit*2) & 0xFF;
            int sz = OPCODE_UNITS[op];
            if (sz<=0||unit+sz>insnsSize) return -1;
            unit += sz;
        }
        return unit;
    }

    // =========================================================================
    // DEX MODEL
    // =========================================================================

    private static final class DexFile {
        final byte[] bytes;
        final int fileSize,stringIdsSize,stringIdsOff,typeIdsSize,typeIdsOff;
        final int protoIdsSize,protoIdsOff,methodIdsSize,methodIdsOff;
        final int classDefsSize,classDefsOff;

        DexFile(byte[] b) {
            bytes=b;
            fileSize=readU32Checked(b,0x20);
            stringIdsSize=readU32Checked(b,0x38); stringIdsOff=readU32Checked(b,0x3C);
            typeIdsSize=readU32Checked(b,0x40);   typeIdsOff=readU32Checked(b,0x44);
            protoIdsSize=readU32Checked(b,0x48);  protoIdsOff=readU32Checked(b,0x4C);
            methodIdsSize=readU32Checked(b,0x58); methodIdsOff=readU32Checked(b,0x5C);
            classDefsSize=readU32Checked(b,0x60); classDefsOff=readU32Checked(b,0x64);
        }

        void validate() {
            if (bytes.length < HEADER_SIZE) throw new IllegalArgumentException("DEX header truncated");
            if (bytes[0]!='d'||bytes[1]!='e'||bytes[2]!='x'||bytes[3]!='\n')
                throw new IllegalArgumentException("Invalid DEX magic");
            if (bytes[7] != 0) throw new IllegalArgumentException("Invalid DEX magic terminator");
            if (readU32Checked(bytes,0x28) != DEX_ENDIAN)
                throw new IllegalArgumentException("Unsupported endian");
            if (fileSize != bytes.length)
                throw new IllegalArgumentException("file_size mismatch: hdr=" + fileSize + " actual=" + bytes.length);
        }

        int readU32(int off) { return readU32Checked(bytes, off); }

        String getString(int idx) {
            if (idx<0||idx>=stringIdsSize) throw new IllegalArgumentException("string idx OOB: "+idx);
            int soff = readU32(stringIdsOff + idx*4);
            return readMutf8(bytes, soff);
        }

        String getTypeDescriptor(int typeIdx) {
            if (typeIdx<0||typeIdx>=typeIdsSize) throw new IllegalArgumentException("type idx OOB: "+typeIdx);
            return getString(readU32(typeIdsOff + typeIdx*4));
        }

        MethodInfo getMethodInfo(int mi) {
            if (mi<0||mi>=methodIdsSize) throw new IllegalArgumentException("method idx OOB: "+mi);
            int off = methodIdsOff + mi * METHOD_ID_SIZE;
            int protoIdx = readU16(bytes, off+2);
            int nameIdx  = readU32(off+4);
            if (protoIdx<0||protoIdx>=protoIdsSize) throw new IllegalArgumentException("proto OOB");
            // return_type_idx is at +4 from proto_id start (NOT +8 — that's parameters_off)
            int retTypeIdx = readU32(protoIdsOff + protoIdx * PROTO_ID_SIZE + 4);
            return new MethodInfo(mi, getString(nameIdx), getTypeDescriptor(retTypeIdx));
        }
    }

    private static final class MethodInfo {
        final int methodIndex; final String name, returnDescriptor;
        MethodInfo(int mi, String n, String r) { methodIndex=mi; name=n; returnDescriptor=r; }
    }

    private static final class CodeItem {
        final int registersSize, triesSize, insnsSize, insnsOffset;
        CodeItem(int rs,int ts,int ins,int io){registersSize=rs;triesSize=ts;insnsSize=ins;insnsOffset=io;}
        static CodeItem parse(byte[] d, int off) {
            checkRange(off, 16, d.length, "code_item");
            int ins = readU32Checked(d, off+12);
            long end = (long)off + 16L + (long)ins * 2L;
            if (end > d.length) throw new IllegalArgumentException("code_item insns exceed DEX");
            return new CodeItem(readU16(d,off), readU16(d,off+6), ins, off+16);
        }
    }

    private static final class EncodedMethod {
        final int methodIndex, accessFlags, codeOffset;
        EncodedMethod(int mi,int af,int co){methodIndex=mi;accessFlags=af;codeOffset=co;}
    }

    private static final class ClassData {
        final List<EncodedMethod> methods;
        ClassData(List<EncodedMethod> m){methods=m;}
    }

    private static ClassData parseClassData(byte[] d, int off) {
        Cursor c = new Cursor(d, off);
        int sf=c.uleb(), inst=c.uleb(), dm=c.uleb(), vm=c.uleb();
        for (int i=0;i<sf+inst;i++) { c.uleb(); c.uleb(); }
        List<EncodedMethod> methods = new ArrayList<>();
        int prev = 0;
        for (int i=0;i<dm+vm;i++) {
            if (i==dm) prev=0;
            int delta=c.uleb(), flags=c.uleb(), co=c.uleb();
            prev += delta;
            methods.add(new EncodedMethod(prev, flags, co));
        }
        return new ClassData(methods);
    }

    // =========================================================================
    // MUTF-8
    // =========================================================================

    private static String readMutf8(byte[] d, int off) {
        Cursor c = new Cursor(d, off);
        c.uleb(); // skip string length
        StringBuilder sb = new StringBuilder();
        while (c.position < d.length) {
            int b = d[c.position++] & 0xFF;
            if (b == 0) break;
            if ((b&0x80)==0) { sb.append((char)b); continue; }
            if ((b&0xE0)==0xC0) {
                if (c.position>=d.length) break;
                int b2 = d[c.position++]&0xFF;
                sb.append(b==0xC0&&b2==0x80 ? '\u0000' : (char)(((b&0x1F)<<6)|(b2&0x3F)));
                continue;
            }
            if ((b&0xF0)==0xE0) {
                if (c.position+1>=d.length) break;
                int b2=d[c.position++]&0xFF, b3=d[c.position++]&0xFF;
                sb.append((char)(((b&0x0F)<<12)|((b2&0x3F)<<6)|(b3&0x3F)));
                continue;
            }
        }
        return sb.toString();
    }

    // =========================================================================
    // BINARY HELPERS
    // =========================================================================

    private static int readU16(byte[] d, int off) {
        checkRange(off,2,d.length,"u16");
        return (d[off]&0xFF)|((d[off+1]&0xFF)<<8);
    }
    private static int readU32Checked(byte[] d, int off) {
        checkRange(off,4,d.length,"u32");
        return (d[off]&0xFF)|((d[off+1]&0xFF)<<8)|((d[off+2]&0xFF)<<16)|((d[off+3]&0xFF)<<24);
    }
    private static int readU32(byte[] d, int off) { return readU32Checked(d, off); }
    private static void writeU16(byte[] d, int off, int v) {
        checkRange(off,2,d.length,"u16w"); d[off]=(byte)v; d[off+1]=(byte)(v>>>8);
    }
    private static void writeU32(byte[] d, int off, int v) {
        checkRange(off,4,d.length,"u32w");
        d[off]=(byte)v; d[off+1]=(byte)(v>>>8); d[off+2]=(byte)(v>>>16); d[off+3]=(byte)(v>>>24);
    }
    private static void checkRange(int off, int len, int total, String w) {
        if (off<0||len<0||(long)off+len>total)
            throw new IllegalArgumentException("OOB "+w+": off="+off+" len="+len+" total="+total);
    }
    private static boolean containsUtf8(byte[] data, String pat) {
        byte[] pb; try { pb=pat.getBytes("UTF-8"); } catch (Exception e) { return false; }
        if (pb.length==0||pb.length>data.length) return false;
        outer: for (int i=0;i<=data.length-pb.length;i++) {
            for (int j=0;j<pb.length;j++) if (data[i+j]!=pb[j]) continue outer;
            return true;
        }
        return false;
    }
    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536]; int n;
        while ((n=in.read(buf))!=-1) out.write(buf,0,n);
        return out.toByteArray();
    }
    private static void log(Progress p, String msg) { if (p!=null) p.log(msg); }

    private static final class Cursor {
        final byte[] data; int position;
        Cursor(byte[] d, int p) { data=d; position=p; }
        int uleb() {
            int r=0,s=0;
            for (int i=0;i<5;i++) {
                if (position>=data.length) return r;
                int b=data[position++]&0xFF; r|=(b&0x7F)<<s;
                if ((b&0x80)==0) return r; s+=7;
            }
            return r;
        }
    }

    // =========================================================================
    // COMPAT
    // =========================================================================

    public static byte[] applyAdsDomainBlock(byte[] dex, java.util.List<String> domains) {
        if (dex==null) throw new IllegalArgumentException("DEX null");
        new DexFile(dex).validate(); return dex.clone();
    }
}
