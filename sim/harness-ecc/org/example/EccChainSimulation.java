package org.example;

import android.content.Context;
import com.example.ailiro_ud.KeyStoreManager;
import com.example.ailiro_ud.MyHostApduService;
import com.example.ailiro_ud.UserDevice;
import com.example.ailiro_ud.UserDeviceHolder;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.PrintStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * Full-chain simulation, classical ECC baseline: the Reader's real benchmark code in CLASSIC mode talks
 * through FakeNfcChannel to the ECC phone build's real HCE service and protocol code.
 *
 * Usage: EccChainSimulation <reader cert dir> <phone assets dir> [iterations]
 */
public class EccChainSimulation {
    static int passed = 0, failed = 0;
    static void check(String what, boolean ok) {
        System.out.println((ok ? "  [PASS] " : "  [FAIL] ") + what);
        if (ok) passed++; else failed++;
    }

    public static void main(String[] a) throws Exception {
        String d = a[0]; File assets = new File(a[1]);
        int iterations = a.length > 2 ? Integer.parseInt(a[2]) : 5;
        PrintStream console = System.out;
        PQCConfig.MODE = PQCConfig.Mode.CLASSIC;
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        Security.addProvider(new org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider());
        sim.keystore.SimAndroidKeyStore.install();
        Context.assetDir = assets;
        console.println("ECC baseline full-chain simulation, " + iterations + " consecutive transactions");

        // ---------------- phone: start-up sequence of the patched AuthActivity ----------------
        PublicKey cipk;
        try (InputStream in = new Context().getAssets().open("CI_certificate.pem")) {
            cipk = CertificateFactory.getInstance("X.509").generateCertificate(in).getPublicKey();
        }
        KeyStoreManager.ensureECCKeyExists("user_device_ecc_key");
        UserDevice ud = new UserDevice(null);
        UserDeviceHolder.set(ud);
        UserDeviceHolder.setCIPK(cipk);
        MyHostApduService hce = new MyHostApduService();
        hce.onCreate();

        // ---------------- reader: start-up sequence of Reader.main, classic branch ----------------
        X509Certificate rc = CertGenerator.loadCertificate(d + "/Reader_certificate.pem");
        X509Certificate ci = CertGenerator.loadCertificate(d + "/CI_certificate.pem");
        Reader reader = new Reader(TrustFramework.toFixedLengthBytes("wbl", 16),
                new KeyPair(CertGenerator.loadPublicKeyWithBC(d + "/Reader_certificate.pem"),
                        CertGenerator.loadPrivateKeyWithBC(d + "/Reader_SK.pem")), rc, new ArrayList<>(List.of(ci)));
        FakeNfcChannel nfc = new FakeNfcChannel(hce);
        Field f = Reader.class.getDeclaredField("channel"); f.setAccessible(true); f.set(reader, nfc);

        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        Throwable err = run(reader, iterations, cap, console);
        String out = cap.toString("UTF-8");
        console.println("\n[1] Reader benchmark (menu option 9, CLASSIC) against the ECC phone build's HCE service");
        for (String l : out.split("\n"))
            if (l.matches("^(AUTH0|LOADCERT|AUTH1|TOTAL),\\d+,\\d+.*") || l.startsWith("=== RESULTS") || l.matches("^(Phase|AUTH0|LOADCERT|AUTH1|TOTAL) +\\|.*")
                    || l.contains("✗") || l.toLowerCase().contains("fail") || l.toLowerCase().contains("verif"))
                console.println("      " + l.trim());
        if (err != null) { console.println("  exception: " + err); err.printStackTrace(console); }
        check("benchmark completed without exception", err == null);
        check("no failure message printed by the Reader", !out.contains("✗") && !out.toLowerCase().contains("failed"));
        int n = nfc.log.size();
        boolean swOk = true; for (FakeNfcChannel.Exchange e : nfc.log) swOk &= e.sw == 0x9000;
        check("every exchange ended with SW 9000 (" + n + " exchanges)", swOk && n == iterations * 6);
        if (n >= 6) {
            console.println("      last transaction, application-level transport (SELECT excluded):");
            int cmd = 0, rsp = 0, bytes = 0;
            for (FakeNfcChannel.Exchange e : nfc.log.subList(n - 6, n)) {
                if (e.ins == 0xA4) continue;
                String name = e.ins == 0x80 ? "AUTH0" : e.ins == 0xD1 ? "LOADCERT" : "AUTH1";
                console.printf("        %-8s command APDUs %2d (%4d B data)   response APDUs %2d (%4d B data)%n",
                        name, e.cmdChunks, e.cmdData, e.rspChunks, e.rspData);
                cmd += e.cmdChunks; rsp += e.rspChunks; bytes += e.cmdData + e.rspData;
            }
            console.printf("        total    command APDUs %d, response APDUs %d, %d B of protocol data%n", cmd, rsp, bytes);
        }

        console.println("\n[2] Second benchmark call on the same connection");
        cap.reset();
        err = run(reader, 2, cap, console);
        if (err != null) console.println("  exception: " + err);
        check("two further transactions complete", err == null && !cap.toString("UTF-8").contains("✗"));

        console.println("\n[3] Negative case");
        nfc.tamper = (ins, body) -> { if (ins == 0x81 && body.length > 20) body[10] ^= 0x01; return body; };
        cap.reset();
        err = run(reader, 1, cap, console);
        check("Reader rejects an AUTH1 response with one flipped bit", err != null);
        nfc.tamper = null;

        console.println("\n=========================================");
        console.printf("  PASSED: %d%n  FAILED: %d%n", passed, failed);
        console.println("=========================================");
        System.exit(failed == 0 ? 0 : 1);
    }

    static Throwable run(Reader r, int arg, ByteArrayOutputStream cap, PrintStream console) throws Exception {
        Method m = Reader.class.getDeclaredMethod("testFullProtocolBenchmark", int.class); m.setAccessible(true);
        System.setOut(new PrintStream(cap, true, "UTF-8"));
        try { m.invoke(r, arg); return null; }
        catch (java.lang.reflect.InvocationTargetException e) { return e.getCause(); }
        finally { System.out.flush(); System.setOut(console); }
    }
}
