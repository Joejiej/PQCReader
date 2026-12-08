package org.example;

import android.content.Context;
import com.example.ailiro_ud.MyHostApduService;
import com.example.ailiro_ud.PQKeyManager;
import com.example.ailiro_ud.UserDevice;
import com.example.ailiro_ud.UserDeviceHolder;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * Full-chain simulation, PQ mode: the Reader's real benchmark code (SELECT / AUTH0 / LOADCERT / AUTH1)
 * talks through FakeNfcChannel to the phone's real HCE service and protocol code. Only the Android
 * platform layer (framework classes, Keystore, Binder) is replaced by the stand-ins in android-standins/.
 *
 * Usage: ChainSimulation <reader cert_pq dir> <phone assets dir> [iterations]
 */
public class ChainSimulation {
    static int passed = 0, failed = 0;
    static void check(String what, boolean ok) {
        System.out.println((ok ? "  [PASS] " : "  [FAIL] ") + what);
        if (ok) passed++; else failed++;
    }

    public static void main(String[] a) throws Exception {
        String certDir = a[0]; File assets = new File(a[1]);
        int iterations = a.length > 2 ? Integer.parseInt(a[2]) : 5;
        PrintStream console = System.out;
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        Security.addProvider(new org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider());
        sim.keystore.SimAndroidKeyStore.install();
        Context.assetDir = assets;
        console.println("PQ-Aliro full-chain simulation: D" + PQCConfig.DILITHIUM_LEVEL + " x K" + PQCConfig.KYBER_LEVEL
                + ", " + iterations + " consecutive transactions");

        // ---------------- phone: same start-up sequence as AliroApp + AuthActivity ----------------
        Context ctx = new Context();
        PQKeyManager.init(ctx, "DilithiumKek", "KyberKek");
        UserDevice ud = new UserDevice(ctx, null);
        UserDeviceHolder.set(ud);
        PublicKey cipk;
        try (InputStream in = ctx.getAssets().open("dilithium3_selfsigned_cert.pem")) {
            cipk = ((X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in)).getPublicKey();
        }
        UserDeviceHolder.setCIPK(cipk);
        MyHostApduService hce = new MyHostApduService();
        hce.onCreate();

        // ---------------- reader: same start-up sequence as Reader.main ----------------
        Reader reader = newReader(certDir);
        FakeNfcChannel nfc = new FakeNfcChannel(hce);
        setChannel(reader, nfc);

        // ---------------- 1. benchmark path, as menu option 9 ----------------
        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        Throwable err = run(reader, "testFullProtocolBenchmark", iterations, cap, console);
        String out = cap.toString("UTF-8");
        console.println("\n[1] Reader benchmark (menu option 9) against the phone's HCE service");
        for (String l : out.split("\n"))
            if (l.matches("^(AUTH0|LOADCERT|AUTH1|TOTAL),\\d+,\\d+.*") || l.startsWith("=== RESULTS") || l.matches("^(Phase|AUTH0|LOADCERT|AUTH1|TOTAL) +\\|.*"))
                console.println("      " + l.trim());
        if (err != null) { console.println("  exception: " + err); err.printStackTrace(console); }
        check("benchmark completed without exception", err == null);
        check("Reader verified the phone's AUTH1 response in all " + iterations + " transactions",
                count(out, "AUTH1 response verified") == iterations);
        check("no failure message printed by the Reader", !out.contains("✗") && !out.contains("failed"));

        // per-phase transport statistics of the last transaction
        List<FakeNfcChannel.Exchange> ex = nfc.log;
        int n = ex.size();
        check("each transaction is SELECT+AUTH0, SELECT+LOADCERT, SELECT+AUTH1 (" + n + " exchanges)", n == iterations * 6);
        boolean swOk = true; for (FakeNfcChannel.Exchange e : ex) swOk &= e.sw == 0x9000;
        check("every exchange ended with SW 9000 (LOADCERT accepted by the phone each time)", swOk);
        if (n >= 6) {
            console.println("      last transaction, application-level transport (SELECT excluded):");
            int cmd = 0, rsp = 0, bytes = 0;
            for (FakeNfcChannel.Exchange e : ex.subList(n - 6, n)) {
                if (e.ins == 0xA4) continue;
                String name = e.ins == 0x80 ? "AUTH0" : e.ins == 0xD1 ? "LOADCERT" : "AUTH1";
                console.printf("        %-8s command APDUs %2d (%4d B data)   response APDUs %2d (%4d B data)   wait polls %d%n",
                        name, e.cmdChunks, e.cmdData, e.rspChunks, e.rspData, e.polls);
                cmd += e.cmdChunks; rsp += e.rspChunks; bytes += e.cmdData + e.rspData;
            }
            console.printf("        total    command APDUs %d, response APDUs %d, %d B of protocol data%n", cmd, rsp, bytes);
            if (PQCConfig.DILITHIUM_LEVEL == 3 && PQCConfig.KYBER_LEVEL == 768)
                check("APDU counts equal the paper's Table (46 command + 29 response = 75)", cmd == 46 && rsp == 29);
        }

        // ---------------- 2. state is fresh per transaction ----------------
        console.println("\n[2] Second benchmark call on the same connection (state reset between calls)");
        cap.reset();
        err = run(reader, "testFullProtocolBenchmark", 2, cap, console);
        check("two further transactions verified", err == null && count(cap.toString("UTF-8"), "AUTH1 response verified") == 2);

        // ---------------- 3. negative: corrupted AUTH1 response must be rejected by the Reader ----------------
        console.println("\n[3] Negative cases");
        nfc.tamper = (ins, body) -> { if (ins == 0x81 && body.length > 100) body[50] ^= 0x01; return body; };
        cap.reset();
        err = run(reader, "testFullProtocolBenchmark", 1, cap, console);
        check("Reader rejects an AUTH1 response with one flipped ciphertext bit",
                err != null && count(cap.toString("UTF-8"), "AUTH1 response verified") == 0);
        nfc.tamper = null;

        // negative: phone trusting a different CI must refuse the Reader certificate
        KeyPair other = PQCUtil.generateDilithiumKeyPair();
        UserDeviceHolder.setCIPK(other.getPublic());
        cap.reset(); int before = nfc.log.size();
        err = run(reader, "testFullProtocolBenchmark", 1, cap, console);
        boolean loadcertRefused = false;
        for (FakeNfcChannel.Exchange e : nfc.log.subList(before, nfc.log.size())) if (e.ins == 0xD1 && e.sw != 0x9000) loadcertRefused = true;
        check("phone refuses LOADCERT when the Reader certificate is not issued by its CI", loadcertRefused);
        check("...and the transaction does not complete", count(cap.toString("UTF-8"), "AUTH1 response verified") == 0);
        UserDeviceHolder.setCIPK(cipk);

        // negative: a Reader presenting another key pair (certificate from the right CI, signature from a wrong key)
        // -> phone must reject the Reader signature in AUTH1
        Reader rogue = newReaderWithKey(certDir, PQCUtil.generateDilithiumKeyPair().getPrivate());
        setChannel(rogue, nfc);
        cap.reset();
        err = run(rogue, "testFullProtocolBenchmark", 1, cap, console);
        check("phone rejects AUTH1 when the Reader signature does not match the certified key",
                count(cap.toString("UTF-8"), "AUTH1 response verified") == 0);

        // recovery: after the failures a normal transaction must work again
        cap.reset();
        err = run(reader, "testFullProtocolBenchmark", 1, cap, console);
        check("a normal transaction succeeds again after the failed ones",
                err == null && count(cap.toString("UTF-8"), "AUTH1 response verified") == 1);

        console.println("\n=========================================");
        console.printf("  PASSED: %d%n  FAILED: %d%n", passed, failed);
        console.println("=========================================");
        System.exit(failed == 0 ? 0 : 1);
    }

    static Reader newReader(String certDir) throws Exception {
        return newReaderWithKey(certDir, CertGenerator.loadPQCPrivateKeyFromPEM(certDir + "/Reader_dilithium_priv.pem"));
    }
    static Reader newReaderWithKey(String certDir, PrivateKey sk) throws Exception {
        X509Certificate rc = CertGenerator.loadCertificate(certDir + "/Reader_dilithium_cert.pem");
        X509Certificate ci = CertGenerator.loadCertificate(certDir + "/CI_dilithium_cert.pem");
        PrintStream keep = System.out; System.setOut(new PrintStream(new ByteArrayOutputStream()));
        try {
            return new Reader(TrustFramework.toFixedLengthBytes("wbl", 16), new KeyPair(rc.getPublicKey(), sk), rc, new ArrayList<>(List.of(ci)));
        } finally { System.setOut(keep); }
    }
    static void setChannel(Reader r, FakeNfcChannel ch) throws Exception {
        Field f = Reader.class.getDeclaredField("channel"); f.setAccessible(true); f.set(r, ch);
    }
    /** Invokes a private Reader method with stdout captured; returns the exception it threw, if any. */
    static Throwable run(Reader r, String method, int arg, ByteArrayOutputStream cap, PrintStream console) throws Exception {
        Method m = Reader.class.getDeclaredMethod(method, int.class); m.setAccessible(true);
        System.setOut(new PrintStream(cap, true, "UTF-8"));
        try { m.invoke(r, arg); return null; }
        catch (java.lang.reflect.InvocationTargetException e) { return e.getCause(); }
        finally { System.out.flush(); System.setOut(console); Thread.sleep(700); }
    }
    static int count(String s, String sub) { int c = 0, i = 0; while ((i = s.indexOf(sub, i)) >= 0) { c++; i += sub.length(); } return c; }
}
