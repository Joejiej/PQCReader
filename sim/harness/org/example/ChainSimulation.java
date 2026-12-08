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

        // ---------------- 0. registered credentials ----------------
        ByteArrayOutputStream cap = new ByteArrayOutputStream();
        CredentialRegistry registry = CredentialRegistry.shared();
        registry.clear();
        console.println("\n[0] Credential registration");
        Throwable err = run(reader, "testFullProtocolBenchmark", 1, cap, console);
        check("Reader rejects a credential that is not registered, although its signature verifies",
                err != null && String.valueOf(err.getMessage()).contains("not registered")
                        && count(cap.toString("UTF-8"), "AUTH1 response verified") == 0 && reader.getSessionKeys() == null);
        registry.setEnrolNext(true);
        cap.reset();
        err = run(reader, "testFullProtocolBenchmark", 1, cap, console);
        registry.setEnrolNext(false);
        check("enrolment transaction registers the credential and is accepted",
                err == null && registry.size() == 1 && count(cap.toString("UTF-8"), "AUTH1 response verified") == 1);
        byte[][] keysEnrol = copy(reader.getSessionKeys());

        // ---------------- 1. benchmark path, as menu option 9 ----------------
        int base = nfc.log.size();
        cap.reset();
        err = run(reader, "testFullProtocolBenchmark", iterations, cap, console);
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
        List<FakeNfcChannel.Exchange> ex = nfc.log.subList(base, nfc.log.size());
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

        // session keys and erasure of per-transaction secrets
        byte[][] kr = reader.getSessionKeys(), ku = ud.getSessionKeys();
        boolean same = kr != null && ku != null && kr.length == 4 && ku.length == 4;
        for (int i = 0; same && i < 4; i++) same = kr[i].length == 32 && Arrays.equals(kr[i], ku[i]);
        check("Reader and phone hold the same four session keys (SKReader, StepUpSK, BleSK, URSK)", same);
        boolean distinct = same;
        for (int i = 0; distinct && i < 4; i++) for (int j = i + 1; j < 4; j++) distinct &= !Arrays.equals(kr[i], kr[j]);
        check("the four session keys are pairwise distinct", distinct);
        boolean fresh = same && keysEnrol != null;
        for (int i = 0; fresh && i < 4; i++) fresh = !Arrays.equals(kr[i], keysEnrol[i]);
        check("session keys differ from those of an earlier transaction", fresh);
        KeyStore aks = KeyStore.getInstance("AndroidKeyStore"); aks.load(null);
        check("phone has removed K_e and SKDevice from the Keystore after the transaction",
                !aks.containsAlias("SSKey") && !aks.containsAlias("skDevice"));
        check("Reader has erased K_e, HS, SKDevice and the ephemeral KEM key pair",
                field(reader, "kyber_shared_secret") == null && field(reader, "hs") == null
                        && field(reader, "expeditedSKDevice") == null && field(reader, "reader_kyber_keypair") == null);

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
                err != null && count(cap.toString("UTF-8"), "AUTH1 response verified") == 0 && reader.getSessionKeys() == null);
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

        // certificate validity period: a certificate re-issued by the CI is accepted, an expired one is refused
        long day = 24L * 3600 * 1000, now = System.currentTimeMillis();
        Reader reissued = newReaderWithCert(certDir, reissue(certDir, new Date(now - day), new Date(now + 30 * day)));
        setChannel(reissued, nfc);
        cap.reset();
        err = run(reissued, "testFullProtocolBenchmark", 1, cap, console);
        check("phone accepts a Reader certificate re-issued by the CI with a current validity period",
                err == null && count(cap.toString("UTF-8"), "AUTH1 response verified") == 1);
        Reader expired = newReaderWithCert(certDir, reissue(certDir, new Date(now - 60 * day), new Date(now - 30 * day)));
        setChannel(expired, nfc);
        cap.reset(); before = nfc.log.size();
        err = run(expired, "testFullProtocolBenchmark", 1, cap, console);
        boolean expiredRefused = false;
        for (FakeNfcChannel.Exchange e : nfc.log.subList(before, nfc.log.size())) if (e.ins == 0xD1 && e.sw != 0x9000) expiredRefused = true;
        check("phone refuses an expired Reader certificate, although the CI signature on it verifies",
                expiredRefused && count(cap.toString("UTF-8"), "AUTH1 response verified") == 0);

        // ---------------- 4. command order: one AUTH0, one LOADCERT, one AUTH1 per transaction ----------------
        console.println("\n[4] Command order and replay");
        nfc.sent.clear();
        cap.reset();
        err = run(reader, "testFullProtocolBenchmark", 1, cap, console);
        List<byte[]> recorded = new ArrayList<>(nfc.sent);
        check("reference transaction for the replay tests is accepted",
                err == null && count(cap.toString("UTF-8"), "AUTH1 response verified") == 1);
        check("phone refuses a replayed AUTH1 command after the transaction has completed (SW 6985)",
                replay(nfc, recorded, 0x81) == 0x6985);
        check("phone refuses LOADCERT without a preceding AUTH0 (SW 6985)",
                replay(nfc, recorded, 0xD1) == 0x6985);
        int swA0 = replay(nfc, recorded, 0x80);
        check("phone refuses AUTH1 when LOADCERT was skipped (AUTH0 accepted, then SW 6985)",
                swA0 == 0x9000 && replay(nfc, recorded, 0x81) == 0x6985);
        replay(nfc, recorded, 0x80);
        replay(nfc, recorded, 0xD1);
        check("phone refuses a second LOADCERT in the same transaction (SW 6985)",
                replay(nfc, recorded, 0xD1) == 0x6985);
        int swShort = sendBody(nfc, 0x80, shortenReaderId(body(recorded, 0x80)));
        check("phone refuses AUTH0 with a reader-identifier of the wrong length",
                swShort != 0x9000 && replay(nfc, recorded, 0xD1) == 0x6985);
        aks.load(null);
        check("no per-transaction key is left in the Keystore after the refused commands",
                !aks.containsAlias("SSKey") && !aks.containsAlias("skDevice"));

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
    static Reader newReaderWithCert(String certDir, X509Certificate rc) throws Exception {
        X509Certificate ci = CertGenerator.loadCertificate(certDir + "/CI_dilithium_cert.pem");
        PrivateKey sk = CertGenerator.loadPQCPrivateKeyFromPEM(certDir + "/Reader_dilithium_priv.pem");
        PrintStream keep = System.out; System.setOut(new PrintStream(new ByteArrayOutputStream()));
        try {
            return new Reader(TrustFramework.toFixedLengthBytes("wbl", 16), new KeyPair(rc.getPublicKey(), sk), rc, new ArrayList<>(List.of(ci)));
        } finally { System.setOut(keep); }
    }
    /** The Reader certificate with another validity period, signed with the CI's private key. */
    static X509Certificate reissue(String certDir, Date notBefore, Date notAfter) throws Exception {
        X509Certificate rc = CertGenerator.loadCertificate(certDir + "/Reader_dilithium_cert.pem");
        PrivateKey ciSk = CertGenerator.loadPQCPrivateKeyFromPEM(certDir + "/CI_dilithium_priv.pem");
        org.bouncycastle.asn1.x509.Certificate c = org.bouncycastle.asn1.x509.Certificate.getInstance(rc.getEncoded());
        org.bouncycastle.asn1.x509.TBSCertificate tbs = c.getTBSCertificate();
        org.bouncycastle.asn1.x509.TBSCertificate t2;
        if (tbs.getVersionNumber() == 3) {
            org.bouncycastle.asn1.x509.V3TBSCertificateGenerator g = new org.bouncycastle.asn1.x509.V3TBSCertificateGenerator();
            g.setSerialNumber(tbs.getSerialNumber()); g.setSignature(tbs.getSignature()); g.setIssuer(tbs.getIssuer());
            g.setStartDate(new org.bouncycastle.asn1.x509.Time(notBefore)); g.setEndDate(new org.bouncycastle.asn1.x509.Time(notAfter));
            g.setSubject(tbs.getSubject()); g.setSubjectPublicKeyInfo(tbs.getSubjectPublicKeyInfo());
            if (tbs.getExtensions() != null) g.setExtensions(tbs.getExtensions());
            t2 = g.generateTBSCertificate();
        } else {
            org.bouncycastle.asn1.x509.V1TBSCertificateGenerator g = new org.bouncycastle.asn1.x509.V1TBSCertificateGenerator();
            g.setSerialNumber(tbs.getSerialNumber()); g.setSignature(tbs.getSignature()); g.setIssuer(tbs.getIssuer());
            g.setStartDate(new org.bouncycastle.asn1.x509.Time(notBefore)); g.setEndDate(new org.bouncycastle.asn1.x509.Time(notAfter));
            g.setSubject(tbs.getSubject()); g.setSubjectPublicKeyInfo(tbs.getSubjectPublicKeyInfo());
            t2 = g.generateTBSCertificate();
        }
        Signature s = Signature.getInstance(rc.getSigAlgName(), "BCPQC");
        s.initSign(ciSk); s.update(t2.getEncoded("DER"));
        org.bouncycastle.asn1.ASN1EncodableVector v = new org.bouncycastle.asn1.ASN1EncodableVector();
        v.add(t2); v.add(c.getSignatureAlgorithm()); v.add(new org.bouncycastle.asn1.DERBitString(s.sign()));
        return (X509Certificate) CertificateFactory.getInstance("X.509", "BC").generateCertificate(
                new java.io.ByteArrayInputStream(new org.bouncycastle.asn1.DERSequence(v).getEncoded("DER")));
    }
    /** Re-sends the recorded command APDUs with the given INS; returns the status word of the last one. */
    static int replay(FakeNfcChannel nfc, List<byte[]> recorded, int ins) throws Exception {
        int sw = -1;
        for (byte[] cmd : recorded) if ((cmd[1] & 0xFF) == ins) sw = nfc.transmit(new javax.smartcardio.CommandAPDU(cmd)).getSW();
        return sw;
    }
    /** Data field of the recorded command with the given INS, reassembled from its fragments. */
    static byte[] body(List<byte[]> recorded, int ins) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (byte[] cmd : recorded) if ((cmd[1] & 0xFF) == ins) b.write(cmd, 5, cmd[4] & 0xFF);
        return b.toByteArray();
    }
    /** AUTH0 body whose last field, the 32-byte reader-identifier (tag 4D), is cut to 31 bytes. */
    static byte[] shortenReaderId(byte[] auth0) {
        int t = auth0.length - 34;
        if ((auth0[t] & 0xFF) != 0x4D || auth0[t + 1] != 0x20) throw new IllegalStateException("unexpected AUTH0 layout");
        byte[] out = Arrays.copyOf(auth0, auth0.length - 1);
        out[t + 1] = 0x1F;
        return out;
    }
    /** Sends a command body in 200-byte fragments, as the Reader does; returns the status word of the last one. */
    static int sendBody(FakeNfcChannel nfc, int ins, byte[] data) throws Exception {
        int sw = -1;
        for (int off = 0; off < data.length; off += 200) {
            int len = Math.min(200, data.length - off);
            ByteArrayOutputStream a = new ByteArrayOutputStream();
            a.write(0x00); a.write(ins); a.write(off + len < data.length ? 0x10 : 0x00); a.write(0x00); a.write(len);
            a.write(data, off, len); a.write(0x00);
            sw = nfc.transmit(new javax.smartcardio.CommandAPDU(a.toByteArray())).getSW();
        }
        return sw;
    }
    static byte[][] copy(byte[][] k) {
        if (k == null) return null;
        byte[][] c = new byte[k.length][];
        for (int i = 0; i < k.length; i++) c[i] = k[i].clone();
        return c;
    }
    static Object field(Reader r, String name) throws Exception {
        Field f = Reader.class.getDeclaredField(name); f.setAccessible(true); return f.get(r);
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
