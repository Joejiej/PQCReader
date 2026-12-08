package sim.keystore;

import java.security.*;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.KeyGeneratorSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** In-memory JCA provider registered under the name "AndroidKeyStore" (KeyStore, AES KeyGenerator, EC KeyPairGenerator). */
public final class SimAndroidKeyStore extends Provider {
    static final Map<String, Key> KEYS = new ConcurrentHashMap<>();
    static final Map<String, Certificate> CERTS = new ConcurrentHashMap<>();

    public SimAndroidKeyStore() {
        super("AndroidKeyStore", "1.0", "in-memory stand-in for the Android Keystore");
        put("KeyStore.AndroidKeyStore", Store.class.getName());
        put("KeyGenerator.AES", AesGen.class.getName());
        put("KeyPairGenerator.EC", EcGen.class.getName());
    }
    public static void install() { if (Security.getProvider("AndroidKeyStore") == null) Security.addProvider(new SimAndroidKeyStore()); }

    public static final class Store extends KeyStoreSpi {
        public Key engineGetKey(String a, char[] p) { return KEYS.get(a); }
        public Certificate[] engineGetCertificateChain(String a) { return null; }
        public Certificate engineGetCertificate(String a) { return CERTS.get(a); }
        public Date engineGetCreationDate(String a) { return new Date(); }
        public void engineSetKeyEntry(String a, Key k, char[] p, Certificate[] c) { KEYS.put(a, k); }
        public void engineSetKeyEntry(String a, byte[] k, Certificate[] c) { throw new UnsupportedOperationException(); }
        public void engineSetCertificateEntry(String a, Certificate c) { throw new UnsupportedOperationException(); }
        public void engineDeleteEntry(String a) { KEYS.remove(a); }
        public Enumeration<String> engineAliases() { return Collections.enumeration(KEYS.keySet()); }
        public boolean engineContainsAlias(String a) { return KEYS.containsKey(a); }
        public int engineSize() { return KEYS.size(); }
        public boolean engineIsKeyEntry(String a) { return KEYS.containsKey(a); }
        public boolean engineIsCertificateEntry(String a) { return false; }
        public String engineGetCertificateAlias(Certificate c) { return null; }
        public void engineStore(java.io.OutputStream s, char[] p) { }
        public void engineLoad(java.io.InputStream s, char[] p) { }
        public void engineLoad(KeyStore.LoadStoreParameter p) { }
        public void engineSetEntry(String a, KeyStore.Entry e, KeyStore.ProtectionParameter p) {
            KEYS.put(a, ((KeyStore.SecretKeyEntry) e).getSecretKey());   // overwrites, as the Android Keystore does
        }
    }

    /** P-256 key pair stored under the alias with a self-signed certificate, as the Android Keystore does. */
    public static final class EcGen extends KeyPairGeneratorSpi {
        private String alias;
        public void initialize(int size, SecureRandom r) { }
        public void initialize(AlgorithmParameterSpec s, SecureRandom r) {
            alias = ((android.security.keystore.KeyGenParameterSpec) s).getKeystoreAlias();
        }
        public KeyPair generateKeyPair() {
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "BC");
                g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
                KeyPair kp = g.generateKeyPair();
                org.bouncycastle.asn1.x500.X500Name n = new org.bouncycastle.asn1.x500.X500Name("CN=UserDeviceECC,O=Aliro,C=CN");
                Date now = new Date();
                org.bouncycastle.cert.X509CertificateHolder h = new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                        n, java.math.BigInteger.ONE, now, new Date(now.getTime() + 86400000L * 3650), n, kp.getPublic())
                        .build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(kp.getPrivate()));
                KEYS.put(alias, kp.getPrivate());
                CERTS.put(alias, new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().setProvider("BC").getCertificate(h));
                return kp;
            } catch (Exception e) { throw new IllegalStateException(e); }
        }
    }

    public static final class AesGen extends KeyGeneratorSpi {
        private String alias;
        protected void engineInit(SecureRandom r) { }
        protected void engineInit(int size, SecureRandom r) { }
        protected void engineInit(AlgorithmParameterSpec s, SecureRandom r) {
            alias = ((android.security.keystore.KeyGenParameterSpec) s).getKeystoreAlias();
        }
        protected SecretKey engineGenerateKey() {
            byte[] k = new byte[32]; new SecureRandom().nextBytes(k);
            SecretKey key = new SecretKeySpec(k, "AES");
            if (alias != null) KEYS.put(alias, key);
            return key;
        }
    }
}
