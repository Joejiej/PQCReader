package android.security.keystore;
public class KeyGenParameterSpec implements java.security.spec.AlgorithmParameterSpec {
    private final String alias;
    private KeyGenParameterSpec(String alias) { this.alias = alias; }
    public String getKeystoreAlias() { return alias; }
    public static class Builder {
        private final String alias;
        public Builder(String alias, int purposes) { this.alias = alias; }
        public Builder setDigests(String... d) { return this; }
        public Builder setBlockModes(String... d) { return this; }
        public Builder setEncryptionPaddings(String... d) { return this; }
        public Builder setRandomizedEncryptionRequired(boolean b) { return this; }
        public Builder setAlgorithmParameterSpec(java.security.spec.AlgorithmParameterSpec s) { return this; }
        public Builder setCertificateSubject(javax.security.auth.x500.X500Principal p) { return this; }
        public Builder setCertificateSerialNumber(java.math.BigInteger n) { return this; }
        public Builder setCertificateNotBefore(java.util.Date d) { return this; }
        public Builder setCertificateNotAfter(java.util.Date d) { return this; }
        public KeyGenParameterSpec build() { return new KeyGenParameterSpec(alias); }
    }
}
