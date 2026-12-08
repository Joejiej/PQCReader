package android.security.keystore;
public class KeyProtection implements java.security.KeyStore.ProtectionParameter {
    public static class Builder {
        public Builder(int purposes) { }
        public Builder setDigests(String... d) { return this; }
        public Builder setBlockModes(String... d) { return this; }
        public Builder setEncryptionPaddings(String... d) { return this; }
        public Builder setRandomizedEncryptionRequired(boolean b) { return this; }
        public Builder setUserAuthenticationRequired(boolean b) { return this; }
        public KeyProtection build() { return new KeyProtection(); }
    }
}
