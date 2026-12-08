package android.security.keystore;
public class KeyProperties {
    public static final int PURPOSE_ENCRYPT = 1, PURPOSE_DECRYPT = 2, PURPOSE_SIGN = 4, PURPOSE_VERIFY = 8;
    public static final String KEY_ALGORITHM_AES = "AES", KEY_ALGORITHM_EC = "EC";
    public static final String BLOCK_MODE_GCM = "GCM", ENCRYPTION_PADDING_NONE = "NoPadding";
    public static final String DIGEST_NONE = "NONE", DIGEST_SHA256 = "SHA-256";
}
