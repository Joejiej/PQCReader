package org.example;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Access credentials registered with this Reader.
 *
 * A User Device is accepted only if the long-term public key it presents in the AUTH1 response
 * is registered here. Keys are identified by the SHA-256 fingerprint of their raw encoding; the
 * fingerprints are kept, one per line, in the file named by the system property
 * {@code aliro.registry} (default: {@code registered_credentials.txt} in the working directory).
 *
 * Enrolment is an explicit step (menu option 10, or {@code -Daliro.enroll=true}): the credential
 * presented in the next transaction is added after its signature has been verified.
 */
public final class CredentialRegistry {

    private static CredentialRegistry shared;

    private final Path file;
    private final Set<String> fingerprints = new LinkedHashSet<>();
    private boolean enrolNext = Boolean.getBoolean("aliro.enroll");

    private CredentialRegistry(Path file) {
        this.file = file;
        if (Files.exists(file)) {
            try {
                for (String line : Files.readAllLines(file, StandardCharsets.US_ASCII)) {
                    String fp = line.trim().toLowerCase();
                    if (fp.matches("[0-9a-f]{64}")) fingerprints.add(fp);
                }
            } catch (IOException e) {
                throw new IllegalStateException("cannot read credential registry " + file, e);
            }
        }
    }

    public static synchronized CredentialRegistry shared() {
        if (shared == null) {
            shared = new CredentialRegistry(
                    Paths.get(System.getProperty("aliro.registry", "registered_credentials.txt")));
        }
        return shared;
    }

    public static String fingerprint(byte[] rawPublicKey) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(rawPublicKey);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized boolean contains(byte[] rawPublicKey) {
        return rawPublicKey != null && fingerprints.contains(fingerprint(rawPublicKey));
    }

    public synchronized void add(byte[] rawPublicKey) {
        if (fingerprints.add(fingerprint(rawPublicKey))) save();
    }

    public synchronized void clear() {
        fingerprints.clear();
        save();
    }

    public synchronized int size() { return fingerprints.size(); }

    public synchronized boolean enrolNext() { return enrolNext; }

    public synchronized void setEnrolNext(boolean on) { this.enrolNext = on; }

    private void save() {
        try {
            Files.write(file, new ArrayList<>(fingerprints), StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new IllegalStateException("cannot write credential registry " + file, e);
        }
    }
}
