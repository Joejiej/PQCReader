# PQ-Aliro NFC Reader (PC side)

A post-quantum cryptographic implementation of the Aliro 1.0 NFC access-control protocol, using ML-KEM (Kyber) and ML-DSA (Dilithium).

## Overview

This is the PC-side NFC reader component of the PQ-Aliro project. It communicates with an Android HCE (Host Card Emulation) user device over ISO/IEC 14443 NFC, executing the three-round Aliro Expedited Flow (AUTH0 / LOADCERT / AUTH1) with post-quantum cryptographic primitives.

- **Key encapsulation**: ML-KEM-768 (CRYSTALS-Kyber), FIPS 203
- **Digital signatures**: ML-DSA-65 (CRYSTALS-Dilithium), FIPS 204
- **Crypto backend**: BouncyCastle 1.78 BCPQC
- **NFC interface**: `javax.smartcardio` (PC/SC), any PC/SC contactless reader (the measurements in the paper use an HID OMNIKEY 5427 CK)

## Repository Structure

```
reader/
├── pom.xml                              # Maven build config
├── src/main/java/org/example/
│   ├── Main.java                        # Entry stub
│   ├── Reader.java                      # Main reader logic (interactive menu + benchmark)
│   ├── PQCConfig.java                   # PQC parameter configuration (MODE / levels)
│   ├── PQCUtil.java                     # PQC utility functions
│   ├── PQCertTool.java                  # Certificate generation tool
│   ├── ECC.java                         # Legacy ECC code (for baseline comparison)
│   ├── Profile0000.java                 # Aliro Profile0000 certificate
│   ├── TrustFramework.java              # Trust framework
│   ├── Credential_Issuer.java           # Credential issuer
│   ├── Access_Document.java             # Access document
│   ├── AccessDataElement.java
│   ├── IssuerSignedItem.java
│   └── PRNG.java
├── src/main/resources/cert/             # Pre-generated certificates and keys
│   ├── CI_certificate.pem
│   ├── Credential_certificate.pem
│   ├── Credential_SK.pem
│   ├── Reader_certificate.pem
│   └── Reader_SK.pem
└── src/test/java/org/example/
    ├── PQSelfTest.java                  # 42 basic PQC unit tests
    └── PQAliroProtocolTest.java         # 200 end-to-end protocol tests (9 configs)
```

## Build

Requirements: Java 11+, Maven 3.6+

```bash
mvn clean compile -q
mvn clean package -q        # produces target/Aliro_Reader-1.0-SNAPSHOT.jar
```

## Self-Test

Run the basic PQC unit tests (Kyber/Dilithium/HKDF/AEAD/SHAKE256):

```bash
mvn test-compile -q
CP=$(mvn dependency:build-classpath -q -Dmdep.outputFile=/dev/stdout)
java -cp "target/test-classes:target/classes:$CP" org.example.PQSelfTest
```

Expected: 42/42 PASSED.

Run the full end-to-end protocol test (9 PQC configurations):

```bash
java -cp "target/test-classes:target/classes:$CP" org.example.PQAliroProtocolTest
```

Expected: 200/200 PASSED.

## Run with Real NFC Hardware

1. Connect a PC/SC contactless reader to the PC.
2. Install the companion Android HCE app (separate anonymized repository, see the paper's Open Science appendix).
3. Launch the reader:

```bash
java -jar target/Aliro_Reader-1.0-SNAPSHOT.jar
```

4. Use the interactive menu:
   - `1` — List NFC readers
   - `2` — Wait for Android device
   - `7` — Full protocol test (single run)
   - `9` — Benchmark (5 iterations, real timing)
   - `10` — Enrol the credential of the presented device (one transaction)
   - `0` — Exit

5. Place the Android phone (with the HCE app in foreground) on the NFC reader.

In the post-quantum mode the Reader accepts an AUTH1 response only if the public key it
carries is a registered credential. Enrol a device once with menu item `10` (or start the
Reader with `-Daliro.enroll=true`); the SHA-256 fingerprints of the registered keys are
kept in `registered_credentials.txt` (another file can be named with
`-Daliro.registry=<path>`). `-Daliro.quiet=true` suppresses the per-APDU console output;
the latency measurements were taken with this option.

## Configuration

The mode can be selected at start-up without rebuilding, `java -Daliro.mode=pq|classic -jar ...` (default: `pq`).
The parameter set is fixed in `src/main/java/org/example/PQCConfig.java`:

```java
public static Mode MODE = Mode.PQ;          // PQ or CLASSIC
public static int KYBER_LEVEL = 768;        // 512 | 768 | 1024
public static int DILITHIUM_LEVEL = 3;      // 2 | 3 | 5
```

Default: D3×K768 (ML-DSA-65 + ML-KEM-768, NIST Security Level 3).

## Full-chain simulation (no NFC hardware)

`sim/` runs the benchmark code path of this application against the HCE service and
protocol classes of the User-Device application in one JVM, with a byte-array channel
in place of NFC and stand-ins for the Android framework and Keystore classes:

```bash
PHONE_REPO=/path/to/user-device-repo sim/run-sim.sh
```

Expected: 28/28 PASSED. The checks cover regular transactions with the APDU counts of the
paper, the four session keys on both sides, and the removal of the per-transaction
secrets, and these negative cases: an unregistered credential, a corrupted AUTH1
response, a Reader certificate from a different issuer, an expired Reader certificate, a
Reader signature that does not match the certified key, commands out of order or
repeated (a replayed AUTH1, LOADCERT without AUTH0, AUTH1 without LOADCERT, a second
LOADCERT), and an AUTH0 command with a reader-identifier of the wrong length.
`sim/run-sim-ecc.sh` runs the ECC baseline (5/5 PASSED).

## Measurement data

`measurements/` contains the raw logs of all latency measurements reported in the
paper and the scripts that compute the reported statistics; see `measurements/README.md`.

## Review note

This repository is an anonymized artifact for double-blind review. All keys and
certificates under `src/main/resources/cert/` are test material generated for this work.

## License

For research and evaluation purposes.

## Citation

If you use this code in academic work, please cite:

> Post-Quantum Aliro: Integrating ML-KEM and ML-DSA into NFC Access Control.
