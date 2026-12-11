import dev.substrate.debian.engine.AdbPrivilegeBridge;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.net.ssl.KeyManagerFactory;

public class test_java_crypto_and_spake2 {
    public static void main(String[] args) throws Exception {
        System.out.println("[test-java] Testing Ed25519 SPAKE2 key agreement (RFC 9382 / BoringSSL)...");
        byte[] pinAndEkm = "482910_tls_ekm_64_bytes_material".getBytes(StandardCharsets.UTF_8);
        AdbPrivilegeBridge.Spake2Client alice = new AdbPrivilegeBridge.Spake2Client(
                false, "adb pair client", "adb pair server", pinAndEkm);
        AdbPrivilegeBridge.Spake2Client bob = new AdbPrivilegeBridge.Spake2Client(
                true, "adb pair server", "adb pair client", pinAndEkm);

        byte[] aliceMsg = alice.generateMessage();
        byte[] bobMsg = bob.generateMessage();
        if (aliceMsg.length != 32 || bobMsg.length != 32) {
            throw new AssertionError("SPAKE2 messages must be 32-byte Ed25519 points");
        }
        byte[] aliceKey = alice.processMessage(bobMsg);
        byte[] bobKey = bob.processMessage(aliceMsg);
        if (aliceKey.length != 64 || !MessageDigest.isEqual(aliceKey, bobKey)) {
            throw new AssertionError("SPAKE2 key agreement mismatch!");
        }

        // Wrong PIN must fail agreement
        AdbPrivilegeBridge.Spake2Client mallory = new AdbPrivilegeBridge.Spake2Client(
                true, "adb pair server", "adb pair client",
                "000000_wrong_pin".getBytes(StandardCharsets.UTF_8));
        byte[] malMsg = mallory.generateMessage();
        AdbPrivilegeBridge.Spake2Client aliceWrong = new AdbPrivilegeBridge.Spake2Client(
                false, "adb pair client", "adb pair server", pinAndEkm);
        byte[] awMsg = aliceWrong.generateMessage();
        byte[] kA = aliceWrong.processMessage(malMsg);
        byte[] kM = mallory.processMessage(awMsg);
        if (MessageDigest.isEqual(kA, kM)) {
            throw new AssertionError("Mismatched PIN unexpectedly agreed on key!");
        }

        System.out.println("[test-java] Testing AES-128-GCM seal/unseal & tamper rejection...");
        byte[] aesKey = Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(aliceKey), 16);
        byte[] pt = new byte[8192];
        new SecureRandom().nextBytes(pt);
        byte[] ct = AdbPrivilegeBridge.aes128GcmEncrypt(aesKey, 0L, pt);
        byte[] dec = AdbPrivilegeBridge.aes128GcmDecrypt(aesKey, 0L, ct);
        if (!MessageDigest.isEqual(pt, dec)) {
            throw new AssertionError("AES-128-GCM plaintext mismatch");
        }
        byte[] tampered = ct.clone();
        tampered[tampered.length - 1] ^= 0x01;
        boolean rejected = false;
        try {
            AdbPrivilegeBridge.aes128GcmDecrypt(aesKey, 0L, tampered);
        } catch (AEADBadTagException expected) {
            rejected = true;
        }
        if (!rejected) {
            throw new AssertionError("AES-128-GCM accepted tampered ciphertext!");
        }

        System.out.println("[test-java] Testing self-signed X.509 mTLS certificate & PKCS12 KeyManager...");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        X509Certificate cert = AdbPrivilegeBridge.generateSelfSignedX509Certificate(kp);
        cert.verify(kp.getPublic());
        cert.checkValidity();

        KeyStore ks = KeyStore.getInstance("PKCS12");
        char[] pass = "substrate".toCharArray();
        ks.load(null, pass);
        ks.setKeyEntry("adb", kp.getPrivate(), pass, new Certificate[] { cert });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pass);
        if (kmf.getKeyManagers().length == 0) {
            throw new AssertionError("KeyManagerFactory produced zero key managers");
        }
        System.out.println("ALL Java SPAKE25519 + AES-GCM + X.509 mTLS TESTS PASSED!");
    }
}
