package com.forensicacademy.forensiccapture.core;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Hardware-backed ECDSA P-256 signing key (Android Keystore, StrongBox when available).
 * The private key can never be exported. The certificate chain (with key attestation where
 * supported by the device) is stored beside each evidence record so a third party can verify
 * the signature offline.
 */
public final class KeystoreManager {
    private KeystoreManager() {}

    public static final String ALIAS = "fc_evidence_signing_v1";
    private static final String PROVIDER = "AndroidKeyStore";

    private static KeyStore load() throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance(PROVIDER);
        ks.load(null);
        return ks;
    }

    public static synchronized void ensureKey() throws GeneralSecurityException, IOException {
        KeyStore ks = load();
        if (ks.containsAlias(ALIAS)) return;
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        try {
            generate(challenge, true, true);              // StrongBox + attestation
        } catch (Exception e1) {
            try {
                generate(challenge, false, true);         // TEE + attestation
            } catch (Exception e2) {
                generate(challenge, false, false);        // TEE without attestation
            }
        }
    }

    private static void generate(byte[] challenge, boolean strongBox, boolean attest)
            throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER);
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                ALIAS, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256);
        if (attest) b.setAttestationChallenge(challenge);
        if (strongBox && Build.VERSION.SDK_INT >= 28) b.setIsStrongBoxBacked(true);
        kpg.initialize(b.build());
        kpg.generateKeyPair();
    }

    public static byte[] sign(byte[] data) throws GeneralSecurityException, IOException {
        ensureKey();
        PrivateKey pk = (PrivateKey) load().getKey(ALIAS, null);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(pk);
        s.update(data);
        return s.sign();
    }

    public static boolean verify(byte[] data, byte[] sig, Certificate cert) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(cert.getPublicKey());
            s.update(data);
            return s.verify(sig);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public static Certificate[] certificateChain() throws GeneralSecurityException, IOException {
        ensureKey();
        Certificate[] c = load().getCertificateChain(ALIAS);
        return c == null ? new Certificate[0] : c;
    }

    /** PEM encoded chain, leaf first. */
    public static String certChainPem() throws GeneralSecurityException, IOException {
        StringBuilder sb = new StringBuilder();
        for (Certificate c : certificateChain()) {
            String b64 = Base64.encodeToString(c.getEncoded(), Base64.NO_WRAP);
            sb.append("-----BEGIN CERTIFICATE-----\n");
            for (int i = 0; i < b64.length(); i += 64) {
                sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
            }
            sb.append("-----END CERTIFICATE-----\n");
        }
        return sb.toString();
    }

    public static List<Certificate> parsePem(String pem) throws GeneralSecurityException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Collection<? extends Certificate> col =
                cf.generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        return new ArrayList<>(col);
    }

    /** Human readable protection level of the signing key. */
    public static String securityLevel() {
        try {
            ensureKey();
            PrivateKey pk = (PrivateKey) load().getKey(ALIAS, null);
            KeyFactory kf = KeyFactory.getInstance(pk.getAlgorithm(), PROVIDER);
            KeyInfo info = kf.getKeySpec(pk, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= 31) {
                switch (info.getSecurityLevel()) {
                    case KeyProperties.SECURITY_LEVEL_STRONGBOX:
                        return "StrongBox (dedicated secure element)";
                    case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT:
                        return "TEE (hardware-backed)";
                    case KeyProperties.SECURITY_LEVEL_SOFTWARE:
                        return "Software only";
                    default:
                        return "Secure hardware";
                }
            }
            return info.isInsideSecureHardware() ? "TEE (hardware-backed)" : "Software only";
        } catch (Exception e) {
            return "Unknown";
        }
    }
}
