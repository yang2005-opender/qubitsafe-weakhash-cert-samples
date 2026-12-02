package com.qubitsafe.weakhashcert;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class WeakHashSignatureSamples {

    public byte[] signWithMd4Rsa(byte[] payload) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        try {
            Signature sig = Signature.getInstance("MD4withRSA");
            sig.initSign(kp.getPrivate());
            sig.update(payload);
            return sig.sign();
        } catch (Exception ignored) {
            return new byte[0];
        }
    }

    public byte[] signWithMd5Rsa(byte[] payload) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        try {
            Signature sig = Signature.getInstance("MD5withRSA");
            sig.initSign(kp.getPrivate());
            sig.update(payload);
            return sig.sign();
        } catch (Exception ignored) {
            return new byte[0];
        }
    }

    public byte[] signWithSha1Rsa(byte[] payload) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        try {
            Signature sig = Signature.getInstance("SHA1withRSA");
            sig.initSign(kp.getPrivate());
            sig.update(payload);
            return sig.sign();
        } catch (Exception ignored) {
            return new byte[0];
        }
    }

    public byte[] signWithHyphenSha1Rsa(byte[] payload) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        try {
            Signature sig = Signature.getInstance("SHA-1withRSA");
            sig.initSign(kp.getPrivate());
            sig.update(payload);
            return sig.sign();
        } catch (Exception ignored) {
            return new byte[0];
        }
    }

    private KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
