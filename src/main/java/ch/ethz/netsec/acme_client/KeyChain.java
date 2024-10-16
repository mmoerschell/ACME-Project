package ch.ethz.netsec.acme_client;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;

public class KeyChain {

    public KeyChain() throws NoSuchAlgorithmException, NoSuchProviderException {
        System.out.println("[Key chain] Generating JOSE key of size " + JOSE_KEY_SIZE + "...");
        joseKeyPair = generateKeyPair(JOSE_KEY_SIZE);
        System.out.println("[Key chain] Generating CSR key of size " + CSR_KEY_SIZE + "...");
        csrKeyPair = generateKeyPair(CSR_KEY_SIZE);
    }

    public KeyPair getJoseKeyPair() {
        return joseKeyPair;
    }

    public KeyPair getCsrKeyPair() {
        return csrKeyPair;
    }

    private static KeyPair generateKeyPair(int size) throws NoSuchAlgorithmException, NoSuchProviderException {
        KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("RSA", "BC");
        keyPairGen.initialize(size);
        return keyPairGen.generateKeyPair();
    }

    private final KeyPair joseKeyPair;
    private final KeyPair csrKeyPair;

    private static final int JOSE_KEY_SIZE = 4096;
    private static final int CSR_KEY_SIZE = 4096;

}