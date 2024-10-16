package ch.ethz.netsec.acme_client.jws;

import com.google.gson.Gson;
import com.google.gson.JsonObject;

import ch.ethz.netsec.acme_client.Settings;
import ch.ethz.netsec.acme_client.Utilities;

import java.util.Optional;
import java.security.*;
import java.security.interfaces.*;

public class RS256Wrapper {

    public RS256Wrapper() throws NoSuchAlgorithmException, NoSuchProviderException {
        gson = new Gson();

        // Build new key pair
        KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("RSA", "BC");
        keyPairGen.initialize(Settings.JOSE_KEY_SIZE);
        keyPair = keyPairGen.generateKeyPair();

        // Extract public key
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();

        // Extract n, e for JWK
        byte[] modulus = publicKey.getModulus().toByteArray();
        byte[] publicExponent = publicKey.getPublicExponent().toByteArray();
        modulus = Utilities.removeLeadingZeroes(modulus);
        publicExponent = Utilities.removeLeadingZeroes(publicExponent);
        // System.err.println(String.format("modulus: %d public exponent: %d", modulus.length, publicExponent.length));

        // Base64 URL encode the values
        this.rsaKey = new JWK_RSA();
        rsaKey.kty = "RSA";
        rsaKey.n = Base64URL.encode(modulus);
        rsaKey.e = Base64URL.encode(publicExponent);
        // System.out.println(gson.toJson(rsaKey, JWK_RSA.class));
    }

    public JWK_RSA getJWK() {
        return rsaKey;
    }

    public String produce(Optional<String> kid, String nonce, String url, String payload) {
        JsonObject header = new JsonObject();
        header.addProperty("alg", "RS256");
        if (!kid.isPresent())
            header.add("jwk", gson.toJsonTree(rsaKey).getAsJsonObject());
        else
            header.addProperty("kid", kid.get());
        header.addProperty("nonce", nonce);
        header.addProperty("url", url);

        final String[] jwt = RS256.produce(header.toString(), payload, keyPair.getPrivate()).split("\\.");
        JsonObject holyGrail = new JsonObject();
        holyGrail.addProperty("protected", jwt[0]);
        holyGrail.addProperty("payload", jwt[1]);
        holyGrail.addProperty("signature", jwt[2]);

        return holyGrail.toString();
    }

    Gson gson;

    private JWK_RSA rsaKey;
    private KeyPair keyPair;

}
