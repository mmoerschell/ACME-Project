package ch.ethz.netsec.acme_client.jws;

import com.google.gson.JsonObject;

import java.nio.charset.StandardCharsets;

import org.bouncycastle.jcajce.provider.digest.SHA256;

public class Thumbprint {

    public Thumbprint(JWK_RSA rsaKey) {
        // Check RSA key for our purposes
        if (rsaKey.kty == null || !rsaKey.kty.equals("RSA"))
            throw new RuntimeException("Bad JWK_RSA (kty)");
        if (rsaKey.n == null)
            throw new RuntimeException("Bad JWK_RSA (n)");
        if (rsaKey.e == null)
            throw new RuntimeException("Bad JWK_RSA (e)");

        // Make sur only kty, n and e fields are set, and use lexicographic order
        JsonObject o = new JsonObject();
        o.addProperty("e", rsaKey.e);
        o.addProperty("kty", rsaKey.kty);
        o.addProperty("n", rsaKey.n);
        jwk = o.toString();
    }

    public byte[] getDigest() {
        return new SHA256.Digest().digest(jwk.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] digest(String data) {
        return new SHA256.Digest().digest(data.getBytes(StandardCharsets.UTF_8));
    }

    public String getJWK() {
        return jwk;
    }

    private String jwk;

}
