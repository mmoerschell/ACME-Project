package ch.ethz.netsec.acme_client.jws;

import com.google.gson.JsonObject;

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
        System.out.println(jwk);
    }

    public String getJWK() {
        return jwk;
    }

    private String jwk;

}
