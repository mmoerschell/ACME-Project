package ch.ethz.netsec.acme_client.jws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.StringReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.Gson;

public class ThumbprintTest {

    @BeforeAll
    public static void setup() {
        // Add Bouncy Castle provider for testing
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    public void testLexicographicOrder() {
        Gson gson = new Gson();
        Thumbprint t = new Thumbprint(gson.fromJson(RS256Test.exampleJWK, JWK_RSA.class));
        int e = t.getJWK().indexOf("\"e\"");
        int kty = t.getJWK().indexOf("\"kty\"");
        int n = t.getJWK().indexOf("\"n\"");
        assertNotEquals(e, -1);
        assertNotEquals(kty, -1);
        assertNotEquals(n, -1);
        assertTrue(e < kty);
        assertTrue(kty < n);
    }

}
