package ch.ethz.netsec.acme_client.jws;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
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

    @Test
    public void testExampleJWKThumbprintComputation() {
        // See RFC7638 Section 3.1
        Gson gson = new Gson();
        Thumbprint t = new Thumbprint(gson.fromJson(rfc7638Sec31ExampleJWK, JWK_RSA.class));
        assertArrayEquals(rfc7638Sec31ExampleJWKBytes, t.getJWK().getBytes(StandardCharsets.UTF_8));
        assertArrayEquals(rfc7638Sec31ExampleJWKDigest, t.getDigest());
    }

    private static final String rfc7638Sec31ExampleJWK = "{\"kty\":\"RSA\",\"n\":\"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw\",\"e\":\"AQAB\",\"alg\":\"RS256\",\"kid\":\"2011-04-29\"}";
    private static final byte[] rfc7638Sec31ExampleJWKBytes = new byte[] {
            123, 34, 101, 34, 58, 34, 65, 81, 65, 66, 34,
            44, 34, 107, 116, 121,
            34, 58, 34, 82, 83, 65, 34, 44, 34, 110, 34, 58, 34, 48, 118, 120,
            55, 97, 103, 111, 101, 98, 71, 99, 81, 83, 117, 117, 80, 105, 76, 74,
            88, 90, 112, 116, 78, 57, 110, 110, 100, 114, 81, 109, 98, 88, 69,
            112, 115, 50, 97, 105, 65, 70, 98, 87, 104, 77, 55, 56, 76, 104, 87,
            120, 52, 99, 98, 98, 102, 65, 65, 116, 86, 84, 56, 54, 122, 119, 117,
            49, 82, 75, 55, 97, 80, 70, 70, 120, 117, 104, 68, 82, 49, 76, 54,
            116, 83, 111, 99, 95, 66, 74, 69, 67, 80, 101, 98, 87, 75, 82, 88,
            106, 66, 90, 67, 105, 70, 86, 52, 110, 51, 111, 107, 110, 106, 104,
            77, 115, 116, 110, 54, 52, 116, 90, 95, 50, 87, 45, 53, 74, 115, 71,
            89, 52, 72, 99, 53, 110, 57, 121, 66, 88, 65, 114, 119, 108, 57, 51,
            108, 113, 116, 55, 95, 82, 78, 53, 119, 54, 67, 102, 48, 104, 52, 81,
            121, 81, 53, 118, 45, 54, 53, 89, 71, 106, 81, 82, 48, 95, 70, 68,
            87, 50, 81, 118, 122, 113, 89, 51, 54, 56, 81, 81, 77, 105, 99, 65,
            116, 97, 83, 113, 122, 115, 56, 75, 74, 90, 103, 110, 89, 98, 57, 99,
            55, 100, 48, 122, 103, 100, 65, 90, 72, 122, 117, 54, 113, 77, 81,
            118, 82, 76, 53, 104, 97, 106, 114, 110, 49, 110, 57, 49, 67, 98, 79,
            112, 98, 73, 83, 68, 48, 56, 113, 78, 76, 121, 114, 100, 107, 116,
            45, 98, 70, 84, 87, 104, 65, 73, 52, 118, 77, 81, 70, 104, 54, 87,
            101, 90, 117, 48, 102, 77, 52, 108, 70, 100, 50, 78, 99, 82, 119,
            114, 51, 88, 80, 107, 115, 73, 78, 72, 97, 81, 45, 71, 95, 120, 66,
            110, 105, 73, 113, 98, 119, 48, 76, 115, 49, 106, 70, 52, 52, 45, 99,
            115, 70, 67, 117, 114, 45, 107, 69, 103, 85, 56, 97, 119, 97, 112,
            74, 122, 75, 110, 113, 68, 75, 103, 119, 34, 125 };
    private static final byte[] rfc7638Sec31ExampleJWKDigest = new byte[] {
            55, 54, (byte) 203, (byte) 177, 120, 124, (byte) 184, 48, (byte) 156,
            119, (byte) 238, (byte) 140, 55, 5, (byte) 197, (byte) 225, 111,
            (byte) 251, (byte) 158, (byte) 133, (byte) 151, 21, (byte) 144, 31,
            30, 76, 89, (byte) 177, 17, (byte) 130, (byte) 245, 123
    };

}
