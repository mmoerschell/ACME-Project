package ch.ethz.netsec.acme_client.jws;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.RSAPrivateKeySpec;

import com.google.gson.Gson;

public class RS256 {

    // See RFC7515 Section 5 & Appendix A.2.1
    public static String produce(String payload) {

        // 1.  Create the content to be used as the JWS Payload.
        // String payload

        // 2.  Compute the encoded payload value BASE64URL(JWS Payload).
        String payloadEncoded = Base64URL.encodeFromString(payload);
     
        // 3.  Create the JSON object(s) containing the desired set of Header
        //     Parameters, which together comprise the JOSE Header (the JWS
        //     Protected Header and/or the JWS Unprotected Header).
        JOSEHeader joseHeader = new JOSEHeader();
        joseHeader.alg = "RS256";
        Gson gson = new Gson();
        String joseHeaderSerialized = gson.toJson(joseHeader, JOSEHeader.class);
        byte[] joseHeaderSerializedUTF8 = joseHeaderSerialized.getBytes(StandardCharsets.UTF_8);
        printBytes(joseHeaderSerializedUTF8);
     
        // 4.  Compute the encoded header value BASE64URL(UTF8(JWS Protected
        //     Header)).  If the JWS Protected Header is not present (which can
        //     only happen when using the JWS JSON Serialization and no
        //     "protected" member is present), let this value be the empty
        //     string.
        String joseHeaderEncoded = Base64URL.encodeFromString(joseHeaderSerialized);
        System.out.println(joseHeaderEncoded);
     
        // 5.  Compute the JWS Signature in the manner defined for the
        //     particular algorithm being used over the JWS Signing Input
        //     ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' ||
        //     BASE64URL(JWS Payload)).  The "alg" (algorithm) Header Parameter
        //     MUST be present in the JOSE Header, with the algorithm value
        //     accurately representing the algorithm used to construct the JWS
        //     Signature.
        String jwsSigningInput = joseHeaderEncoded + "." + payloadEncoded;
        byte[] jwsSigningInputASCII = jwsSigningInput.getBytes(StandardCharsets.US_ASCII);
        printBytes(jwsSigningInputASCII);
        byte[] jwsSignature = sign(jwsSigningInputASCII);
        printBytes(jwsSignature);
     
        // 6.  Compute the encoded signature value BASE64URL(JWS Signature).
        String jwsSignatureEncoded = Base64URL.encode(jwsSignature);
     
        // 7.  If the JWS JSON Serialization is being used, repeat this process
        //     (steps 3-6) for each digital signature or MAC operation being
        //     performed.
        // Thank you but no thank you.
     
        // 8.  Create the desired serialized output.  The JWS Compact
        //     Serialization of this result is BASE64URL(UTF8(JWS Protected
        //     Header)) || '.' || BASE64URL(JWS Payload) || '.' || BASE64URL(JWS
        //     Signature).  The JWS JSON Serialization is described in
        //     Section 7.2.
        return joseHeaderEncoded + "." + payloadEncoded + "." + jwsSignatureEncoded;

    }

    private static byte[] sign(byte[] data) {

        try {

            // Load JSON
            Gson gson = new Gson();
            JWK_RSA jwk = gson.fromJson(exampleJWK, JWK_RSA.class);
            BigInteger n = new BigInteger(1, Base64URL.decode(jwk.n));
            BigInteger e = new BigInteger(1, Base64URL.decode(jwk.e));
            BigInteger d = new BigInteger(1, Base64URL.decode(jwk.d));
            System.out.println(n.toString(10));
            System.out.println(e.toString(10));
            System.out.println(d.toString(10));
            
            // Build private key
            RSAPrivateKeySpec privateKeySpec = new RSAPrivateKeySpec(n, d);
            KeyFactory keyFactory = KeyFactory.getInstance("RSA", "BC");
            PrivateKey key = keyFactory.generatePrivate(privateKeySpec);
            
            // Sign
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key);
            signature.update(data);
            return signature.sign();
        } catch (Exception e) {
            e.printStackTrace();
            System.exit(1);
            return null;
        }
    }

    // TODO: verify signature, return payload
    public static boolean decode(String jws) {
        return false;
    }

    private static void printBytes(byte[] bytes) {
        if (bytes == null) {
            System.out.println("<null>");
            return;
        }
        System.out.print("[");
        if (bytes.length >= 1)
            System.out.print(bytes[0] & 0xff);
        for (int i = 1; i < bytes.length; ++i)
            System.out.print(", " + (bytes[i] & 0xff));
        System.out.println("]");
    }

    private static final String exampleJWK = "{\"kty\":\"RSA\",\"n\":\"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ\",\"e\":\"AQAB\",\"d\":\"Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ\",\"p\":\"4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc\",\"q\":\"uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc\",\"dp\":\"BwKfV3Akq5_MFZDFZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3QCLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCjn12Sk3vmAktV2zb34MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0\",\"dq\":\"h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZjeeHcXYsXaaMwkOlODsWa7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnwgjMd2w9cjz3_-kyNlxAr2v4IKhGNpmM5iIgOS1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU\",\"qi\":\"IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2oy26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93IKLEdfnbJtoOPLUW0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK0JKSHuLFkuQ3U\"}";

}


/*
 * eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ
 * eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ
.
 * 
 */