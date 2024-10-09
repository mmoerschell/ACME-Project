package ch.ethz.netsec.acme_client.jws;

import java.io.UnsupportedEncodingException;

import com.google.gson.Gson;

public class RS256 {

    // See RFC7515 Section 5 & Appendix A.2.1
    public static void produce(String payload) {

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
        System.out.println(joseHeaderSerialized);
        try {
            for (byte b: joseHeaderSerialized.getBytes("UTF8"))
                System.out.print(" " + (int) b);
            System.out.println();
        } catch (UnsupportedEncodingException e) {
            // TODO Auto-generated catch block
            e.printStackTrace();
        }
     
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
        String jwsSigningInput = joseHeaderEncoded + "." + payloadEncoded; // Encoded as ASCII
        try {
            for (byte b: jwsSigningInput.getBytes("ASCII"))
                System.out.print(" " + (int) b);
            System.out.println();
        } catch (UnsupportedEncodingException e) {
            // TODO Auto-generated catch block
            e.printStackTrace();
        }
     
        // 6.  Compute the encoded signature value BASE64URL(JWS Signature).
     
        // 7.  If the JWS JSON Serialization is being used, repeat this process
        //     (steps 3-6) for each digital signature or MAC operation being
        //     performed.
     
        // 8.  Create the desired serialized output.  The JWS Compact
        //     Serialization of this result is BASE64URL(UTF8(JWS Protected
        //     Header)) || '.' || BASE64URL(JWS Payload) || '.' || BASE64URL(JWS
        //     Signature).  The JWS JSON Serialization is described in
        //     Section 7.2.

    }

    // TODO: verify signature, return payload
    public static boolean decode(String jws) {
        return false;
    }

}


/*
 * eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ
 * eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ
.
 * 
 */