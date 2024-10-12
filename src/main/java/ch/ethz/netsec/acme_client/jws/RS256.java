package ch.ethz.netsec.acme_client.jws;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

import com.google.gson.Gson;

import ch.ethz.netsec.acme_client.Utilities;

public class RS256 {

    public static String produce(String payload, PrivateKey privateKey) {
        // TODO: determine header based on request to comply with RFC8555
        JOSEHeader joseHeader = new JOSEHeader();
        joseHeader.alg = "RS256";
        return produce(joseHeader, payload, privateKey);
    }

    // See RFC7515 Section 5
    public static String produce(JOSEHeader joseHeader, String payload, PrivateKey privateKey) {

        // 1.  Create the content to be used as the JWS Payload.
        // String payload

        // 2.  Compute the encoded payload value BASE64URL(JWS Payload).
        String payloadEncoded = Base64URL.encodeFromString(payload);

        // 3.  Create the JSON object(s) containing the desired set of Header
        //     Parameters, which together comprise the JOSE Header (the JWS
        //     Protected Header and/or the JWS Unprotected Header).
        Gson gson = new Gson();
        String joseHeaderSerialized = gson.toJson(joseHeader, JOSEHeader.class);
        // byte[] joseHeaderSerializedUTF8 = joseHeaderSerialized.getBytes(StandardCharsets.UTF_8);
        // printBytes(joseHeaderSerializedUTF8);

        // 4.  Compute the encoded header value BASE64URL(UTF8(JWS Protected
        //     Header)).  If the JWS Protected Header is not present (which can
        //     only happen when using the JWS JSON Serialization and no
        //     "protected" member is present), let this value be the empty
        //     string.
        String joseHeaderEncoded = Base64URL.encodeFromString(joseHeaderSerialized);
        // System.out.println(joseHeaderEncoded);

        // 5.  Compute the JWS Signature in the manner defined for the
        //     particular algorithm being used over the JWS Signing Input
        //     ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' ||
        //     BASE64URL(JWS Payload)).  The "alg" (algorithm) Header Parameter
        //     MUST be present in the JOSE Header, with the algorithm value
        //     accurately representing the algorithm used to construct the JWS
        //     Signature.
        String jwsSigningInput = joseHeaderEncoded + "." + payloadEncoded;
        byte[] jwsSigningInputASCII = jwsSigningInput.getBytes(StandardCharsets.US_ASCII);
        byte[] jwsSignature = null;
        try {
            Signature signature = Signature.getInstance("SHA256withRSA"); // Defaults to PKCSv1.5 padding.
            signature.initSign(privateKey);
            signature.update(jwsSigningInputASCII);
            jwsSignature = signature.sign();
        } catch (Exception e) {
            e.printStackTrace();
            System.exit(1);
        }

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

    // TODO: verify signature, return payload
    public static String decode(String jws, PublicKey publicKey) {
        final String[] components = jws.split("\\.");
        if (components.length != 3)
            return null;

        final String headerEncoded = components[0];
        final String payloadEncoded = components[1];
        final String signatureEncoded = components[2];

        // Check header for correct algorithm
        final String JSONHeader = Base64URL.decodeToString(headerEncoded);
        Gson gson = new Gson();
        JOSEHeader header = gson.fromJson(JSONHeader, JOSEHeader.class);
        if (header.alg == null || !header.alg.equals("RS256"))
            return null;

        try {
            // Check signature
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(publicKey);
            signature.update(new String(headerEncoded + "." + payloadEncoded).getBytes(StandardCharsets.US_ASCII));

            // Decode payload if signature is valid
            return signature.verify(Base64URL.decode(signatureEncoded)) ? Base64URL.decodeToString(payloadEncoded) : null;
        } catch (Exception e) {
            return null;
        }
    }

}
