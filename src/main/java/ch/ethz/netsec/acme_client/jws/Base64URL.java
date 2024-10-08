package ch.ethz.netsec.acme_client.jws;

import java.io.UnsupportedEncodingException;
import java.util.Base64;

public class Base64URL {

    public static byte[] convertStringToUTF8(String s) {
        try {
            return s.getBytes("UTF-8");
        } catch (UnsupportedEncodingException e) {
            return null;
        }
    }

    public static String convertUTF8ToString(byte[] b) {
        try {
            return new String(b, "UTF-8");
        } catch (UnsupportedEncodingException e) {
            return null;
        }
    }

    public static String encodeFromString(String s) {
        return encode(convertStringToUTF8(s));
    }

    public static String decodeToString(String s) {
        return convertUTF8ToString(decode(s));
    }

    public static String encode(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static byte[] decode(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

}
