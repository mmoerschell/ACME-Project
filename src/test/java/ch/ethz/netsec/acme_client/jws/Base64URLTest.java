package ch.ethz.netsec.acme_client.jws;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import org.junit.jupiter.api.Test;

public class Base64URLTest {

    // From RFC 7515 Appendix A A.1.1
    private static final String exampleString =
            "{\"typ\":\"JWT\",\r\n" + //
            " \"alg\":\"HS256\"}";
    private static final byte[] exampleStringUTF8 =
            { 123, 34, 116, 121, 112, 34, 58, 34, 74, 87, 84, 34, 44, 13, 10,
            32, 34, 97, 108, 103, 34, 58, 34, 72, 83, 50, 53, 54, 34, 125 };
    private static final String exampleStringEncoded = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9";

    @Test
    public void testConvertStringToUTF8() {
        assertArrayEquals(exampleStringUTF8, Base64URL.convertStringToUTF8(exampleString));
    }

    @Test
    public void testConvertUTF8ToString() {
        assertEquals(exampleString, Base64URL.convertUTF8ToString(exampleStringUTF8));
    }

    @Test
    public void testEncodeFromString() {
        final String encoded = Base64URL.encodeFromString(exampleString);
        assertEquals(exampleStringEncoded, encoded);
    }

    @Test
    public void testDecodeToString() {
        final String decoded = Base64URL.decodeToString(exampleStringEncoded);
        assertEquals(exampleString, decoded);
    }

    @Test
    public void testEncode() {
        assertEquals(exampleStringEncoded, Base64URL.encode(exampleStringUTF8));
    }

    @Test
    public void testDecode() {
        assertArrayEquals(exampleStringUTF8, Base64URL.decode(exampleStringEncoded));
    }

    @Test
    public void testEncodeThenDecodeString() {
        final String[] strings = {
                "hello",
                "world",
                "what a beautiful",
                "day",
        };
        for (String s : strings) {
            final String encodeThenDecode = Base64URL.decodeToString(Base64URL.encodeFromString(s));
            assertNotNull(encodeThenDecode);
            assertEquals(s, encodeThenDecode);
        }
    }

    @Test
    public void testFromAppendixC() {
        // From RFC 7515 Appendix C
        final byte[] decoded = { 3, (byte) 236, (byte) 255, (byte) 224, (byte) 193 };
        final String encoded = "A-z_4ME";
        assertEquals(encoded, Base64URL.encode(decoded));
        assertArrayEquals(decoded, Base64URL.decode(encoded));
    }

}
