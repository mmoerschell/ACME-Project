package ch.ethz.netsec.acme_client;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

public class UtilitiesTest {

    @Test
    public void testBytesToString() {
        byte[] b1 = null;
        byte[] b2 = new byte[0];
        byte[] b3 = { 1 };
        byte[] b4 = { 1, 2, 3 };
        byte[] b5 = { 1, (byte) 255, (byte) 128 };
        assertEquals(null, Utilities.bytesToString(b1));
        assertEquals("[]", Utilities.bytesToString(b2));
        assertEquals("[1]", Utilities.bytesToString(b3));
        assertEquals("[1, 2, 3]", Utilities.bytesToString(b4));
        assertEquals("[1, 255, 128]", Utilities.bytesToString(b5));
    }

    @Test
    public void testBytesToHex() {

        final byte[][] bytes = new byte[][]{
            new byte[]{72, 101, 108, 108, 111},
            new byte[]{(byte)255, 16, 32, 64, (byte)128},
            new byte[]{12, 34, 56, 78, 90},
            new byte[]{(byte)200, (byte)150, 100, 50, 0},
            new byte[]{1, 2, 3, 4, 5},
        };

        final String[] hex = new String[]{
            "48656C6C6F",
            "FF10204080",
            "0C22384E5A",
            "C896643200",
            "0102030405",
        };

        for (int i = 0; i < bytes.length; ++i)
            assertEquals(hex[i], Utilities.bytesToHex(bytes[i]));

    }

}
