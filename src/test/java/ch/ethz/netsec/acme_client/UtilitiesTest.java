package ch.ethz.netsec.acme_client;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

public class UtilitiesTest {
    
    @Test
    public void testShowBytes() {
        byte[] b1 = null;
        byte[] b2 = new byte[0];
        byte[] b3 = { 1 };
        byte[] b4 = { 1, 2, 3 };
        byte[] b5 = { 1, (byte) 255, (byte) 128 };
        assertEquals(null, Utilities.showBytes(b1));
        assertEquals("[]", Utilities.showBytes(b2));
        assertEquals("[1]", Utilities.showBytes(b3));
        assertEquals("[1, 2, 3]", Utilities.showBytes(b4));
        assertEquals("[1, 255, 128]", Utilities.showBytes(b5));
        
    }

}
