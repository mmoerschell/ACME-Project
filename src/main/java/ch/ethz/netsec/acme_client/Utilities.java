package ch.ethz.netsec.acme_client;

public class Utilities {

    public static String bytesToString(byte[] bytes) {
        if (bytes == null)
            return null;

        StringBuilder sb = new StringBuilder();
        sb.append("[");
        if (bytes.length >= 1)
            sb.append(bytes[0] & 0xff);
        for (int i = 1; i < bytes.length; ++i)
            sb.append(", " + (bytes[i] & 0xff));
        sb.append("]");
        return sb.toString();
    }

    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes)
            sb.append(String.format("%02X", b));
        return sb.toString();
    }

    public static byte[] removeLeadingZeroes(byte[] data) {
        if (data == null)
            return null;
        int firstNonZero = 0;
        for (; firstNonZero < data.length && data[firstNonZero] == 0; ++firstNonZero);
        byte[] res = new byte[data.length - firstNonZero];
        System.arraycopy(data, firstNonZero, res, 0, res.length);
        return res;
    }

    public static final int POLLING_INTERVAL_MS = 1000;

    public static final String INFO = "\u26C5";
    public static final String CHECKMARK = "\u2705";
    public static final String POLLING = "\u23F3";

}
