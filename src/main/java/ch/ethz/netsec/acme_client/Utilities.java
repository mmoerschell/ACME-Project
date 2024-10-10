package ch.ethz.netsec.acme_client;

public class Utilities {

    public static String showBytes(byte[] bytes) {
        if (bytes == null) {
            System.out.println("<null>");
            return null;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("[");
        if (bytes.length >= 1)
            sb.append(bytes[0] & 0xff);
        for (int i = 1; i < bytes.length; ++i)
            sb.append(", " + (bytes[i] & 0xff));
        sb.append("]");
        return sb.toString();
    }

}
