package ch.ethz.netsec.acme_client;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;

import java.util.Base64;

import ch.ethz.netsec.acme_client.jws.Base64URL;

public class CertificateChain {

    public CertificateChain(String pem) throws Exception {
        // Create certificate object
        this.pem = pem;
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        String[] intermediateAndActual = splitAndClean();
        intermediate = Base64.getDecoder().decode(intermediateAndActual[0]);
        actual = Base64.getDecoder().decode(intermediateAndActual[1]);
        ByteArrayInputStream inputStream = new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8));
        certificate = certificateFactory.generateCertificate(inputStream);
    }

    String[] splitAndClean() {
        String[] split = pem.split("-----");
        if (split.length < 7)
            throw new RuntimeException("Split did not result in enough pieces");
        String[] ret = new String[] {
                split[2].replaceAll("\\s", ""),
                split[6].replaceAll("\\s", ""),
        };
        return ret;
    }

    public final String pem;

    public String getForRevocation() throws CertificateEncodingException {
        return Base64URL.encode(intermediate);
    }

    public String getPEM() {
        return pem;
    }

    public Certificate getCertificate() {
        return certificate;
    }

    private final byte[] intermediate;
    private final byte[] actual;
    private Certificate certificate;

}
