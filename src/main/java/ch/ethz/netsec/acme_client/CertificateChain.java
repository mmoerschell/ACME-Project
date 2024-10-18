package ch.ethz.netsec.acme_client;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;

import java.util.ArrayList;
import java.util.Base64;

import ch.ethz.netsec.acme_client.jws.Base64URL;

public class CertificateChain {

    public CertificateChain(String pem) throws Exception {
        this.pem = pem;
        // Try splitting
        String[] intermediateAndActual = splitAndClean();
        intermediate = Base64.getDecoder().decode(intermediateAndActual[0]);
        actual = Base64.getDecoder().decode(intermediateAndActual[1]);

        // Create certificate objects
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        certificates = new ArrayList<>();
        try (ByteArrayInputStream inputStream = new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8))) {
            while (inputStream.available() > 0) {
                X509Certificate certificate = (X509Certificate) certificateFactory.generateCertificate(inputStream);
                certificates.add(certificate);
                System.out.println(String.format("[Certificate Chain] subject: %s",
                        certificate.getSubjectX500Principal().toString()));
                System.out.println(String.format("[Certificate Chain] issuer: %s",
                        certificate.getIssuerX500Principal().toString()));
            }
        }
        ;
        if (certificates.size() != 2)
            throw new RuntimeException(String.format(
                    "[Certificate Chain] should have an intermediate and an actual certificate, but found %d.",
                    certificates.size()));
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

    public Certificate getIntermediateCertificate() {
        return certificates.get(0);
    }

    public Certificate getActualCertificate() {
        return certificates.get(1);
    }

    private final byte[] intermediate;
    private final byte[] actual;
    private ArrayList<Certificate> certificates;

}
