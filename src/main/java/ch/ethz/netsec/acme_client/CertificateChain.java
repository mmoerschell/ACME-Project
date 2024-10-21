package ch.ethz.netsec.acme_client;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;

import java.util.ArrayList;
import java.util.Base64;

import ch.ethz.netsec.acme_client.jws.Base64URL;

public class CertificateChain {

    public CertificateChain(String doublePem) throws Exception {
        this.doublePem = doublePem;
        // Try splitting
        String[] firstAndSecondCertificate = splitAndClean();
        final byte[] firstBunchOfBytes = Base64.getDecoder().decode(firstAndSecondCertificate[0]);
        final byte[] secondBunchOfBytes = Base64.getDecoder().decode(firstAndSecondCertificate[1]);

        // Create certificate objects
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        certificates = new ArrayList<>();
        try (ByteArrayInputStream inputStream = new ByteArrayInputStream(doublePem.getBytes(StandardCharsets.UTF_8))) {
            while (inputStream.available() > 0) {
                X509Certificate certificate = (X509Certificate) certificateFactory.generateCertificate(inputStream);
                certificates.add(certificate);
                System.out.println(String.format("[Certificate Chain] subject: %s",
                        certificate.getSubjectX500Principal().toString()));
                System.out.println(String.format("[Certificate Chain] issuer: %s",
                        certificate.getIssuerX500Principal().toString()));
            }
        }
        if (certificates.size() != 2)
            throw new RuntimeException(String.format(
                    "[Certificate Chain] should have a server and an intermediate certificate, but found %d.",
                    certificates.size()));
        if (certificates.get(0).getIssuerX500Principal().toString().toLowerCase().contains("intermediate")) {
            System.out.println("[Certificate Chain] first certificate is server, second is intermediate");
            server = firstBunchOfBytes;
            serverCertificate = certificates.get(0);
            // intermediate = secondBunchOfBytes;
            intermediateCertificate = certificates.get(1);
        } else if (certificates.get(1).getIssuerX500Principal().toString().toLowerCase().contains("intermediate")) {
            System.out.println("[Certificate Chain] first certificate is intermediate, second is server");
            server = secondBunchOfBytes;
            serverCertificate = certificates.get(1);
            // intermediate = firstBunchOfBytes;
            intermediateCertificate = certificates.get(0);
        } else {
            throw new RuntimeException("[Certificate Chain] Messed up certificates");
        }
    }

    String[] splitAndClean() {
        String[] split = doublePem.split("-----");
        if (split.length < 7)
            throw new RuntimeException("Split did not result in enough pieces");
        String[] ret = new String[] {
                split[2].replaceAll("\\s", ""),
                split[6].replaceAll("\\s", ""),
        };
        return ret;
    }

    public final String doublePem;

    public String getForRevocation() throws CertificateEncodingException {
        return Base64URL.encode(server);
    }

    public String getDoublePEM() {
        return doublePem;
    }

    public X509Certificate getServerCertificate() {
        return serverCertificate;
    }

    public X509Certificate getIntermediateCertificate() {
        return intermediateCertificate;
    }

    private final byte[] server;
    // private final byte[] intermediate;
    private final X509Certificate serverCertificate;
    private final X509Certificate intermediateCertificate;
    private ArrayList<X509Certificate> certificates;

}
