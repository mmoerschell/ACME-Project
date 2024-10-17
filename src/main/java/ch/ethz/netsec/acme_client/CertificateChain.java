package ch.ethz.netsec.acme_client;

import java.io.ByteArrayInputStream;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;

import ch.ethz.netsec.acme_client.jws.Base64URL;

import java.nio.charset.StandardCharsets;

public class CertificateChain {

    public CertificateChain(String pem) throws Exception {
        // Create certificate object
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        ByteArrayInputStream inputStream = new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8));
        certificate = certificateFactory.generateCertificate(inputStream);
        this.pem = pem;
    }

    public final String pem;

    public String getForRevocation() throws CertificateEncodingException {
        return Base64URL.encode(certificate.getEncoded());
    }

    public String getPEM() {
        return pem;
    }

    public Certificate getCertificate() {
        return certificate;
    }

    private Certificate certificate;

}
