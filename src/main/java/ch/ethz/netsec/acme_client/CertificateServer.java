package ch.ethz.netsec.acme_client;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocketFactory;

import fi.iki.elonen.NanoHTTPD;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;

public class CertificateServer extends NanoHTTPD {

    private final CertificateChain certificateChain;

    public CertificateServer(CertificateChain certificateChain, PrivateKey privateKey) throws Exception {
        super(5001); // As per project description
        this.certificateChain = certificateChain;

        makeSecure(createSSLSocketFactory(certificateChain.getCertificate(), privateKey), null);
        System.out.println("[Certificate Server] Fully configured.");
    }

    private SSLServerSocketFactory createSSLSocketFactory(Certificate certificate, PrivateKey privateKey)
            throws Exception {

        // Create a KeyStore
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null); // Empty keystore
        keyStore.setKeyEntry("alias", privateKey, null, new Certificate[] { certificate });

        // Set up KeyManagerFactory and TrustManagerFactory
        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, null); // No password
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(keyStore);

        // Create SSLContext
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(keyManagerFactory.getKeyManagers(), tmf.getTrustManagers(), null);

        return sslContext.getServerSocketFactory();
    }

    @Override
    public Response serve(IHTTPSession session) {
        System.out.println("[Certificate Server] Just saw a request");
        Response response = newFixedLengthResponse(certificateChain.getPEM());
        response.setMimeType("application/pem-certificate-chain");
        return response;
    }

}
