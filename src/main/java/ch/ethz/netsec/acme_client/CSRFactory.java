package ch.ethz.netsec.acme_client;

import java.io.IOException;
import java.security.*;

import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

import ch.ethz.netsec.acme_client.jws.Base64URL;

public class CSRFactory {

    public static String generate(String[] domains)
            throws OperatorCreationException, IOException, NoSuchAlgorithmException, NoSuchProviderException {

        // Generate key pair
        KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("RSA", "BC");
        keyPairGen.initialize(Settings.CSR_KEY_SIZE);
        KeyPair keyPair = keyPairGen.generateKeyPair();

        /*
         * Generate X500 name with these fields:
         * [Omitted] Common Name (CN) - Using extension instead
         * Organization Name (O) - Alternatively "None" or "N/A"
         * Organizational Unit Name (OU)
         * Locality (L)
         * State or Province Name (ST) - No abbreviations!
         * Country (C)
         */
        final String fieldO = "Tobi SA";
        final String fieldOU = "";
        final String fieldL = "Grimisuat";
        final String fieldST = "Valais";
        final String fieldC = "CH";
        X500Name x500name = new X500Name(String.format(
                "O=%s, OU=%s, L=%s, ST=%s, C=%s",
                fieldO, fieldOU, fieldL, fieldST, fieldC));

        // Use DNS.1 DNS.2 DNS.3 ... extension for multiple domains
        GeneralName[] generalNames = new GeneralName[domains.length];
        for (int i = 0; i < domains.length; ++i)
            generalNames[i] = new GeneralName(GeneralName.dNSName, domains[i]); // TODO: wildcards
        GeneralNames subjectAltNames = new GeneralNames(generalNames);

        // Build CSR with SAN extension
        JcaPKCS10CertificationRequestBuilder builder = new JcaPKCS10CertificationRequestBuilder(x500name,
                keyPair.getPublic());
        builder.addAttribute(
                PKCSObjectIdentifiers.pkcs_9_at_extensionRequest,
                new Extensions(new Extension(Extension.subjectAlternativeName, false, subjectAltNames.getEncoded())));

        // Sign it
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
        PKCS10CertificationRequest csr = builder.build(signer);

        // Done, encode to Base64URL
        return Base64URL.encode(csr.getEncoded());

    }

}
