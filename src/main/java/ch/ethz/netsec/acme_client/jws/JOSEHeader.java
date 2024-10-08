package ch.ethz.netsec.acme_client.jws;

public class JOSEHeader {

    /* See RFC7515 section 4/4.1 */
    
    String alg; // Algorithm
    // String jku; // JWK Set URL
    // String jwk; // JSON Web Key
    // String kid; // Key ID
    // String x5u; // X.509 URL
    // String x5c; // X.509 Certificate Chain
    // String x5t; // X.509 Certificate SHA-1 Thumbprint
    String typ; // Type
    // String cty; // Content Type
    // String crit; // Critical
    // String x5t#S256; // X.509 Certificate SHA-256 Thumbprint

}
