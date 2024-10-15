package ch.ethz.netsec.acme_client;

import java.io.IOException;
import java.io.OutputStream;
import java.util.HashMap;

import com.sun.net.httpserver.HttpHandler;

import ch.ethz.netsec.acme_client.jws.Base64URL;
import ch.ethz.netsec.acme_client.jws.JWK_RSA;
import ch.ethz.netsec.acme_client.jws.Thumbprint;

import com.sun.net.httpserver.HttpExchange;

class HTTP01Handler implements HttpHandler {

    public HTTP01Handler(JWK_RSA rsaKey) {
        thumbprint = new Thumbprint(rsaKey);
    }

    public synchronized void addToken(String token) {
        // System.out.println(String.format("[HTTP01 Handler] add token %s", token));
        final String keyAuthorization = token + "." + Base64URL.encode(thumbprint.getDigest());
        tokens.put(token, keyAuthorization);
    }

    @Override
    public synchronized void handle(HttpExchange t) throws IOException {
        String url = t.getRequestURI().toString().trim();
        if (url.endsWith("/"))
            url = url.substring(0, url.length() - 1);
        final String[] urlSplit = url.split("/");
        final String token = urlSplit[urlSplit.length - 1];
        // System.out.println("[HTTP01 Handler] got a request " + url);
        System.out.println("[HTTP01 Handler] request for token " + token);
        String thumbprint = tokens.get(token);
        if (thumbprint == null) {
            System.out.println("[HTTP01 Handler] SUSPICIOUS: no entry for this token!!");
            thumbprint = "noluck";
        }
        String response = thumbprint;
        // System.out.println("[HTTP01 Handler] sending back " + response);
        t.getResponseHeaders().add("Content-Type", "application/octet-stream");
        t.sendResponseHeaders(200, response.length());
        OutputStream os = t.getResponseBody();
        os.write(response.getBytes());
        os.close();
    }

    private HashMap<String, String> tokens = new HashMap<>();
    private Thumbprint thumbprint;

}
